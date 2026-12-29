// `loophole serve` (docs/DESIGN.md 2, 5, 11): the daemon, as the LaunchAgent runs it in the user's Aqua session.
// Adapted from smgw's SMGDaemon/Serve.swift: no socket loop (sockets are scanned only before something opens, or when
// the page asks), no developer mode, no signed state to reload.
//
//   whose install it is, first: any account but the one that installed it exits 0 before it touches anything ─►
//   checked in as an app, on the main thread (AppCheckIn.swift: a LaunchAgent reads the Wi-Fi's name under the app's
//   Location grant only then) ─►
//   the admin page on 127.0.0.1:9171 and [::1]:9171 (first, so a refusal shows on the page; a port another app holds
//   is tried again every 30 s) ─► the state (Gateway.start) ─► netwatch (SCDynamicStore, 200 ms coalescing, a 60 s
//   poll; can't subscribe: nothing opens; Core Location only if ipconfig hides a Wi-Fi network's name, and a change
//   of its answer reads the network again) ─► every 5 s: retries, the setup's deadlines, last-seen times, the home
//   page's responder ─► SIGHUP reloads; SIGTERM and SIGINT stop cleanly, every listener and connection closed.

import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOPosix
import SLLAdmin
import SLLCore
import SLLNet
import SLLSetup
import SLLWeb
import SystemConfiguration

enum Serve {
    static func run(verbose: Bool, io: CLIOutput) async -> ExitCode {
        // Before the state, the log or any socket: another account's session leaves them all alone.
        if let code = gate(uid: getuid(), io: io) { return code }
        signal(SIGPIPE, SIG_IGN)
        let paths: StatePaths
        do {
            paths = try StatePaths.forCurrentUser()
        } catch {
            return io.fail("\(error)")
        }
        let files = StateStore(paths: paths)
        try? files.ensureLogFolder()
        let log = GatewayLog(file: paths.log, echo: verbose)
        log.event("loophole \(DaemonIdentity.version) starting, pid \(getpid())")

        // Checked in as an app, on the main thread, before anything reads the Wi-Fi: under the app's Location grant,
        // a LaunchAgent gets the Wi-Fi's name only once it has (AppCheckIn.swift). The main thread then runs its run
        // loop, where CoreWLAN is read.
        await AppCheckIn.onMainThread(AppKitCheckIn())
        log.event("checked in as an app (accessory: no Dock icon)")

        // The install (docs/DESIGN.md 11): this binary, its app bundle and the web folder root-owned, where they
        // belong.
        let installProblem = Self.installProblem()
        let assets: WebAssets?
        do {
            assets = try WebAssets(directory: URL(fileURLWithPath: InstallPaths.webRoot + "/device", isDirectory: true))
        } catch {
            log.warning("the device pages can't be loaded (\(error)): no device can be enrolled")
            assets = nil
        }

        // Core Location, on a thread of its own, started only when ipconfig hides a Wi-Fi network's name (SLLNet's
        // WiFiName.swift); it's only read here, never asked. When its answer changes, the network is read again, so a
        // name just allowed shows at once. CoreWLAN is read on the main thread (the source's default reader).
        let watcherBox = NIOLockedValueBox<NetworkWatcher?>(nil)
        let location = CoreLocationAccess { status in
            let words = status.rawValue.replacingOccurrences(of: "_", with: " ")
            log.event("Location for Secure Localhost Loophole: \(words)")
            watcherBox.withLockedValue { $0 }?.refresh()
        }

        let group = MultiThreadedEventLoopGroup(numberOfThreads: 2)
        let env = GatewayEnvironment(
            files: files, keys: KeychainKeyStore(),
            computerName: { SCDynamicStoreCopyComputerName(nil, nil) as String? },
            localHostName: { SCDynamicStoreCopyLocalHostName(nil) as String? },
            interfaceOrder: { (try? NetworkInterfaceOrder.system())?.map(\.bsdName) ?? [] },
            listenerFactory: { NIOListenerFactory(group: group, childInitializer: $0) }, log: log,
            deviceAssets: assets, installProblem: installProblem, location: location,
            locationRequest: LaunchServicesLocationRequest())
        let gateway = Gateway(env: env)

        // The admin page, before the state loads, so a refusal shows on the page. Its files are read once: an install
        // restarts the daemon.
        let page: [String: Data]?
        var pageProblem: String?
        do {
            page = try AdminPage.load(URL(fileURLWithPath: InstallPaths.webRoot + "/ui", isDirectory: true))
        } catch {
            pageProblem = "\(error)"
            log.warning("the admin page's files can't be loaded (\(error)): it says so instead")
            page = nil
        }
        let api = AdminAPI(gateway: gateway, version: DaemonIdentity.version, files: page, problem: pageProblem)
        let admin = AdminServer(router: api, group: group, warn: { log.warning("the admin page: \($0)") })
        let adminUp = NIOLockedValueBox(false)
        @Sendable func startAdmin() async {
            do {
                try await admin.start()
                adminUp.withLockedValue { $0 = true }
                log.event("the admin page is on http://localhost:\(AdminAPI.port)/")
            } catch {
                log.warning("the admin page can't listen (\(error)): tried again every 30 s")
            }
        }
        await startAdmin()

        await gateway.start()

        // Each delivery is carried by a task of its own, and tasks may run in any order: each reads the latest
        // delivery inside the gateway, so an older reading never lands after a newer one.
        let latest = NIOLockedValueBox<[InterfaceObservation]?>(nil)
        let watcher = NetworkWatcher(source: SystemNetworkSource(location: location)) { observations in
            latest.withLockedValue { $0 = observations }
            Task { await gateway.networkChanged(latest: { latest.withLockedValue { $0 } }) }
        }
        watcherBox.withLockedValue { $0 = watcher }
        do {
            try watcher.start()
        } catch {
            // Without its events a lost network would be noticed only by the poll: nothing opens (no interface is
            // observed, so none is trusted).
            log.warning("\(error): nothing opens on the network")
        }

        let ticks = Task {
            var lastAdminTry = Date()
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                await gateway.tick()
                if !adminUp.withLockedValue({ $0 }), Date().timeIntervalSince(lastAdminTry) >= 30 {
                    lastAdminTry = Date()
                    await startAdmin()
                }
            }
        }

        for await sig in signals() {
            if sig == SIGHUP {
                await gateway.reload("SIGHUP")
                continue
            }
            log.event("stopping (signal \(sig))")
            break
        }

        ticks.cancel()
        watcher.stop()
        await gateway.shutdown()
        await admin.stop()
        try? await group.shutdownGracefully()
        log.flush()
        return .ok
    }

    /// Why the install can't be trusted, or nil: the daemon serves only as the installed, root-owned main executable
    /// of its root-owned app bundle, beside the root-owned web folder. Any process running as the user can write every
    /// user file. The bundle's Info.plist names the app in the Touch ID sheet and the Location prompt, and says why
    /// Location is asked for; the setup window is this same binary.
    static func installProblem(
        executable: String? = TrustedPath.ownExecutable(), facts: (String) -> FileFacts? = TrustedPath.lstatFacts,
        list: (String) -> [String]? = listFolder
    ) -> String? {
        guard let executable, executable == InstallPaths.daemonExecutable else {
            return "loophole serves only as \(InstallPaths.daemonExecutable) (this is \(executable ?? "unknown")): run "
                + "scripts/install.sh"
        }
        do {
            try TrustedPath.check(InstallPaths.daemonExecutable, facts: facts)
            try TrustedPath.check(InstallPaths.appInfoPlist, facts: facts)
            try TrustedPath.check(InstallPaths.webRoot, directory: true, facts: facts)
        } catch {
            return error.message
        }
        return rootOnlyTree(InstallPaths.appBundle, facts: facts, list: list)
            ?? rootOnlyTree(InstallPaths.webRoot, facts: facts, list: list)
    }

    /// Why a folder's tree isn't root's alone, or nil: everything in it a plain file or folder (no symlink), owned by
    /// root, writable by nobody else. The app bundle and the web files are read from such trees; any process running as
    /// the user could change them otherwise.
    static func rootOnlyTree(
        _ root: String, facts: (String) -> FileFacts? = TrustedPath.lstatFacts, list: (String) -> [String]? = listFolder
    ) -> String? {
        guard let names = list(root) else { return "\(root) can't be read" }
        for name in names.sorted() {
            let path = root + "/" + name
            guard let f = facts(path) else { return "\(path) can't be read" }
            guard f.kind == .regular || f.kind == .directory else { return "\(path) isn't a plain file or folder" }
            guard f.isRootOnly else { return "\(path) isn't root-owned and closed to others: run scripts/install.sh" }
            if f.kind == .directory, let why = rootOnlyTree(path, facts: facts, list: list) { return why }
        }
        return nil
    }

    /// A folder's names, or nil if it can't be read.
    static func listFolder(_ path: String) -> [String]? { try? FileManager.default.contentsOfDirectory(atPath: path) }

    // MARK: Whose install it is

    /// Which account may serve (docs/DESIGN.md 11). The LaunchAgent sits in /Library/LaunchAgents, so launchd starts
    /// `loophole serve` in every account's Aqua session; each would race for port 9171. The install records the
    /// installing account's uid in the root-owned tree, and only that account serves.
    enum Owner: Equatable {
        /// This account installed it: serve.
        case thisAccount
        /// Another account did: exit 0, which the LaunchAgent's `KeepAlive {SuccessfulExit: false}` leaves stopped
        /// for the rest of this session.
        case otherAccount(installer: uid_t)
        /// The install names no account to trust: the file is missing, isn't root's alone (as `TrustedPath` checks),
        /// or doesn't hold a uid. No account serves; each exits 0 too, since only a new install can mend it and
        /// launchd would otherwise start it again every 10 s in every session.
        case unknown(String)
    }

    /// Decides from `InstallPaths.installerUID`, read only once it and every folder above it are root's alone.
    static func owner(
        uid: uid_t, facts: (String) -> FileFacts? = TrustedPath.lstatFacts, read: (String) -> [UInt8]? = readSmallFile
    ) -> Owner {
        let path = InstallPaths.installerUID
        do {
            try TrustedPath.check(path, facts: facts)
        } catch {
            return .unknown(error.message)
        }
        guard let bytes = read(path) else { return .unknown("\(path) can't be read") }
        guard let installer = parseUID(bytes) else { return .unknown("\(path) doesn't hold a uid") }
        return installer == uid ? .thisAccount : .otherAccount(installer: installer)
    }

    /// Run first by `run`: the exit status for an account that mustn't serve, having said why on stderr (which
    /// launchd writes to the installing account's launchd.log, where it can), or nil to serve. It writes nothing else.
    static func gate(
        uid: uid_t, io: CLIOutput, facts: (String) -> FileFacts? = TrustedPath.lstatFacts,
        read: (String) -> [UInt8]? = readSmallFile
    ) -> ExitCode? {
        switch owner(uid: uid, facts: facts, read: read) {
        case .thisAccount:
            return nil
        case .otherAccount(let installer):
            io.err("loophole: installed for uid \(installer), and this is uid \(uid): not serving in this session\n")
            return .ok
        case .unknown(let why):
            io.err("loophole: \(why), so the install names no account to serve: run scripts/install.sh again\n")
            return .ok
        }
    }

    /// The uid as install.sh writes it: decimal digits with no sign or leading zero, then one newline. Never 0 (root
    /// never runs it) or `uid_t.max` (no one).
    static func parseUID(_ bytes: [UInt8]) -> uid_t? {
        guard bytes.last == UInt8(ascii: "\n") else { return nil }
        let digits = bytes.dropLast()
        guard (1...10).contains(digits.count), digits.first != UInt8(ascii: "0"),
            digits.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }),
            let value = UInt32(String(decoding: digits, as: UTF8.self)), value != uid_t.max
        else { return nil }
        return value
    }

    /// The first 65 bytes of a file, without following a symlink: enough to tell a uid from anything longer.
    static func readSmallFile(_ path: String) -> [UInt8]? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var buffer = [UInt8](repeating: 0, count: 65)
        let n = Darwin.read(fd, &buffer, buffer.count)
        guard n >= 0 else { return nil }
        return Array(buffer[..<n])
    }

    /// SIGTERM, SIGINT and SIGHUP as a stream.
    static func signals() -> AsyncStream<Int32> {
        AsyncStream { continuation in
            let queue = DispatchQueue(label: "secure-local-loophole.signals")
            let sources = [SIGTERM, SIGINT, SIGHUP].map { sig -> any DispatchSourceSignal in
                signal(sig, SIG_IGN)
                let source = DispatchSource.makeSignalSource(signal: sig, queue: queue)
                source.setEventHandler { continuation.yield(sig) }
                source.resume()
                return source
            }
            let kept = sources
            continuation.onTermination = { _ in kept.forEach { $0.cancel() } }
        }
    }
}
