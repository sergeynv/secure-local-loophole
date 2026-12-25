// `loophole serve` (docs/DESIGN.md 2, 5, 11): the daemon, as the LaunchAgent runs it in the user's Aqua session.
// Adapted from smgw's SMGDaemon/Serve.swift: no socket loop (sockets are scanned only before something opens, or when
// the page's pop-up asks), no developer mode, no signed state to reload.
//
//   the admin page on 127.0.0.1:9171 and [::1]:9171 (first, so a refusal shows on the page; a port another app holds
//   is tried again every 30 s) ─► the state (Gateway.start) ─► netwatch (SCDynamicStore, 200 ms coalescing, a 60 s
//   poll; can't subscribe: nothing opens) ─► every 5 s: retries, the setup's deadlines, last-seen times, the home page's
//   responder ─► SIGHUP reloads; SIGTERM and SIGINT stop cleanly, every listener and connection closed.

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

        // The install (docs/DESIGN.md 11): this binary, the app and the web folder root-owned, where they belong.
        let installProblem = Self.installProblem()
        let assets: WebAssets?
        do {
            assets = try WebAssets(directory: URL(fileURLWithPath: InstallPaths.webRoot + "/device", isDirectory: true))
        } catch {
            log.warning("the device pages can't be loaded (\(error)): no device can be enrolled")
            assets = nil
        }

        let group = MultiThreadedEventLoopGroup(numberOfThreads: 2)
        let env = GatewayEnvironment(
            files: files, keys: KeychainKeyStore(),
            computerName: { SCDynamicStoreCopyComputerName(nil, nil) as String? },
            localHostName: { SCDynamicStoreCopyLocalHostName(nil) as String? },
            interfaceOrder: { (try? NetworkInterfaceOrder.system())?.map(\.bsdName) ?? [] },
            listenerFactory: { NIOListenerFactory(group: group, childInitializer: $0) }, log: log,
            deviceAssets: assets, installProblem: installProblem)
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
        let watcher = NetworkWatcher { observations in
            latest.withLockedValue { $0 = observations }
            Task { await gateway.networkChanged(latest: { latest.withLockedValue { $0 } }) }
        }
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

    /// Why the install can't be trusted, or nil: the daemon serves only as the installed, root-owned binary, beside
    /// the root-owned app and web folder. Any process running as the user can write every user file.
    static func installProblem(executable: String? = TrustedPath.ownExecutable()) -> String? {
        guard let executable, executable == InstallPaths.daemonExecutable else {
            return "loophole serves only as \(InstallPaths.daemonExecutable) (this is \(executable ?? "unknown")): run scripts/install.sh"
        }
        do {
            try TrustedPath.check(InstallPaths.daemonExecutable)
            try TrustedPath.check(InstallPaths.appExecutable)
            try TrustedPath.check(InstallPaths.appInfoPlist)
            try TrustedPath.check(InstallPaths.webRoot, directory: true)
        } catch {
            return error.message
        }
        return rootOnlyTree(InstallPaths.webRoot)
    }

    /// Why a folder's tree isn't root's alone, or nil: everything in it a plain file or folder (no symlink), owned by
    /// root, writable by nobody else. The web files are read from it; any process running as the user could change
    /// them otherwise.
    static func rootOnlyTree(_ root: String, facts: (String) -> FileFacts? = TrustedPath.lstatFacts) -> String? {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: root) else { return "\(root) can't be read" }
        for name in names.sorted() {
            let path = root + "/" + name
            guard let f = facts(path) else { return "\(path) can't be read" }
            guard f.kind == .regular || f.kind == .directory else { return "\(path) isn't a plain file or folder" }
            guard f.isRootOnly else { return "\(path) isn't root-owned and closed to others: run scripts/install.sh" }
            if f.kind == .directory, let why = rootOnlyTree(path, facts: facts) { return why }
        }
        return nil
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
