// The daemon's core (docs/DESIGN.md 3 to 7): the state on disk, the network's observations, the exposure plan, the
// server CAs and their certificates, applied to the listener set. Adapted from smgw's SMGDaemon/Gateway.swift: no
// signed state, no approver, no developer mode; no CA is a normal state; a server certificate per CA.
//
//   load ─► config.json (none: a fresh one; unreadable: nothing opens) ─► devices.json ─► the device signer (made on
//           the first start) ─► each active CA: its key, ca.pem, its server certificate and addresses.json
//           (a CA that can't be used keeps only its own addresses shut, and is tried again every 30 s)
//   recompute ─► the watcher's observations into config.exposurePlan ─► per CA, ServerCertificates.update before its
//                listeners open (server.pem, server.key.pem, addresses.json written) ─► the open-port check for what
//                would open (a failed scan is tried again every 30 s) ─► a GatewayListener per binding, published to
//                the directory ─► ListenerSet.apply
//
// Fail closed: anything that can't be read, checked or decided keeps its listeners shut and says why. Everything
// blocking (the keychain, the socket scan, a signature with a Secure Enclave key) runs on a thread of its own with a
// deadline; event loops read only what's published to locked boxes (the device list, the directory), never this actor.

import Crypto
import Foundation
import NIOCore
import NIOSSL
import SLLAdmin
import SLLCerts
import SLLCore
import SLLNet
import SLLProxy
import NIOConcurrencyHelpers
import SLLSetup
import SLLWeb
import X509

public struct GatewayOptions: Sendable {
    /// How often what failed is tried again: a CA that couldn't load, a certificate that couldn't be issued, a socket
    /// scan, a refused start, devices.json.
    public var retryInterval: TimeInterval = 30
    /// How long a caller waits on the keychain, whose password dialog may be up after a rebuild. The read goes on, and
    /// the next caller joins it.
    public var keyTimeout: TimeInterval = 60
    /// addresses.json is written at most this often, unless a new address or a new certificate needs it at once.
    public var sightingsInterval: TimeInterval = 300
    /// Last-seen times are written, and expired devices' connections closed, this often.
    public var minuteInterval: TimeInterval = 60
    /// How long a signature with a server CA's key may take (a server certificate, a new CA's own) before its caller
    /// gives up: the Secure Enclave answers in milliseconds, so this only bounds a stall. The signature runs on to its
    /// end unobserved, and a server certificate is tried again with the 30 s retry.
    public var signTimeout: TimeInterval = 10

    public init() {}
}

/// Everything the daemon reaches outside itself, so the tests can stand in for each.
public struct GatewayEnvironment: Sendable {
    public var files: StateStore
    public var keys: any KeyStore
    /// The Mac's name (ComputerName), for a fresh config.json's host label.
    public var computerName: @Sendable () -> String?
    /// LocalHostName, for the profiles' identifiers: never a certificate's name, nor a Host accepted.
    public var localHostName: @Sendable () -> String?
    /// BSD names in the system's service order, for the QR's address when Wi-Fi isn't trusted.
    public var interfaceOrder: @Sendable () -> [String]
    /// Makes the listener factory, given how accepted connections are set up.
    public var listenerFactory: @Sendable (@escaping NIOListenerFactory.ChildInitializer) -> any ListenerFactory
    public var upstreamConnector: any UpstreamConnector
    public var log: GatewayLog
    public var now: @Sendable () -> Date
    /// The listening sockets, read before new listeners open (`SocketTable.scan`: a thread of its own, 10 s).
    public var scanSockets: @Sendable () async throws -> SocketTable
    /// The home page's responder, in place of the one the gateway makes from the device pages (docs/DESIGN.md 9).
    /// Without either, home's listeners stay shut, and say why.
    public var home: (any LocalResponder)?
    /// The setup app: Touch ID, then the QR window.
    public var setupApp: any SetupAppService
    /// The device pages, from the installed web folder; nil when it can't be loaded, and then no setup can start.
    public var deviceAssets: WebAssets?
    /// Why the install can't be trusted (not root-owned, or not where it belongs): then nothing opens.
    public var installProblem: String?
    /// Where redemption's blocking work runs (openssl, devices.json): a thread of its own; inline in the tests.
    public var enrollmentOffload: @Sendable (@escaping @Sendable () -> Void) -> Void
    /// Core Location, shared with the network source, which consults it only when ipconfig hides a Wi-Fi network's
    /// name (docs/DESIGN.md 4); the state shows what it knows. Nil in the tests that don't need it.
    public var location: (any LocationAccess)?
    /// How the page's Ask for Location reaches macOS's prompt: `loophole location-request`, launched through
    /// LaunchServices, never a request from the agent. Nil in the tests that don't need it.
    public var locationRequest: (any LocationRequestLaunching)?
    public var options: GatewayOptions

    public init(
        files: StateStore, keys: any KeyStore, computerName: @escaping @Sendable () -> String? = { nil },
        localHostName: @escaping @Sendable () -> String? = { nil },
        interfaceOrder: @escaping @Sendable () -> [String] = { [] },
        listenerFactory: @escaping @Sendable (@escaping NIOListenerFactory.ChildInitializer) -> any ListenerFactory,
        upstreamConnector: any UpstreamConnector = LoopbackUpstreamConnector(), log: GatewayLog,
        now: @escaping @Sendable () -> Date = { Date() },
        scanSockets: @escaping @Sendable () async throws -> SocketTable = { try await SocketTable.scan() },
        home: (any LocalResponder)? = nil, setupApp: any SetupAppService = LaunchedSetupApp(),
        deviceAssets: WebAssets? = nil, installProblem: String? = nil,
        enrollmentOffload: @escaping @Sendable (@escaping @Sendable () -> Void) -> Void = { DedicatedThread.start("enrollment", $0) },
        location: (any LocationAccess)? = nil, locationRequest: (any LocationRequestLaunching)? = nil,
        options: GatewayOptions = GatewayOptions()
    ) {
        self.files = files
        self.keys = keys
        self.computerName = computerName
        self.localHostName = localHostName
        self.interfaceOrder = interfaceOrder
        self.listenerFactory = listenerFactory
        self.upstreamConnector = upstreamConnector
        self.log = log
        self.now = now
        self.scanSockets = scanSockets
        self.home = home
        self.setupApp = setupApp
        self.deviceAssets = deviceAssets
        self.installProblem = installProblem
        self.enrollmentOffload = enrollmentOffload
        self.location = location
        self.locationRequest = locationRequest
        self.options = options
    }
}

/// Why nothing is open on the network.
public enum StartupRefusal: Error, Equatable, CustomStringConvertible {
    case install(String)
    case state(String)
    case config(String)
    case devices(String)
    case deviceSigning(String)

    public var description: String {
        switch self {
        case .install(let why): return "the install can't be trusted: \(why)"
        case .state(let why): return "the state folder: \(why)"
        case .config(let why): return why
        case .devices(let why): return why
        case .deviceSigning(let why): return "the device-signing key: \(why)"
        }
    }
}

/// A server CA in use, loaded, with its server certificate.
struct LoadedCA: Sendable {
    let ca: ServerCA
    var identity: ServerIdentity?
    /// What its listeners present; nil while there's no usable certificate.
    var tls: GatewayTLSIdentity?
    /// Bumped at every issuance: its listeners are rebuilt, so new connections present the new certificate.
    var generation = 0
    var sightings = AddressSightings()
    var sightingsWritten: Date?
    /// Its addresses at the last recompute: present until the next.
    var lastPresent: [IPv4Address] = []
    var issueProblem: String?

    init(ca: ServerCA) { self.ca = ca }
}

/// A server certificate to sign, off the actor, and what its CA looked like when the look decided it.
struct IssueJob: Sendable {
    let number: Int
    let ca: ServerCA
    let generation: Int
    let plan: ServerCertificatePlan
    /// The CA's sightings before this look, and whether it found a new address: for when addresses.json is written.
    let before: AddressSightings
    let new: Bool
}

/// A CA's last signature outlived its deadline and hasn't ended yet: no other starts until it does.
struct StillSigning: Error, CustomStringConvertible {
    let number: Int
    var description: String { "CA \(number)'s last signature hasn't ended, past its deadline: the Secure Enclave may be stalled" }
}

/// A binding's listener, and what it was built from.
struct BuiltListener: Sendable {
    let listener: GatewayListener
    let key: String
}

public actor Gateway {
    public nonisolated let env: GatewayEnvironment
    public nonisolated let devices: DeviceStore
    public nonisolated let engine: GatewayEngine
    public nonisolated let listeners: ListenerSet
    public nonisolated let directory: ListenerDirectory
    nonisolated let keys: KeyCache
    /// The CAs whose server certificate is being signed now, on threads of their own: one at a time per CA.
    nonisolated let signing = NIOLockedValueBox(Set<Int>())

    public internal(set) var health: GatewayHealth = .starting
    /// config.json as in force; nil until loaded, or while refused.
    public internal(set) var config: Config?
    var signer: DeviceSigner?
    var cas: [Int: LoadedCA] = [:]
    /// Active CAs that can't be used now, and why.
    var caProblems: [Int: String] = [:]
    public internal(set) var observations: [InterfaceObservation] = []
    /// The page's Ask for Location launched `loophole location-request` during this run; one runs now.
    var locationAsked = false
    var locationAsking = false
    public internal(set) var plan: ExposurePlan?
    public internal(set) var listenerStatus = ListenerStatus()
    /// Bindings the plan wants that stay shut, and why.
    public internal(set) var held: [Binding: String] = [:]
    /// What the last socket scans found, per binding not opened yet: free, or another app's. Forgotten when the
    /// binding is no longer wanted, and at every change of config.json, so whatever opens again is scanned again.
    var scannedFree = Set<Binding>()
    var conflicts: [Binding: String] = [:]
    var scanProblem: String?
    var lastScanFailure: Date?
    var built: [Binding: BuiltListener] = [:]
    /// Open bindings to close and reopen, connections included: their options for new connections changed.
    var restart = Set<Binding>()
    var lastVerdicts: [String: TrustVerdict] = [:]
    var lastLabels: [String: String] = [:]
    /// Problems logged once until they change or go: by subject.
    var logged: [String: String] = [:]
    var loading = false
    var loadAgain: String?
    var lastLoadAttempt: Date?
    var lastRetry: Date?
    var lastMinute: Date?
    var stopped = false
    var recomputing = false
    var recomputeAgain = false
    var recomputeWaiters: [CheckedContinuation<Void, Never>] = []
    var editing = false
    var editWaiters: [CheckedContinuation<Void, Never>] = []
    var generation: UInt64 = 0
    var lastState: GatewayState?
    /// When GET /api/v1/sockets last answered with a scan: a backend's newer connect is worth a new generation only
    /// once the page may hold a scan newer than the one the state gives (Gateway+State.swift).
    nonisolated let socketsServed = NIOLockedValueBox<Date?>(nil)
    /// The enrollment's setup and its responder, once the device signer is known.
    var enrollment: Enrollment?
    /// While the setup app waits on Touch ID: a second setup is refused meanwhile.
    var setupStarting = false
    /// The open setup, for event loops: told of every enrolled device's request.
    nonisolated let setupBox: NIOLockedValueBox<EnrollmentSetup?>
    nonisolated let setupEvents: SetupEvents
    /// What the home page lists, published at every recompute; read by its responder on the event loops.
    public nonisolated let homeBoard = HomeBoard()
    /// Home's responder: the environment's, else one over the device pages; nil if they can't be loaded.
    nonisolated let homeResponder: (any LocalResponder)?
    /// The CAs' profiles for the home page, made again only when the loaded CAs change.
    var homeCAs: (key: [String], cas: [SetupCA]) = ([], [])

    public init(env: GatewayEnvironment) {
        let devices = DeviceStore(files: env.files)
        let directory = ListenerDirectory()
        let setupBox = NIOLockedValueBox<EnrollmentSetup?>(nil)
        self.setupBox = setupBox
        setupEvents = SetupEvents(log: env.log)
        self.env = env
        self.devices = devices
        self.directory = directory
        keys = KeyCache(store: env.keys)
        engine = GatewayEngine(
            authorizer: DeviceListAuthorizer(devices: devices), connector: env.upstreamConnector,
            registry: ConnectionRegistry(now: env.now),
            log: EngineLogSink(log: env.log, devices: devices) { fingerprint, port in
                setupBox.withLockedValue { $0 }?.certificateSeen(fingerprint, port: port)
            }, now: env.now)
        listeners = ListenerSet(factory: env.listenerFactory { channel, binding in
            directory.initialize(channel, binding)
        })
        homeResponder = env.home ?? env.deviceAssets.map { [homeBoard] in
            HomeResponder(board: homeBoard, devices: devices, assets: $0, now: env.now)
        }
        setupEvents.whenClosed { [weak self] _ in Task { await self?.setupClosed() } }
    }

    // MARK: Loading

    /// At start, and on SIGHUP.
    public func start() async { await reload("start") }

    /// Reads the state again. Any failure opens nothing, and is tried again every 30 s.
    public func reload(_ why: String) async {
        if loading {
            loadAgain = why
            return
        }
        loading = true
        await beginEdit()
        var reason = why
        while true {
            lastLoadAttempt = env.now()
            env.log.event("loading the state (\(reason))")
            do {
                try await load()
            } catch {
                failClosed("\(error)")
            }
            guard let again = loadAgain else { break }
            loadAgain = nil
            reason = again
        }
        endEdit()
        loading = false
        await recompute()
        if case .refused = health { engine.registry.closeAll() }
    }

    private func load() async throws {
        let files = env.files
        if let why = env.installProblem { throw StartupRefusal.install(why) }
        do {
            try files.ensureFolders()
        } catch {
            throw StartupRefusal.state("\(error)")
        }
        let config: Config
        do {
            if let stored = try files.readConfig() {
                config = stored
            } else {
                config = Config.fresh(hostLabel: env.computerName() ?? "Mac")
                try files.writeConfig(config)
                env.log.event("a fresh config.json for \(config.hostLabel): no network is trusted yet")
            }
        } catch {
            throw StartupRefusal.config("\(error)")
        }
        // The list in memory is what's in force: read again, devices.json replaces it only if it has no change the
        // file lacks (a removal whose write failed, or one made meanwhile), so a reload never brings back a removed
        // device.
        let readAt = devices.changes
        let list: DeviceList
        do {
            list = try files.readDevices()
        } catch {
            throw StartupRefusal.devices("\(error)")
        }
        let hasDevices = !list.devices.isEmpty || !devices.list.devices.isEmpty
        let signer = try await loadSigner(hostLabel: config.hostLabel, hasDevices: hasDevices)
        if !devices.replace(with: list, readAt: readAt) {
            env.log.warning(
                "devices.json read again, but the device list in memory stays in force: it has changes the file "
                    + "doesn't have yet (written every 30 s until it can be)")
        }
        if self.signer?.fingerprint != signer.fingerprint || enrollment == nil {
            built = [:]
            makeEnrollment(signer: signer)
        }
        self.signer = signer
        self.config = config
        scannedFree = []
        conflicts = [:]
        health = .ready
        await loadCAs()
        engine.reauthorizeConnections()
    }

    /// Opens nothing, closes everything, says why. The caller recomputes, and then closes every connection.
    private func failClosed(_ reason: String) {
        if health != .refused(reason) { env.log.warning("nothing is open: \(reason)") }
        health = .refused(reason)
        closeSetup(.cancelled)
        config = nil
        signer = nil
        cas = [:]
        caProblems = [:]
        // Emptied, unless it has changes not on disk yet: those stay for when the state loads again.
        devices.replace(with: DeviceList())
        directory.set([:])
        built = [:]
    }

    /// The device signer: made on the first start; afterwards its key from the keychain and its issuer from
    /// device-signing/issuer.pem, checked to belong together.
    private func loadSigner(hostLabel: String, hasDevices: Bool) async throws -> DeviceSigner {
        let files = env.files
        let now = env.now()
        let key: (any SigningKey)?
        do {
            key = try await keys.load(.deviceSigning, timeout: env.options.keyTimeout)
        } catch {
            throw StartupRefusal.deviceSigning("it can't be read from the keychain: \(error)")
        }
        let pem: String?
        do {
            pem = try files.readText(files.paths.issuerCertificate)
        } catch {
            throw StartupRefusal.deviceSigning("device-signing/issuer.pem can't be read: \(error)")
        }
        do {
            switch (key, pem) {
            case (let key?, let pem?):
                do {
                    return try DeviceSigner(certificatePEM: pem, key: key, now: now)
                } catch {
                    throw StartupRefusal.deviceSigning("device-signing/issuer.pem doesn't go with its key: \(error)")
                }
            case (let key?, nil):
                let signer = try DeviceSigner.create(hostLabel: hostLabel, key: key, now: now)
                try files.writeText(try signer.certificate.pem(), to: files.paths.issuerCertificate)
                env.log.event("the device-signing issuer made again, for the key in the keychain")
                return signer
            case (nil, .some) where hasDevices:
                throw StartupRefusal.deviceSigning(
                    "it's missing from the keychain, so no enrolled device can be checked: remove devices.json and "
                        + "device-signing/issuer.pem to start again, then enroll each device again")
            case (nil, _):
                let key = try await createKey(.deviceSigning)
                let signer = try DeviceSigner.create(hostLabel: hostLabel, key: key, now: now)
                try files.writeText(try signer.certificate.pem(), to: files.paths.issuerCertificate)
                env.log.event("the device-signing key made, in the Secure Enclave, issuer \(signer.fingerprint.short)")
                return signer
            }
        } catch let refusal as StartupRefusal {
            throw refusal
        } catch {
            throw StartupRefusal.deviceSigning("\(error)")
        }
    }

    /// A new Secure Enclave key in the keychain. A stale item under the same account (a CA number never recorded in
    /// config.json, from a step that failed) is replaced.
    func createKey(_ account: KeyAccount) async throws -> any SigningKey {
        let store = env.keys
        let key = try await DedicatedThread.run("making \(account)", timeout: env.options.keyTimeout) { () throws -> any SigningKey in
            do {
                return try store.create(account)
            } catch KeyStoreError.exists {
                try store.delete(account)
                return try store.create(account)
            }
        }
        keys.keep(key, for: account)
        return key
    }

    /// Every active CA of config.json: loaded once, then kept while its record stays the same.
    func loadCAs() async {
        guard let config else { return }
        let active = config.activeCAs
        let numbers = Set(active.map(\.number))
        cas = cas.filter { numbers.contains($0.key) }
        caProblems = caProblems.filter { numbers.contains($0.key) }
        for record in active {
            if let loaded = cas[record.number], loaded.ca.record == record { continue }
            do {
                let loaded = try await loadCA(record)
                // The config may have moved on during the keychain's read.
                guard self.config?.activeCAs.contains(record) == true else { continue }
                cas[record.number] = loaded
                caProblems[record.number] = nil
                note("ca-\(record.number)", nil)
            } catch {
                caProblems[record.number] = "\(error)"
                note("ca-\(record.number)", "CA \(record.number) can't be used (\(error)): its addresses stay shut")
            }
        }
    }

    private func loadCA(_ record: CARecord) async throws -> LoadedCA {
        let files = env.files
        let n = record.number
        guard let key = try await keys.load(.ca(n), timeout: env.options.keyTimeout) else {
            throw CAProblem("its key isn't in the keychain (account ca-\(n))")
        }
        guard let pem = try files.readText(files.paths.caCertificate(n)) else { throw CAProblem("cas/\(n)/ca.pem is missing") }
        var loaded = LoadedCA(ca: try ServerCA(record: record, certificatePEM: pem, key: key, now: env.now()))
        if let certificate = try? files.readText(files.paths.serverCertificate(n)),
            let keyPEM = try? files.readText(files.paths.serverKey(n)),
            let identity = try? ServerIdentity(certificatePEM: certificate, keyPEM: keyPEM)
        {
            loaded.identity = identity
        }
        do {
            loaded.sightings = try files.readAddresses(ca: n)
        } catch {
            env.log.warning("cas/\(n)/addresses.json can't be read (\(error)): it starts again")
        }
        return loaded
    }

    struct CAProblem: Error, CustomStringConvertible {
        let description: String
        init(_ description: String) { self.description = description }
    }

    // MARK: Inputs

    /// The watcher's latest reading, read here, inside the actor: the tasks that carry its deliveries may run in any
    /// order, so each reads whatever is latest when it runs, and an older reading never lands after a newer one.
    public func networkChanged(latest: @Sendable () -> [InterfaceObservation]?) async {
        guard let observations = latest() else { return }
        await networkChanged(observations)
    }

    public func networkChanged(_ observations: [InterfaceObservation]) async {
        self.observations = observations
        await recompute()
    }

    // MARK: Edits, one at a time

    /// Changes to config.json and the CAs run one at a time: each reads the config as the last one left it, even
    /// across its waits on the keychain.
    func beginEdit() async {
        if editing {
            await withCheckedContinuation { editWaiters.append($0) }
        } else {
            editing = true
        }
    }

    func endEdit() {
        if editWaiters.isEmpty {
            editing = false
        } else {
            editWaiters.removeFirst().resume()
        }
    }

    // MARK: The plan into listeners

    /// Makes the listeners match the state, one run at a time. A call while one runs makes that run go again with
    /// whatever is current then, and returns once it's done: the latest state always wins.
    public func recompute() async {
        if recomputing {
            recomputeAgain = true
            await withCheckedContinuation { recomputeWaiters.append($0) }
            return
        }
        recomputing = true
        repeat {
            recomputeAgain = false
            await recomputeOnce()
        } while recomputeAgain
        recomputing = false
        let waiters = recomputeWaiters
        recomputeWaiters = []
        waiters.forEach { $0.resume() }
    }

    private func recomputeOnce() async {
        let now = env.now()
        guard !stopped, case .ready = health, let config, signer != nil else {
            plan = nil
            held = [:]
            directory.set([:])
            built = [:]
            homeBoard.publish(nil)
            await apply([])
            return
        }
        noteTrustChanges(config)
        let plan = config.exposurePlan(interfaces: observations)
        self.plan = plan
        let setup = setupBinding(plan)
        // What's no longer wanted closes first, connections included: nothing below (a signature, a scan) delays it.
        var stillWanted = plan.bindings
        if let setup { stillWanted.insert(setup) }
        let gone = listenerStatus.open.subtracting(stillWanted)
        if !gone.isEmpty { await apply(listenerStatus.open.subtracting(gone)) }
        let reopen = await updateCertificates(plan, now: now)
        // The state may have moved on while the certificates were signed off the actor: the next run applies what's
        // true then, and reopens what this one would have.
        if recomputeAgain {
            restart.formUnion(listenerStatus.open.filter { reopen.contains($0.ca) })
            return
        }
        // Listeners whose connections were set up with what's no longer good close first, connections included.
        let doomed = listenerStatus.open.filter { restart.contains($0) || reopen.contains($0.ca) }
        restart = []
        if !doomed.isEmpty { await apply(listenerStatus.open.subtracting(doomed)) }

        var wanted = plan.bindings
        if let setup { wanted.insert(setup) }
        scannedFree.formIntersection(wanted)
        conflicts = conflicts.filter { wanted.contains($0.key) }
        var held: [Binding: String] = [:]
        for b in wanted {
            if b.service == .home, homeResponder == nil {
                held[b] = "the device pages can't be loaded from the installed web folder, so there's no home page"
            } else if let c = cas[b.ca] {
                if c.tls == nil { held[b] = "CA \(b.ca) has no server certificate: \(c.issueProblem ?? "none issued yet")" }
            } else {
                held[b] = "CA \(b.ca) can't be used: \(caProblems[b.ca] ?? "it isn't loaded yet")"
            }
        }
        wanted.subtract(held.keys)

        // The open-port check (docs/DESIGN.md 5): before anything new opens, never in front of another app's port.
        let fresh = wanted.subtracting(listenerStatus.open).subtracting(scannedFree).subtracting(conflicts.keys)
        if !fresh.isEmpty {
            let waiting = lastScanFailure.map { now.timeIntervalSince($0) < env.options.retryInterval } ?? false
            let scanned = waiting ? false : await scan(fresh)
            // The state may have moved on during the scan: the next run applies what's true then.
            if recomputeAgain { return }
            if !scanned {
                for b in fresh {
                    held[b] = "the listening sockets can't be read (\(scanProblem ?? "?")), so it can't be told whether "
                        + "another app has port \(b.port): it's tried again every \(Int(env.options.retryInterval)) s"
                }
            }
        }
        for b in wanted { if let why = conflicts[b] { held[b] = why } }
        wanted.subtract(held.keys)
        for (b, why) in held.sorted(by: { $0.key.description < $1.key.description }) where self.held[b] != why {
            env.log.warning("listener held: \(named(b)): \(why)")
        }
        self.held = held
        await apply(buildListeners(wanted, config: config))
        publishHome(config)
    }

    /// The home page's board: the services that are on and where each is open, where home is open, every CA's
    /// profile.
    private func publishHome(_ config: Config) {
        let open = listenerStatus.open
        func addresses(_ ref: ServiceRef) -> [IPv4Address] { Array(Set(open.filter { $0.service == ref }.map(\.address))).sorted() }
        let loaded = cas.keys.sorted().compactMap { cas[$0]?.ca }
        let key = loaded.map { "\($0.number)-\($0.fingerprint.hex)" }
        if key != homeCAs.key {
            do {
                let context = try SetupContext(
                    hostLabel: config.hostLabel, hostID: Self.hostID(env.localHostName()), homePort: config.homePort, cas: loaded)
                homeCAs = (key, context.cas)
                note("home-cas", nil)
            } catch {
                homeCAs = (key, [])
                note("home-cas", "the CAs' profiles can't be made for the home page: \(error)")
            }
        }
        homeBoard.publish(HomeSnapshot(
            hostLabel: config.hostLabel, port: config.homePort,
            services: config.services.filter(\.enabled).map { HomeEntry(name: $0.name, port: $0.port, addresses: addresses(.service($0.id))) },
            addresses: addresses(.home), cas: homeCAs.cas))
    }

    /// The listener set, and what changed in the log.
    private func apply(_ bindings: Set<Binding>) async {
        let before = listenerStatus
        let after = await listeners.apply(bindings)
        for b in ListenerPlan.sorted(after.open.subtracting(before.open)) { env.log.event("listener opened: \(named(b))") }
        for b in ListenerPlan.sorted(before.open.subtracting(after.open)) { env.log.event("listener closed: \(named(b))") }
        for (b, why) in after.failed where before.failed[b] != why { env.log.warning("listener failed: \(named(b)): \(why)") }
        listenerStatus = after
    }

    /// Reads the listening sockets for the bindings about to open; false if they can't be read.
    private func scan(_ fresh: Set<Binding>) async -> Bool {
        do {
            let table = try await env.scanSockets()
            if scanProblem != nil { env.log.event("the listening sockets can be read again") }
            scanProblem = nil
            lastScanFailure = nil
            for b in fresh {
                if let s = table.conflict(for: b) {
                    let where_ = s.isWildcard ? "every address" : s.host
                    conflicts[b] = "another app listens on \(where_) at port \(b.port): \(table.name(of: s)) (pid \(s.pid))"
                } else {
                    scannedFree.insert(b)
                }
            }
            return true
        } catch {
            if scanProblem == nil {
                env.log.warning("the listening sockets can't be read (\(error)): nothing new opens until they can")
            }
            scanProblem = "\(error)"
            lastScanFailure = env.now()
            return false
        }
    }

    /// One GatewayListener per binding, kept while what it was built from stays the same. A new server certificate
    /// rebuilds its CA's listeners here: the sockets stay open, and new connections present it.
    private func buildListeners(_ bindings: Set<Binding>, config: Config) -> Set<Binding> {
        var next: [Binding: BuiltListener] = [:]
        for b in bindings {
            guard let c = cas[b.ca], let tls = c.tls, let (configuration, key) = configuration(for: b, config: config, tls: tls)
            else { continue }
            let fullKey = "\(c.generation)|\(key)"
            if let old = built[b], old.key == fullKey {
                next[b] = old
                continue
            }
            do {
                next[b] = BuiltListener(listener: try engine.listener(configuration), key: fullKey)
            } catch {
                note("build-\(b)", "the listener for \(named(b)) can't be set up: \(error)")
            }
        }
        built = next
        directory.set(next.mapValues(\.listener))
        return Set(next.keys)
    }

    /// A binding's listener configuration (docs/DESIGN.md 5, 10): a client certificate required everywhere but on
    /// the setup listener, plain http redirected, the service's own WebSocket switch. Nil if the binding no longer
    /// matches the config.
    func configuration(for b: Binding, config: Config, tls: GatewayTLSIdentity) -> (ListenerConfiguration, String)? {
        switch b.service {
        case .service(let id):
            guard let s = config.service(id: id), s.enabled, s.port == b.port else { return nil }
            var o = ServiceOptions(name: id, listenPort: s.port, target: .upstream(port: s.port))
            o.websocket = s.websocket
            o.maxBodyBytes = Service.maxBodyBytes
            o.responseTimeout = .seconds(Int64(Service.responseTimeoutSeconds))
            let c = ListenerConfiguration(service: o, clientCertificates: .required, plainHTTP: .redirectToHTTPS, tls: tls)
            return (c, "service|\(s.port)|\(s.websocket)")
        case .home:
            guard let home = homeResponder, b.port == config.homePort else { return nil }
            var o = ServiceOptions(name: "home", listenPort: b.port, target: .local(home))
            o.maxBodyBytes = 0
            return (ListenerConfiguration(service: o, clientCertificates: .required, plainHTTP: .redirectToHTTPS, tls: tls), "home")
        case .setup:
            return setupConfiguration(for: b, tls: tls)
        }
    }

    // MARK: Server certificates (docs/DESIGN.md 3)

    /// Per CA, before its listeners open and at every network change: the addresses present noted, and the
    /// certificate reissued when ServerCertificates' rules say so. The signatures run off the actor, all at once, each
    /// on a thread of its own within `signTimeout`: a Secure Enclave that stalls holds neither the actor nor this
    /// recompute past the deadline, and leaves its CA with an issue problem for the 30 s retry. Returns the CAs whose
    /// old certificate is no good at all (another issuer, outside the ranges, expired): their listeners reopen,
    /// connections included.
    private func updateCertificates(_ plan: ExposurePlan, now: Date) async -> Set<Int> {
        let present = Dictionary(grouping: plan.places, by: \.ca).mapValues { $0.map(\.address).sorted() }
        var reopen = Set<Int>()
        var jobs: [IssueJob] = []
        for n in cas.keys.sorted() {
            guard var c = cas[n] else { continue }
            let here = present[n] ?? []
            // Present until now; then whatever is present from now on.
            c.sightings.note(c.lastPresent, at: now)
            let new = here.contains { c.sightings.lastSeen($0) == nil }
            let before = c.sightings
            c.lastPresent = here
            if let wanted = ServerCertificates.plan(current: c.identity, ca: c.ca, present: here, sightings: &c.sightings, now: now) {
                jobs.append(IssueJob(number: n, ca: c.ca, generation: c.generation, plan: wanted, before: before, new: new))
            } else {
                do {
                    if c.tls == nil, let identity = c.identity { c.tls = try makeTLS(identity) }
                    c.issueProblem = nil
                    note("issue-\(n)", nil)
                } catch {
                    notIssued(&c, n, error, now: now, reopen: &reopen)
                }
                writeSightingsIfDue(&c, n, before: before, new: new, issued: false, now: now)
            }
            cas[n] = c
        }
        guard !jobs.isEmpty else { return reopen }
        let results = await sign(jobs, now: now)
        for (job, result) in zip(jobs, results) {
            let n = job.number
            // The CA may have been replaced, removed or reloaded meanwhile: then this result is no one's.
            guard var c = cas[n], c.ca.fingerprint == job.ca.fingerprint, c.generation == job.generation else { continue }
            do {
                let identity = try result.get()
                let files = env.files
                try files.writeText(try identity.certificate.pem(), to: files.paths.serverCertificate(n))
                try files.writeText(identity.privateKeyPEM, to: files.paths.serverKey(n))
                let tls = try makeTLS(identity)
                if c.identity != nil, job.plan.reasons.contains(where: Self.oldOneIsNoGood) { reopen.insert(n) }
                ServerCertificates.issued(sightings: &c.sightings, now: now)
                c.identity = identity
                c.tls = tls
                c.generation += 1
                c.issueProblem = nil
                note("issue-\(n)", nil)
                let names = (identity.addresses ?? []).map(\.description).joined(separator: ", ")
                env.log.event(
                    "server certificate issued for CA \(n), naming \(names), "
                        + "\((try? identity.certificate.sha256().short) ?? "?"): "
                        + job.plan.reasons.map(\.description).joined(separator: "; "))
            } catch {
                notIssued(&c, n, error, now: now, reopen: &reopen)
            }
            writeSightingsIfDue(&c, n, before: job.before, new: job.new, issued: c.generation != job.generation, now: now)
            cas[n] = c
        }
        return reopen
    }

    /// Signs each job's certificate on a thread of its own, all at once, each within `signTimeout`. A CA whose last
    /// signature outlived its deadline isn't signed for again until that one ends: a stalled Secure Enclave costs one
    /// thread per CA, not one per retry.
    private func sign(_ jobs: [IssueJob], now: Date) async -> [Result<ServerIdentity, any Error>] {
        let timeout = env.options.signTimeout
        let signing = self.signing
        return await withTaskGroup(of: (Int, Result<ServerIdentity, any Error>).self) { group in
            for (i, job) in jobs.enumerated() {
                let (n, ca, addresses) = (job.number, job.ca, job.plan.addresses)
                group.addTask {
                    guard signing.withLockedValue({ $0.insert(n).inserted }) else { return (i, .failure(StillSigning(number: n))) }
                    do {
                        let identity = try await DedicatedThread.run("signing CA \(n)'s server certificate", timeout: timeout) {
                            defer { signing.withLockedValue { _ = $0.remove(n) } }
                            return try ServerCertificates.issue(ca: ca, addresses: addresses, now: now)
                        }
                        return (i, .success(identity))
                    } catch {
                        return (i, .failure(error))
                    }
                }
            }
            var results = [Result<ServerIdentity, any Error>](repeating: .failure(StillSigning(number: 0)), count: jobs.count)
            for await (i, result) in group { results[i] = result }
            return results
        }
    }

    /// A certificate that couldn't be issued (or made usable): the old one serves on while it's still good; one that
    /// isn't keeps the CA's listeners shut. Tried again every 30 s.
    private func notIssued(_ c: inout LoadedCA, _ n: Int, _ error: any Error, now: Date, reopen: inout Set<Int>) {
        c.issueProblem = "\(error)"
        note("issue-\(n)", "CA \(n)'s server certificate can't be issued (\(error)): tried again every 30 s")
        let reasons = ServerCertificates.reissueReasons(current: c.identity?.certificate, ca: c.ca, present: [], now: now)
        if reasons.contains(where: Self.oldOneIsNoGood) || c.identity == nil {
            c.tls = nil
            reopen.insert(n)
        }
    }

    /// addresses.json, when the sightings changed and a new address or a new certificate needs it now, or it's due.
    private func writeSightingsIfDue(
        _ c: inout LoadedCA, _ n: Int, before: AddressSightings, new: Bool, issued: Bool, now: Date
    ) {
        if c.sightings != before, new || issued
            || now.timeIntervalSince(c.sightingsWritten ?? .distantPast) >= env.options.sightingsInterval
        {
            writeSightings(&c, n, now: now)
        }
    }

    static func oldOneIsNoGood(_ r: ReissueReason) -> Bool {
        switch r {
        case .otherIssuer, .outsideRanges, .expired, .notYetValid, .none: return true
        case .newAddresses, .aged: return false
        }
    }

    private func writeSightings(_ c: inout LoadedCA, _ n: Int, now: Date) {
        do {
            try env.files.writeAddresses(c.sightings, ca: n)
            c.sightingsWritten = now
            note("addresses-\(n)", nil)
        } catch {
            note("addresses-\(n)", "cas/\(n)/addresses.json can't be written: \(error)")
        }
    }

    /// Every few minutes: the addresses present, as seen now, so the 24 hours of a reissue count from when each was
    /// last there, across restarts.
    func refreshSightings(now: Date) {
        for n in cas.keys.sorted() {
            guard var c = cas[n] else { continue }
            c.sightings.note(c.lastPresent, at: now)
            if now.timeIntervalSince(c.sightingsWritten ?? .distantPast) >= env.options.sightingsInterval {
                writeSightings(&c, n, now: now)
            }
            cas[n] = c
        }
    }

    func makeTLS(_ identity: ServerIdentity) throws -> GatewayTLSIdentity {
        guard let signer else { throw CAProblem("there's no device signer") }
        return GatewayTLSIdentity(
            certificateChain: [try NIOSSLCertificate(bytes: try identity.certificate.derBytes(), format: .der)],
            privateKey: try NIOSSLPrivateKey(bytes: Array(identity.privateKeyPEM.utf8), format: .pem),
            deviceSigner: signer.certificate)
    }

    // MARK: Periodic work

    /// Every few seconds (Serve's loop): retries every 30 s; a server certificate due by the clock alone; once a
    /// minute the device list's last-seen times and the expired devices' connections.
    public func tick() async {
        let now = env.now()
        if case .refused = health {
            if let last = lastLoadAttempt, now.timeIntervalSince(last) >= env.options.retryInterval {
                await reload("trying again")
            }
            return
        }
        guard case .ready = health else { return }
        tickSetup(now: now)
        removeOrphan()
        var again = setupNeedsRecompute()
        if now.timeIntervalSince(lastRetry ?? .distantPast) >= env.options.retryInterval {
            lastRetry = now
            if !caProblems.isEmpty {
                await loadCAs()
                again = true
            }
            if cas.values.contains(where: { $0.issueProblem != nil }) || lastScanFailure != nil { again = true }
            if devices.unsaved.0 { saveDevices() }
        }
        if certificateDueByTheClock(now: now) { again = true }
        if now.timeIntervalSince(lastMinute ?? .distantPast) >= env.options.minuteInterval {
            lastMinute = now
            saveDevices()
            let closed = engine.reauthorizeConnections()
            if closed > 0 { env.log.event("closed \(closed) connection\(closed == 1 ? "" : "s") of expired devices") }
            refreshSightings(now: now)
        }
        if again { await recompute() }
    }

    /// Whether a CA's server certificate must be reissued by the clock alone (300 of its 397 days, expired, or not
    /// valid yet) while one of its addresses is present: no network event comes for that, and only a recompute
    /// reissues. A CA with an issue problem is left to the 30 s retry.
    func certificateDueByTheClock(now: Date) -> Bool {
        cas.values.contains { c in
            guard c.issueProblem == nil, !c.lastPresent.isEmpty, let certificate = c.identity?.certificate else { return false }
            return ServerCertificates.reissueReasons(current: certificate, ca: c.ca, present: [], now: now).contains {
                $0 == .aged || $0 == .expired || $0 == .notYetValid
            }
        }
    }

    func saveDevices() {
        do {
            try devices.save()
            note("devices", nil)
        } catch {
            note("devices", "devices.json can't be written (\(error)): tried again every 30 s")
        }
    }

    /// Closes everything, for SIGTERM.
    public func shutdown() async {
        stopped = true
        closeSetup(.cancelled)
        if let app = setupEvents.detach() {
            app.send(.closed(why: "the daemon stopped"))
            app.close()
        }
        directory.set([:])
        await recompute()
        engine.registry.closeAll()
        saveDevices()
        env.log.event("stopped")
    }

    // MARK: The log

    /// Logs `text` as a warning once, until it changes; nil says the problem is gone.
    func note(_ subject: String, _ text: String?) {
        guard logged[subject] != text else { return }
        if let text { env.log.warning(text) }
        logged[subject] = text
    }

    /// "trust changed: Office Wi-Fi (en0 · Wi-Fi) 10.20.30.15: trusted, network office-wifi, on Office Wi-Fi
    /// (WPA2_PSK)", one line per change, by the label the page shows; "trust changed: … is gone" by its last one.
    private func noteTrustChanges(_ config: Config) {
        var now: [String: TrustVerdict] = [:]
        var labels: [String: String] = [:]
        for o in observations {
            let v = config.trust(of: o)
            let f = InterfaceFacts(o, v)
            now[o.bsdName] = v
            labels[o.bsdName] = InterfaceLabel.text(f)
            if lastVerdicts[o.bsdName] != v {
                env.log.event("trust changed: " + InterfaceLabel.trustLine(f, trusted: v.isTrusted, reason: v.reason))
            }
        }
        for name in Set(lastVerdicts.keys).subtracting(now.keys).sorted() {
            env.log.event("trust changed: \(lastLabels[name] ?? name) is gone")
        }
        lastVerdicts = now
        lastLabels = labels
    }

    /// An interface's label as the page shows it now; "not present (en8)" once it's gone.
    func label(of bsd: String) -> String {
        guard let o = observations.first(where: { $0.bsdName == bsd }) else { return InterfaceLabel.absent(bsd) }
        let rules = config ?? Config.fresh(hostLabel: "Mac")
        return InterfaceLabel.text(InterfaceFacts(o, rules.trust(of: o)))
    }

    /// A listener as the log names it: "service notes on 10.20.30.15:4280 · Office Wi-Fi (en0 · Wi-Fi)".
    func named(_ b: Binding) -> String {
        "\(b.service) on " + InterfaceLabel.at("\(b.address):\(b.port)", label(of: b.interface))
    }
}
