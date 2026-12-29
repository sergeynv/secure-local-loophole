// Test support for the daemon: the environment's fakes (keys in memory, a listener factory that opens nothing, a
// scanner, a clock), sample networks from documentation-style private ranges, and a TLS client over EmbeddedChannels
// for what must be checked on a connection. No socket anywhere: a sandbox can't listen.

import Crypto
import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOSSL
import SLLAdmin
import SLLCerts
@testable import SLLCore
@testable import SLLDaemon
import SLLNet
@testable import SLLProxy
import SLLSetup
import SLLWeb
import X509
import XCTest

// MARK: Fakes

/// Keys in memory. Loads can be made to fail, or to hang until released.
final class MemoryKeyStore: KeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: any SigningKey] = [:]
    /// While set, `create` makes this key, for any account: a key made to stall.
    var nextCreated: (any SigningKey)?
    private var failures: [String: Int] = [:]
    private(set) var loads = 0
    private(set) var creates = 0
    private(set) var deletes: [String] = []
    /// While set, every load waits on it.
    var gate: DispatchSemaphore?

    func has(_ account: KeyAccount) -> Bool { lock.withLock { keys[account.account] != nil } }

    /// The next `times` loads of `account` throw.
    func failLoads(_ account: KeyAccount, times: Int) { lock.withLock { failures[account.account] = times } }

    @discardableResult
    func put<Key: SigningKey>(_ account: KeyAccount, _ key: Key) -> Key {
        lock.withLock { keys[account.account] = key }
        return key
    }

    @discardableResult
    func put(_ account: KeyAccount) -> SoftwareSigningKey { put(account, SoftwareSigningKey()) }

    func load(_ account: KeyAccount) throws -> (any SigningKey)? {
        if let gate = lock.withLock({ gate }) { gate.wait() }
        return try lock.withLock {
            loads += 1
            if let n = failures[account.account], n > 0 {
                failures[account.account] = n - 1
                throw KeyStoreError.unusable("the keychain is locked (a test)")
            }
            return keys[account.account]
        }
    }

    func create(_ account: KeyAccount) throws -> any SigningKey {
        try lock.withLock {
            if keys[account.account] != nil { throw KeyStoreError.exists("\(account)") }
            creates += 1
            let key = nextCreated ?? SoftwareSigningKey()
            keys[account.account] = key
            return key
        }
    }

    func delete(_ account: KeyAccount) throws {
        lock.withLock {
            keys[account.account] = nil
            deletes.append(account.account)
        }
    }
}

/// A key whose signatures can be made to stall, as a Secure Enclave that doesn't answer would: while stalled, every
/// signature (every read of `certificateKey`, which swift-certificates signs through) waits until `release()`.
final class StallingSigningKey: SigningKey, @unchecked Sendable {
    private let base = SoftwareSigningKey()
    private let condition = NSCondition()
    private var stalled = false
    private var waits = 0

    var certificateKey: Certificate.PrivateKey {
        condition.withLock {
            if stalled { waits += 1 }
            while stalled { condition.wait() }
        }
        return base.certificateKey
    }

    func stall() { condition.withLock { stalled = true } }

    func release() {
        condition.withLock {
            stalled = false
            condition.broadcast()
        }
    }

    /// How many signatures have stalled so far.
    var stalls: Int { condition.withLock { waits } }
}

/// Waits, without blocking a thread, until `condition` holds; false if it doesn't within `timeout`.
func eventually(timeout: TimeInterval = 5, _ condition: () async -> Bool) async -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if await condition() { return true }
        try? await Task.sleep(for: .milliseconds(5))
    }
    return await condition()
}

/// Opens nothing: records what would be open.
final class FakeListenerFactory: ListenerFactory, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var opened: [Binding] = []
    private(set) var closed: [Binding] = []
    var failing: Set<Binding> = []

    struct BindFailed: Error, CustomStringConvertible {
        var description: String { "address in use (a test)" }
    }

    final class Listener: OpenListener, @unchecked Sendable {
        let binding: Binding
        let factory: FakeListenerFactory
        init(binding: Binding, factory: FakeListenerFactory) {
            self.binding = binding
            self.factory = factory
        }
        func close() async { factory.lock.withLock { factory.closed.append(binding) } }
    }

    func open(_ binding: Binding, isWanted: @escaping @Sendable (Binding) -> Bool) async throws -> any OpenListener {
        try lock.withLock {
            if failing.contains(binding) { throw BindFailed() }
            opened.append(binding)
        }
        return Listener(binding: binding, factory: self)
    }

    var openCount: Int { lock.withLock { opened.count } }
    var closedBindings: [Binding] { lock.withLock { closed } }
}

/// The socket scan, answered from a table or a failure, counted.
final class FakeScanner: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var calls = 0
    var failure: String?
    var sockets: [ListeningSocket] = []

    func scan() throws -> SocketTable {
        try lock.withLock {
            calls += 1
            if let failure { throw SocketTableFailure(failure) }
            return SocketTable(sockets: sockets, ownPID: 4242)
        }
    }

    var count: Int { lock.withLock { calls } }
}

final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current = Date()
    var now: Date { lock.withLock { current } }
    func advance(_ seconds: TimeInterval) { lock.withLock { current = current.addingTimeInterval(seconds) } }
}

// MARK: Sample networks

enum Net {
    static func ip(_ s: String) -> IPv4Address { try! IPv4Address(s) }
    static func cidr(_ s: String) -> IPv4CIDR { try! IPv4CIDR(s) }

    static func wifi(
        _ address: String = "10.20.30.15", subnet: String = "10.20.30.0/23", ssid: String = "Office Wi-Fi",
        security: String = "WPA2_PSK", router: String = "10.20.30.1", bsd: String = "en0", index: UInt32 = 15
    ) -> InterfaceObservation {
        InterfaceObservation(
            bsdName: bsd, index: index, kind: .wifi, label: "Wi-Fi", ipv4: ip(address), subnet: cidr(subnet),
            viaDHCP: true, router: ip(router), ssid: ssid, security: security)
    }

    static func ethernet(
        _ address: String = "10.20.40.15", subnet: String = "10.20.40.0/23", router: String = "10.20.40.1",
        routerMAC: String? = "aa:bb:cc:dd:ee:ff", bsd: String = "en8", index: UInt32 = 28
    ) -> InterfaceObservation {
        InterfaceObservation(
            bsdName: bsd, index: index, kind: .ethernet, label: "USB 10/100/1000 LAN", ipv4: ip(address),
            subnet: cidr(subnet), viaDHCP: true, router: ip(router), routerMAC: routerMAC.map { try! HardwareAddress($0) })
    }

    static let wifiRule = NetworkRule(id: "office-wifi", kind: .wifi, subnet: cidr("10.20.30.0/23"), ssid: "Office Wi-Fi", security: "PSK|SAE")
    static let ethernetRule = NetworkRule(id: "ethernet-en8", kind: .ethernet, subnet: cidr("10.20.40.0/23"), routerIn: cidr("10.20.40.1/32"))
    static let notes = Service(id: "notes", name: "Notes", port: 4280)
}

// MARK: A gateway in memory

final class TestDaemon {
    let directory: URL
    let paths: StatePaths
    let files: StateStore
    let keys: MemoryKeyStore
    let factory = FakeListenerFactory()
    let scanner = FakeScanner()
    let clock: TestClock
    let log = GatewayLog(file: nil)
    var options = GatewayOptions()
    var setupApp: (any SetupAppService)?
    var deviceAssets: WebAssets?
    var location: (any LocationAccess)?
    var locationRequest: (any LocationRequestLaunching)?
    var interfaceOrder: @Sendable () -> [String] = { [] }
    private let owns: Bool
    private var made: Gateway?

    convenience init() throws {
        try self.init(
            directory: FileManager.default.temporaryDirectory.appendingPathComponent("sll-daemon-tests-\(UUID().uuidString)"),
            keys: MemoryKeyStore(), clock: TestClock(), owns: true)
    }

    /// Another daemon over the same state folder and keychain: a restart.
    convenience init(sharing other: TestDaemon) throws {
        try self.init(directory: other.directory, keys: other.keys, clock: other.clock, owns: false)
    }

    init(directory: URL, keys: MemoryKeyStore, clock: TestClock, owns: Bool) throws {
        self.directory = directory
        self.keys = keys
        self.clock = clock
        self.owns = owns
        paths = StatePaths(directory: directory.appendingPathComponent("state"), logDirectory: directory.appendingPathComponent("logs"))
        files = StateStore(paths: paths)
        options.keyTimeout = 5
    }

    deinit { if owns { try? FileManager.default.removeItem(at: directory) } }

    var gateway: Gateway {
        if let made { return made }
        let factory = self.factory
        let scanner = self.scanner
        let clock = self.clock
        let g = Gateway(env: GatewayEnvironment(
            files: files, keys: keys, computerName: { "Example MacBook Pro" }, localHostName: { "Example-MacBook-Pro" },
            interfaceOrder: interfaceOrder, listenerFactory: { _ in factory }, log: log, now: { clock.now },
            scanSockets: { try scanner.scan() },
            setupApp: setupApp ?? LaunchedSetupApp(), deviceAssets: deviceAssets, enrollmentOffload: { $0() },
            location: location, locationRequest: locationRequest, options: options))
        made = g
        return g
    }

    /// config.json with these rules, services and a CA per entry of `cas`, each made as a trust step would make it,
    /// with a software key, or the one `keys` gives for its number.
    func seed(rules: [NetworkRule], services: [Service] = [Net.notes], cas: [[String]], keys caKeys: [Int: any SigningKey] = [:]) throws {
        var config = Config.fresh(hostLabel: "Example MacBook Pro")
        config.rules = rules
        config.services = services
        try files.ensureFolders()
        for (i, ranges) in cas.enumerated() {
            let record = CARecord(number: i + 1, ranges: ranges.map(Net.cidr))
            let key: any SigningKey = caKeys[record.number].map { keys.put(.ca(record.number), $0) } ?? keys.put(.ca(record.number))
            let ca = try ServerCA.create(record: record, hostLabel: config.hostLabel, key: key, now: clock.now)
            try files.writeText(try ca.certificate.pem(), to: paths.caCertificate(record.number))
            config.cas.append(record)
            config.nextCANumber = record.number + 1
        }
        try files.writeConfig(config)
    }

    func lines(_ containing: String) -> [String] { log.recent.filter { $0.contains(containing) } }

    func serverCertificate(ca n: Int) throws -> Certificate? {
        try files.readText(paths.serverCertificate(n)).map { try Certificate(pemEncoded: $0) }
    }
}

extension Gateway {
    func open() -> Set<Binding> { listenerStatus.open }
    func device() -> DeviceSigner? { signer }
    func loadedCA(_ n: Int) -> ServerCA? { cas[n]?.ca }
}

func binding(_ service: ServiceRef, _ o: InterfaceObservation, port: Int, ca: Int) -> Binding {
    Binding(service: service, port: port, interface: o.bsdName, interfaceIndex: o.index!, address: o.ipv4!, ca: ca)
}

// MARK: A device over TLS, in memory

/// One device connection to one of the gateway's listeners, over EmbeddedChannels on one loop.
final class DeviceConnection {
    let loop = EmbeddedEventLoop()
    let server: EmbeddedChannel
    let client: EmbeddedChannel
    var received = ByteBuffer()

    init(listener: GatewayListener, local: SocketAddress, certificate: Certificate, key: P256.Signing.PrivateKey) throws {
        server = EmbeddedChannel(loop: loop)
        server.localAddress = local
        server.remoteAddress = try SocketAddress(ipAddress: "10.20.30.40", port: 50123)
        try listener.configure(server)
        try server.connect(to: server.remoteAddress!).wait()

        var c = TLSConfiguration.makeClientConfiguration()
        c.trustRoots = .certificates([])
        c.certificateVerification = .none
        c.certificateChain = [.certificate(try NIOSSLCertificate(bytes: try certificate.derBytes(), format: .der))]
        c.privateKey = .privateKey(try NIOSSLPrivateKey(bytes: Array(key.pemRepresentation.utf8), format: .pem))
        client = EmbeddedChannel(loop: loop)
        try client.pipeline.syncOperations.addHandler(try NIOSSLClientHandler(context: NIOSSLContext(configuration: c), serverHostname: nil))
        try client.connect(to: local).wait()
        pump()
    }

    func pump() {
        for _ in 0..<1000 {
            loop.run()
            var moved = false
            while let data = try? client.readOutbound(as: IOData.self) {
                guard case .byteBuffer(let b) = data, b.readableBytes > 0 else { continue }
                moved = true
                if server.isActive { _ = try? server.writeInbound(b) }
            }
            while let data = try? server.readOutbound(as: IOData.self) {
                guard case .byteBuffer(let b) = data, b.readableBytes > 0 else { continue }
                moved = true
                if client.isActive { _ = try? client.writeInbound(b) }
            }
            loop.run()
            while var b = try? client.readInbound(as: ByteBuffer.self) { received.writeBuffer(&b) }
            if !moved { break }
        }
    }

    func send(_ text: String) {
        _ = try? client.writeOutbound(ByteBuffer(string: text))
        pump()
    }

    deinit {
        client.close(promise: nil)
        server.close(promise: nil)
        pump()
        loop.advanceTime(by: .hours(1))
        loop.run()
    }
}
