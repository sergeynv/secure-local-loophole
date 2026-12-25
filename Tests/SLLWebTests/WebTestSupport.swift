// Test support for the device pages: the real engine and responder, the CAs and device signer from SLLCerts, a fake
// issuer and device list, all in memory. Adapted from smgw's Tests/SMGWebTests/WebTestSupport.swift, and from
// SLLProxyTests' TestSupport.swift (test targets can't import each other).
//
// A sandbox can't listen on any socket, so every connection is a pair of EmbeddedChannels on one EmbeddedEventLoop:
// the device (a TLS client, or plain), and the engine's accepted channel, set up by the real `GatewayListener`.
// `pump()` carries the bytes. The issuer runs inline, on the test's thread.
//
// The device's TLS configuration sets explicit trust roots on purpose: with the system's, NIOSSL on Darwin verifies
// the server on a dispatch queue, and a synchronous pump stops before it's done (see SLLProxyTests' TestSupport).

import Crypto
import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOHTTP1
import NIOSSL
import SLLCerts
import SLLCore
import SLLProxy
@testable import SLLWeb
import X509
import XCTest

// MARK: Fixtures

/// One Mac, laid out as docs/DESIGN.md 3 has it: CA 1 names Wi-Fi's and Ethernet's subnets, trusted together; CA 2
/// names a subnet trusted later. Made once.
final class MacFixture: @unchecked Sendable {
    static let shared = try! MacFixture()

    let hostLabel = "Example MacBook Pro"
    let hostID = "Example-MacBook-Pro"
    static let wifi = ip("10.20.30.15")
    static let ethernet = ip("10.20.40.15")
    /// The office's network, in CA 2's subnet.
    static let office = ip("10.20.60.9")
    /// An address of the Mac that no CA covers.
    static let uncovered = ip("192.168.7.20")
    /// The device, on the Wi-Fi's subnet, and on the office's.
    static let device = "10.20.30.40"
    static let officeDevice = "10.20.60.40"

    let ca1: ServerCA
    let ca2: ServerCA
    let signer: DeviceSigner
    /// The setup listener's TLS identity on an address of CA 1, and of CA 2: two server certificates, one signer.
    let tls1: GatewayTLSIdentity
    let tls2: GatewayTLSIdentity

    static func ip(_ s: String) -> IPv4Address { try! IPv4Address(s) }
    static func cidr(_ s: String) -> IPv4CIDR { try! IPv4CIDR(s) }

    init() throws {
        ca1 = try ServerCA.create(
            record: CARecord(number: 1, ranges: [Self.cidr("10.20.30.0/23"), Self.cidr("10.20.40.0/23")]),
            hostLabel: hostLabel, key: SoftwareSigningKey())
        ca2 = try ServerCA.create(
            record: CARecord(number: 2, ranges: [Self.cidr("10.20.60.0/23")]), hostLabel: hostLabel,
            key: SoftwareSigningKey())
        let signer = try DeviceSigner.create(hostLabel: hostLabel, key: SoftwareSigningKey())
        self.signer = signer
        tls1 = try Self.tls(ca1, [Self.wifi, Self.ethernet], signer: signer)
        tls2 = try Self.tls(ca2, [Self.office], signer: signer)
    }

    /// A listener's TLS identity at `addresses`: the CA's server certificate for them, and the device signer.
    static func tls(_ ca: ServerCA, _ addresses: [IPv4Address], signer: DeviceSigner) throws -> GatewayTLSIdentity {
        let server = try ServerCertificates.issue(ca: ca, addresses: addresses)
        return GatewayTLSIdentity(
            certificateChain: [try NIOSSLCertificate(bytes: try server.certificate.derBytes(), format: .der)],
            privateKey: try NIOSSLPrivateKey(bytes: Array(server.privateKeyPEM.utf8), format: .pem),
            deviceSigner: signer.certificate)
    }

    func context(cas: [ServerCA]? = nil, hostLabel: String? = nil) throws -> SetupContext {
        try SetupContext(hostLabel: hostLabel ?? self.hostLabel, hostID: hostID, cas: cas ?? [ca1, ca2])
    }

    /// A device certificate from this Mac's signer, with its key, as a TLS client presents it.
    func deviceIdentity(_ name: String) throws -> ClientIdentityFixture {
        let key = P256.Signing.PrivateKey()
        let certificate = try signer.issueDevice(name: name, publicKey: .init(key.publicKey))
        return ClientIdentityFixture(certificateDER: try certificate.derBytes(), key: key)
    }
}

/// A device identity, as a TLS client presents it.
struct ClientIdentityFixture {
    let certificateDER: [UInt8]
    let key: P256.Signing.PrivateKey

    var fingerprint: SHA256Fingerprint { SHA256Fingerprint(of: certificateDER) }
    var engineFingerprint: CertificateFingerprint { CertificateFingerprint(derBytes: certificateDER) }
}

/// A clock the tests move.
final class TestClock: @unchecked Sendable {
    private let box: NIOLockedValueBox<Date>
    init(_ start: Date = Date(timeIntervalSinceReferenceDate: Date().timeIntervalSinceReferenceDate.rounded(.down))) {
        box = NIOLockedValueBox(start)
    }
    var now: Date { box.withLockedValue { $0 } }
    func advance(_ seconds: TimeInterval) { box.withLockedValue { $0 = $0.addingTimeInterval(seconds) } }
}

final class RecordingEvents: SetupEventSink, @unchecked Sendable {
    private let box = NIOLockedValueBox([SetupEvent]())
    func setupEvent(_ event: SetupEvent) { box.withLockedValue { $0.append(event) } }
    var all: [SetupEvent] { box.withLockedValue { $0 } }
}

final class RecordingLog: ProxyLogSink, @unchecked Sendable {
    private let box = NIOLockedValueBox([ProxyLogEvent]())
    func record(_ event: ProxyLogEvent) { box.withLockedValue { $0.append(event) } }
    var lines: [String] { box.withLockedValue { $0.map(\.line) } }
}

/// The device list, in memory: the daemon's part, faked.
final class FakeAuthorizer: DeviceAuthorizer, @unchecked Sendable {
    private let entries = NIOLockedValueBox([CertificateFingerprint: DeviceAuthorization]())

    func enroll(_ fingerprint: SHA256Fingerprint, id: String, name: String) {
        let fp = CertificateFingerprint(hexBytes: fingerprint.bytes)
        entries.withLockedValue { $0[fp] = .authorized(DeviceIdentity(id: id, name: name)) }
    }

    func remove(_ fingerprint: SHA256Fingerprint) {
        _ = entries.withLockedValue { $0.removeValue(forKey: CertificateFingerprint(hexBytes: fingerprint.bytes)) }
    }

    func authorization(forCertificateSHA256 fingerprint: CertificateFingerprint, at date: Date) -> DeviceAuthorization {
        entries.withLockedValue { $0[fingerprint] ?? .unknown }
    }
}

extension CertificateFingerprint {
    /// The engine's form of a fingerprint SLLCore holds.
    init(hexBytes bytes: [UInt8]) {
        self.init(hex: bytes.map { String(format: "%02x", $0) }.joined())!
    }
}

/// The daemon's issuer, faked: it records each request and adds the device to the fake list. By default it makes a
/// device certificate from the Mac's signer and keeps its key (so a test can present it), with a stand-in PKCS#12 in
/// the profile; `real` makes a real identity with `DeviceSigner.issueDeviceIdentity`, through /usr/bin/openssl.
final class FakeIssuer: EnrollmentIssuer, @unchecked Sendable {
    struct Failure: Error {}
    struct Contents {
        var requests: [EnrollmentRequest] = []
        var enrolled: [EnrolledDevice] = []
        /// By device id, for the fast kind: what the device would present.
        var identities: [String: ClientIdentityFixture] = [:]
        var fail = false
        var real = false
    }

    let mac: MacFixture
    let authorizer: FakeAuthorizer
    private let box = NIOLockedValueBox(Contents())

    init(mac: MacFixture, authorizer: FakeAuthorizer) {
        self.mac = mac
        self.authorizer = authorizer
    }

    var contents: Contents { box.withLockedValue { $0 } }
    func change(_ body: (inout Contents) -> Void) { box.withLockedValue { body(&$0) } }

    func enroll(_ request: EnrollmentRequest) throws -> EnrolledDevice {
        let (fail, real) = box.withLockedValue { c -> (Bool, Bool) in
            c.requests.append(request)
            return (c.fail, c.real)
        }
        if fail { throw Failure() }
        let device: EnrolledDevice
        var identity: ClientIdentityFixture?
        if real {
            device = EnrolledDevice(try mac.signer.issueDeviceIdentity(name: request.name, hostID: mac.hostID))
        } else {
            let made = try mac.deviceIdentity(request.name)
            let id = DeviceID.random()
            let profile = try Profiles.identityProfile(
                hostLabel: mac.hostLabel, hostID: mac.hostID, deviceID: id, deviceName: request.name,
                pkcs12: Data("a stand-in PKCS#12".utf8), password: .random())
            device = EnrolledDevice(deviceID: id, name: request.name, fingerprint: made.fingerprint, profile: profile)
            identity = made
        }
        // Memory first, as the daemon does: from here on the device is enrolled.
        authorizer.enroll(device.fingerprint, id: device.deviceID.rawValue, name: device.name)
        box.withLockedValue { c in
            c.enrolled.append(device)
            if let identity { c.identities[device.deviceID.rawValue] = identity }
        }
        return device
    }
}

// MARK: The harness

/// One Mac's setup listener, on every address a test uses, with a setup started on the Wi-Fi address.
final class WebHarness {
    let mac = MacFixture.shared
    let loop = EmbeddedEventLoop()
    let clock = TestClock()
    let events = RecordingEvents()
    let log = RecordingLog()
    let authorizer = FakeAuthorizer()
    let issuer: FakeIssuer
    let engine: GatewayEngine
    let setup: EnrollmentSetup
    let responder: SetupResponder
    let context: SetupContext
    /// The setup listener on an address of CA 1, and of CA 2, as the daemon would open it there.
    let listener1: GatewayListener
    let listener2: GatewayListener
    /// The CSRF token the last enroll page of the current setup carried, on any connection.
    var lastCSRF: String?
    private(set) var code: EnrollmentCode!
    /// Every byte any device received, across the harness's life: heads and bodies.
    var wire: [UInt8] = []
    private var connections: [Connection] = []

    init(
        limits: SetupLimits = SetupLimits(), context: SetupContext? = nil, start: IPv4Address? = MacFixture.wifi
    ) throws {
        issuer = FakeIssuer(mac: mac, authorizer: authorizer)
        let clock = self.clock
        var connectionLimits = ConnectionLimits()
        connectionLimits.maxUnauthenticatedPerSource = 1000  // not under test here
        engine = GatewayEngine(
            authorizer: authorizer, registry: ConnectionRegistry(limits: connectionLimits), log: log,
            now: { clock.now })
        setup = EnrollmentSetup(issuer: issuer, events: events, limits: limits, now: { clock.now }, offload: { $0() })
        responder = try SetupResponder(setup: setup, authorizer: authorizer, assets: try SourceWeb.assets())
        self.context = try context ?? mac.context()
        listener1 = try engine.listener(responder.listenerConfiguration(tls: mac.tls1))
        listener2 = try engine.listener(responder.listenerConfiguration(tls: mac.tls2))
        if let start { try startSetup(address: start) }
    }

    /// A fresh code, as the setup app makes it after Touch ID, and the setup started on its SHA-256.
    @discardableResult
    func startSetup(address: IPv4Address = MacFixture.wifi) throws -> SetupProgress {
        let code = EnrollmentCode.random()
        let progress = try setup.start(codeSHA256: code.sha256, address: address, context: context)
        self.code = code
        lastCSRF = nil
        return progress
    }

    /// A new connection from the device (or `from` another address) to the setup listener at `local`.
    func connect(
        tls: Bool = true, identity: ClientIdentityFixture? = nil, from: String = MacFixture.device,
        local: IPv4Address = MacFixture.wifi
    ) throws -> Connection {
        let listener = mac.ca2.covers(local) ? listener2 : listener1
        let c = try Connection(harness: self, listener: listener, tls: tls, identity: identity, from: from, local: local)
        connections.append(c)
        return c
    }

    /// Redeems a code on a connection, as the enroll page's script does; returns the response.
    func redeem(
        on c: Connection, code: String? = nil, name: String = "My iPad", model: String = "iPad", csrf: String? = nil,
        headers: [String]? = nil
    ) -> TestResponse? {
        let body = #"{"code":"\#(code ?? self.code.base64url)","name":"\#(name)","model":"\#(model)"}"#
        // A closed setup serves no enroll page: use the token a page of this setup gave while it was open.
        let token = csrf ?? (try? c.csrfToken()) ?? lastCSRF ?? ""
        let extra = headers ?? [
            "Origin: \(c.origin)", "Sec-Fetch-Site: same-origin", "Sec-Fetch-Mode: cors",
            "Content-Type: application/json", "X-SLL-CSRF: \(token)",
        ]
        return c.request(c.post("/enroll/redeem", body: body, headers: extra)).last
    }

    /// Everything a device received, as text.
    var wireText: String { String(decoding: wire, as: UTF8.self) }

    deinit {
        for c in connections { c.close() }
        loop.advanceTime(by: .hours(1))
        loop.run()
    }
}

/// One device connection: the device's channel, the engine's, and the bytes between them.
final class Connection {
    let harness: WebHarness
    let client: EmbeddedChannel
    let server: EmbeddedChannel
    let isTLS: Bool
    let local: IPv4Address
    let port: Int
    var received: [UInt8] = []
    var clientErrors: [any Error] = []
    /// The CSRF token of the last enroll page this connection loaded.
    private var lastCSRF: String?

    init(
        harness: WebHarness, listener: GatewayListener, tls: Bool, identity: ClientIdentityFixture?, from: String,
        local: IPv4Address, port: Int = Ports.setup
    ) throws {
        self.harness = harness
        self.isTLS = tls
        self.local = local
        self.port = port
        let localAddress = try SocketAddress(ipAddress: local.description, port: port)
        let remote = try SocketAddress(ipAddress: from, port: Int.random(in: 49152...65535))
        server = EmbeddedChannel(loop: harness.loop)
        server.localAddress = localAddress
        server.remoteAddress = remote
        try listener.configure(server)
        try server.connect(to: remote).wait()
        client = EmbeddedChannel(loop: harness.loop)
        if tls {
            var c = TLSConfiguration.makeClientConfiguration()
            c.trustRoots = .certificates([
                try NIOSSLCertificate(bytes: harness.mac.ca1.der, format: .der),
                try NIOSSLCertificate(bytes: harness.mac.ca2.der, format: .der),
            ])
            c.certificateVerification = .none
            if let identity {
                c.certificateChain = [.certificate(try NIOSSLCertificate(bytes: identity.certificateDER, format: .der))]
                c.privateKey = .privateKey(
                    try NIOSSLPrivateKey(bytes: Array(identity.key.pemRepresentation.utf8), format: .pem))
            }
            try client.pipeline.syncOperations.addHandler(
                try NIOSSLClientHandler(context: NIOSSLContext(configuration: c), serverHostname: nil))
            try client.pipeline.syncOperations.addHandler(ErrorCatcher { [unowned self] in self.clientErrors.append($0) })
        }
        try client.connect(to: localAddress).wait()
        pump()
    }

    var isOpen: Bool { server.isActive }
    var host: String { "\(local):\(port)" }
    var origin: String { (isTLS ? "https://" : "http://") + host }

    func pump() {
        let loop = harness.loop
        for _ in 0..<10_000 {
            loop.run()
            var moved = false
            while let data = try? client.readOutbound(as: IOData.self) {
                guard case .byteBuffer(let bytes) = data, bytes.readableBytes > 0 else { continue }
                moved = true
                if server.isActive { _ = try? server.writeInbound(bytes) }
            }
            while let data = try? server.readOutbound(as: IOData.self) {
                guard case .byteBuffer(let bytes) = data, bytes.readableBytes > 0 else { continue }
                moved = true
                if client.isActive { _ = try? client.writeInbound(bytes) }
            }
            loop.run()
            while let bytes = try? client.readInbound(as: ByteBuffer.self) {
                received += bytes.readableBytesView
                harness.wire += bytes.readableBytesView
            }
            if !moved { break }
        }
    }

    /// Sends a raw request and returns the responses that arrived.
    func request(_ raw: String) -> [TestResponse] {
        _ = try? client.writeOutbound(ByteBuffer(string: raw))
        pump()
        let responses = TestResponse.parseAll(received)
        received.removeAll()
        if let page = responses.last, let token = TestResponse.csrf(in: page.text) {
            lastCSRF = token
            harness.lastCSRF = token
        }
        return responses
    }

    func get(_ path: String, headers: [String] = []) -> TestResponse? {
        request(get(path, host: host, headers: headers)).last
    }

    func get(_ path: String, host: String, headers: [String] = []) -> String {
        "GET \(path) HTTP/1.1\r\nHost: \(host)\r\n" + headers.map { $0 + "\r\n" }.joined() + "\r\n"
    }

    func post(_ path: String, body: String, headers: [String], host: String? = nil) -> String {
        "POST \(path) HTTP/1.1\r\nHost: \(host ?? self.host)\r\n" + headers.map { $0 + "\r\n" }.joined()
            + "Content-Length: \(body.utf8.count)\r\n\r\n" + body
    }

    /// The enroll page's CSRF token: loads the page if this connection hasn't yet.
    func csrfToken() throws -> String {
        struct NoEnrollPage: Error {}
        if let lastCSRF { return lastCSRF }
        _ = get("/enroll/")
        guard let lastCSRF else { throw NoEnrollPage() }
        return lastCSRF
    }

    func close() {
        client.close(promise: nil)
        server.close(promise: nil)
        pump()
    }
}

final class ErrorCatcher: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer
    let onError: (any Error) -> Void
    init(_ onError: @escaping (any Error) -> Void) { self.onError = onError }
    func errorCaught(context: ChannelHandlerContext, error: any Error) { onError(error) }
    func channelRead(context: ChannelHandlerContext, data: NIOAny) { context.fireChannelRead(data) }
}

// MARK: Responses

struct TestResponse {
    var status: Int
    var headers: [(String, String)]
    var body: Data

    var text: String { String(decoding: body, as: UTF8.self) }

    func header(_ name: String) -> String? { headers.first { $0.0.lowercased() == name.lowercased() }?.1 }

    var json: [String: Any]? { (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] }

    /// A profile's property list.
    var plist: [String: Any]? { (try? PropertyListSerialization.propertyList(from: body, format: nil)) as? [String: Any] }

    /// Consecutive responses with a Content-Length (every local answer has one).
    static func parseAll(_ bytes: [UInt8]) -> [TestResponse] {
        var out: [TestResponse] = []
        var rest = bytes[...]
        let separator: [UInt8] = Array("\r\n\r\n".utf8)
        while let end = rest.firstRange(of: separator) {
            let head = String(decoding: rest[rest.startIndex..<end.lowerBound], as: UTF8.self)
            rest = rest[end.upperBound...]
            var lines = head.components(separatedBy: "\r\n")
            let statusLine = lines.removeFirst().split(separator: " ")
            guard statusLine.count >= 2, let status = Int(statusLine[1]) else { break }
            let headers = lines.map { line -> (String, String) in
                let parts = line.split(separator: ":", maxSplits: 1)
                return (String(parts[0]), parts.count > 1 ? parts[1].trimmingCharacters(in: .whitespaces) : "")
            }
            var r = TestResponse(status: status, headers: headers, body: Data())
            let length = r.header("content-length").flatMap(Int.init) ?? 0
            r.body = Data(rest.prefix(length))
            rest = rest.dropFirst(length)
            out.append(r)
        }
        return out
    }

    /// The token in an enroll page's `<meta name="sll-csrf">`.
    static func csrf(in html: String) -> String? {
        guard let start = html.range(of: #"<meta name="sll-csrf" content=""#) else { return nil }
        let rest = html[start.upperBound...]
        guard let end = rest.firstIndex(of: "\"") else { return nil }
        return String(rest[..<end])
    }
}

/// A CA profile's root payload: the certificate it carries.
func caCertificate(inProfile response: TestResponse?) -> Data? {
    guard let plist = response?.plist, let payload = (plist["PayloadContent"] as? [[String: Any]])?.first else { return nil }
    return payload["PayloadContent"] as? Data
}
