// Test support: certificates, fakes for the daemon's and SLLNet's parts, and an in-memory harness. Adapted from smgw's
// Tests/SMGProxyTests/TestSupport.swift: the certificates come from SLLCerts' templates, as the daemon makes them.
//
// A sandbox can't listen on any socket, so everything runs over EmbeddedChannels, as swift-nio-ssl's own
// tests do: the device (a TLS client), the engine's accepted channel and every upstream share one EmbeddedEventLoop,
// so `advanceTime` drives every timer, and `pump()` carries bytes between the device and the engine.
//
// The device's TLS configuration sets explicit trust roots on purpose. With the default (system) roots, NIOSSL on
// Darwin verifies the server through Security.framework on a dispatch queue, even under `.none` (BoringSSL calls the
// custom-verify callback regardless and ignores its result), so the client's step after the server's first flight
// completes later, on another thread, after a synchronous pump has already stopped.

import Crypto
import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOHTTP1
import NIOSSL
import SLLCerts
import SLLCore
@testable import SLLProxy
import SwiftASN1
import X509
import XCTest

// MARK: Certificates

struct Identity {
    let certificate: Certificate
    let key: P256.Signing.PrivateKey

    var der: [UInt8] { try! certificate.derBytes() }
    var fingerprint: CertificateFingerprint { CertificateFingerprint(derBytes: der) }
    var nioCertificate: NIOSSLCertificate { try! NIOSSLCertificate(bytes: der, format: .der) }
    var nioKey: NIOSSLPrivateKey { try! NIOSSLPrivateKey(bytes: Array(key.pemRepresentation.utf8), format: .pem) }
}

/// One Mac's CAs, device signer and the certificates the tests use, made once (P-256 signing is cheap, but there are
/// many tests). Laid out as docs/DESIGN.md 3 has them:
///
///     server CA 1     192.168.1.0/24, 192.168.2.0/24   └─ server       192.168.1.20, 192.168.2.20
///     server CA 2     192.168.3.0/24                   └─ server2      192.168.3.20
///     device signing                                   └─ iPad, iPhone, unenrolled, expired
final class Certificates: @unchecked Sendable {
    static let shared = try! Certificates()

    let hostLabel = "Example MacBook Pro"
    let ca1Key = P256.Signing.PrivateKey()
    /// Server CA 1, with two ranges.
    let ca1: Certificate
    /// CA 1's server certificate, naming an address in each range.
    let server: Identity
    /// Server CA 2, for a subnet trusted later.
    let ca2: Certificate
    let server2: Identity
    let signerKey = P256.Signing.PrivateKey()
    /// The device-signing issuer, with its locks.
    let deviceSigner: Certificate
    let iPad: Identity
    let iPhone: Identity
    /// Signed by the device signer, never put on the list.
    let unenrolled: Identity
    /// Signed by the device signer 900 days ago: past its 825.
    let expired: Identity
    /// A device certificate from another Mac's device signer.
    let stranger: Identity
    /// Names our device signer as its issuer, but signed with another key.
    let forged: Identity
    /// A device-shaped clientAuth leaf, signed by server CA 1.
    let fromServerCA: Identity

    private static func device(
        _ name: String, hostLabel: String, issuer: Templates.Issuer, now: Date = Date()
    ) throws -> Identity {
        let key = P256.Signing.PrivateKey()
        return Identity(certificate: try Templates.deviceLeaf(
            hostLabel: hostLabel, deviceName: name, publicKey: .init(key.publicKey), issuer: issuer, now: now),
            key: key)
    }

    private static func server(_ addresses: [String], hostLabel: String, issuer: Templates.Issuer) throws -> Identity {
        let key = P256.Signing.PrivateKey()
        return Identity(certificate: try Templates.serverLeaf(
            hostLabel: hostLabel, publicKey: .init(key.publicKey), ipv4: try addresses.map(IPv4Address.init),
            issuer: issuer), key: key)
    }

    init() throws {
        let hostLabel = self.hostLabel
        ca1 = try Templates.serverCA(
            subnets: [try IPv4CIDR("192.168.1.0/24"), try IPv4CIDR("192.168.2.0/24")], number: 1,
            hostLabel: hostLabel, key: .init(ca1Key))
        let ca1Issuer = Templates.Issuer(certificate: ca1, privateKey: .init(ca1Key))
        server = try Self.server(["192.168.1.20", "192.168.2.20"], hostLabel: hostLabel, issuer: ca1Issuer)
        let ca2Key = P256.Signing.PrivateKey()
        ca2 = try Templates.serverCA(
            subnets: [try IPv4CIDR("192.168.3.0/24")], number: 2, hostLabel: hostLabel, key: .init(ca2Key))
        server2 = try Self.server(
            ["192.168.3.20"], hostLabel: hostLabel, issuer: .init(certificate: ca2, privateKey: .init(ca2Key)))

        deviceSigner = try Templates.deviceSigning(hostLabel: hostLabel, key: .init(signerKey))
        let signer = Templates.Issuer(certificate: deviceSigner, privateKey: .init(signerKey))
        func device(_ name: String, issuer: Templates.Issuer = signer, now: Date = Date()) throws -> Identity {
            try Self.device(name, hostLabel: hostLabel, issuer: issuer, now: now)
        }
        iPad = try device("My iPad")
        iPhone = try device("My iPhone")
        unenrolled = try device("Unknown")
        expired = try device("Old iPad", now: Date().addingTimeInterval(-900 * 86400))

        let otherKey = P256.Signing.PrivateKey()
        let otherSigner = try Templates.deviceSigning(hostLabel: "Other Mac", key: .init(otherKey))
        stranger = try Self.device(
            "Stranger", hostLabel: "Other Mac", issuer: .init(certificate: otherSigner, privateKey: .init(otherKey)))
        // Same subject as our signer, another key: the issuer name matches, the signature doesn't.
        let impostorKey = P256.Signing.PrivateKey()
        let impostor = try Templates.deviceSigning(hostLabel: hostLabel, key: .init(impostorKey))
        forged = try device("Forged", issuer: .init(certificate: impostor, privateKey: .init(impostorKey)))
        fromServerCA = try device("Via CA", issuer: ca1Issuer)
    }

    /// The device signer's own certificate and key, as a client would present them.
    var signerIdentity: Identity { Identity(certificate: deviceSigner, key: signerKey) }

    /// A leaf from our device signer, built by hand with whatever extensions a test needs.
    func handmadeClient(_ name: String, @ExtensionsBuilder extensions: () throws -> Result<Certificate.Extensions, any Error>)
        throws -> Identity
    {
        let key = P256.Signing.PrivateKey()
        let subject = try DistinguishedName { CommonName(name) }
        let certificate = try Certificate(
            version: .v3, serialNumber: .init(), publicKey: .init(key.publicKey),
            notValidBefore: Date().addingTimeInterval(-300), notValidAfter: Date().addingTimeInterval(86400),
            issuer: deviceSigner.subject, subject: subject, signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try extensions().get(), issuerPrivateKey: .init(signerKey))
        return Identity(certificate: certificate, key: key)
    }

    /// The TLS identity of a listener at an address in CA 1's ranges.
    var tlsIdentity: GatewayTLSIdentity {
        GatewayTLSIdentity(certificateChain: [server.nioCertificate], privateKey: server.nioKey, deviceSigner: deviceSigner)
    }

    /// The TLS identity of a listener at an address in CA 2's range: another certificate, the same device signer.
    var tlsIdentity2: GatewayTLSIdentity {
        GatewayTLSIdentity(
            certificateChain: [server2.nioCertificate], privateKey: server2.nioKey, deviceSigner: deviceSigner)
    }
}

// MARK: Fakes

/// The device list, in memory: the daemon's part, faked.
final class FakeAuthorizer: DeviceAuthorizer {
    private let entries = NIOLockedValueBox([CertificateFingerprint: DeviceAuthorization]())

    func enroll(_ identity: Identity, id: String, name: String) {
        entries.withLockedValue { $0[identity.fingerprint] = .authorized(DeviceIdentity(id: id, name: name)) }
    }

    /// Takes a device off the list: from now on it's unknown.
    func remove(_ identity: Identity) {
        _ = entries.withLockedValue { $0.removeValue(forKey: identity.fingerprint) }
    }

    /// The list says the device's time is up.
    func expire(_ identity: Identity) {
        entries.withLockedValue { e in
            if case .authorized(let device) = e[identity.fingerprint] { e[identity.fingerprint] = .expired(device) }
        }
    }

    func authorization(forCertificateSHA256 fingerprint: CertificateFingerprint, at date: Date) -> DeviceAuthorization {
        entries.withLockedValue { $0[fingerprint] ?? .unknown }
    }
}

/// Keeps every log event.
final class RecordingLog: ProxyLogSink {
    private let box = NIOLockedValueBox([ProxyLogEvent]())

    func record(_ event: ProxyLogEvent) { box.withLockedValue { $0.append(event) } }

    var events: [ProxyLogEvent] { box.withLockedValue { $0 } }
    var lines: [String] { events.map(\.line) }

    func events(_ kind: ProxyLogEvent.Kind) -> [ProxyLogEvent] { events.filter { $0.kind == kind } }
}

/// A local responder that records requests and answers from a closure.
final class FakeResponder: LocalResponder, @unchecked Sendable {
    var requests: [LocalRequest] = []
    var answer: (LocalRequest) -> LocalResponse = { _ in
        LocalResponse(status: .ok, headers: ["Content-Type": "text/plain"], body: ByteBuffer(string: "local"))
    }

    func respond(to request: LocalRequest, on eventLoop: any EventLoop) -> EventLoopFuture<LocalResponse> {
        requests.append(request)
        return eventLoop.makeSucceededFuture(answer(request))
    }
}

/// Upstreams in memory: each connect makes an EmbeddedChannel on the harness's loop, which the test then drives as
/// the upstream app (reading the request bytes the engine sends, writing raw response bytes back).
final class EmbeddedConnector: UpstreamConnector, @unchecked Sendable {
    enum Behaviour { case connect, refuse, hang }
    struct Refused: Error {}

    let loop: EmbeddedEventLoop
    var behaviour = Behaviour.connect
    private(set) var channels: [EmbeddedChannel] = []
    private(set) var ports: [Int] = []
    private(set) var hanging: [EventLoopPromise<any Channel>] = []

    init(loop: EmbeddedEventLoop) { self.loop = loop }

    func connect(
        toPort port: Int, on eventLoop: any EventLoop, connectTimeout: TimeAmount,
        initializer: @escaping @Sendable (any Channel) -> EventLoopFuture<Void>
    ) -> EventLoopFuture<any Channel> {
        ports.append(port)
        switch behaviour {
        case .refuse:
            return eventLoop.makeFailedFuture(Refused())
        case .hang:
            let promise = eventLoop.makePromise(of: (any Channel).self)
            hanging.append(promise)
            return promise.futureResult
        case .connect:
            let channel = EmbeddedChannel(loop: loop)
            let address = try! SocketAddress(ipAddress: "127.0.0.1", port: port)
            channels.append(channel)
            return initializer(channel).flatMap { channel.connect(to: address) }.map { channel as any Channel }
        }
    }
}

// MARK: The harness

/// One device connection to one listener.
final class Harness {
    let certs = Certificates.shared
    let loop: EmbeddedEventLoop
    let authorizer: FakeAuthorizer
    let log: RecordingLog
    let connector: EmbeddedConnector
    let registry: ConnectionRegistry
    let engine: GatewayEngine
    let listener: GatewayListener
    let localAddress: SocketAddress
    let server: EmbeddedChannel
    var client: EmbeddedChannel!
    /// The device's TLS handler: the server certificate it got, the version it negotiated.
    var clientTLS: NIOSSLClientHandler?
    /// Plaintext the device has received.
    var received = ByteBuffer()
    /// Errors the device's TLS stack raised (a refused handshake shows up here).
    var clientErrors: [any Error] = []
    /// Every byte the engine has sent the device, TLS records included.
    var serverWire: [UInt8] = []
    var serverBytesSent: Int { serverWire.count }

    static let localAddress = try! SocketAddress(ipAddress: "192.168.1.20", port: 4280)
    static let remoteAddress = try! SocketAddress(ipAddress: "192.168.1.30", port: 50123)

    /// - Parameter sharing: another harness whose loop, fakes and engine this one uses: a second listener of one
    ///   engine, as the daemon has one listener per address.
    init(
        service: ServiceOptions? = nil,
        mode: ClientCertificateMode = .required,
        plainHTTP: PlainHTTPHandling = .redirectToHTTPS,
        tls: GatewayTLSIdentity? = nil,
        local: SocketAddress = Harness.localAddress,
        limits: ConnectionLimits = ConnectionLimits(),
        proxyLimits: ProxyLimits = ProxyLimits(),
        timeouts: ProxyTimeouts = ProxyTimeouts(),
        registry: ConnectionRegistry? = nil,
        remote: SocketAddress = Harness.remoteAddress,
        enroll: Bool = true,
        sharing other: Harness? = nil
    ) throws {
        if let other {
            loop = other.loop
            authorizer = other.authorizer
            log = other.log
            connector = other.connector
            self.registry = other.registry
            engine = other.engine
        } else {
            loop = EmbeddedEventLoop()
            authorizer = FakeAuthorizer()
            log = RecordingLog()
            connector = EmbeddedConnector(loop: loop)
            self.registry = registry ?? ConnectionRegistry(limits: limits)
            engine = GatewayEngine(
                authorizer: authorizer, connector: connector, registry: self.registry, log: log, timeouts: timeouts,
                limits: proxyLimits)
        }
        localAddress = local
        listener = try engine.listener(ListenerConfiguration(
            service: service ?? Harness.service(), clientCertificates: mode, plainHTTP: plainHTTP,
            tls: tls ?? certs.tlsIdentity))
        if enroll {
            authorizer.enroll(certs.iPad, id: "dev-ipad", name: "My iPad")
            authorizer.enroll(certs.iPhone, id: "dev-iphone", name: "My iPhone")
        }
        server = EmbeddedChannel(loop: loop)
        server.localAddress = local
        server.remoteAddress = remote
        try listener.configure(server)
        try server.connect(to: remote).wait()
    }

    static func service(_ configure: (inout ServiceOptions) -> Void = { _ in }) -> ServiceOptions {
        var s = ServiceOptions(name: "notes", listenPort: 4280, target: .upstream(port: 4280))
        configure(&s)
        return s
    }

    /// Connects the device over TLS, with this identity (nil: none), and runs the handshake. The device trusts both
    /// server CAs but doesn't verify the server: the engine's side is what's under test.
    @discardableResult
    func connectTLS(
        as identity: Identity? = Certificates.shared.iPad, maxTLS: TLSVersion = .tlsv13, pump: Bool = true
    ) throws -> Harness {
        var c = TLSConfiguration.makeClientConfiguration()
        c.trustRoots = .certificates([
            try NIOSSLCertificate(bytes: try certs.ca1.derBytes(), format: .der),
            try NIOSSLCertificate(bytes: try certs.ca2.derBytes(), format: .der),
        ])
        c.certificateVerification = .none
        c.maximumTLSVersion = maxTLS
        if let identity {
            c.certificateChain = [.certificate(identity.nioCertificate)]
            c.privateKey = .privateKey(identity.nioKey)
        }
        client = EmbeddedChannel(loop: loop)
        let tls = try NIOSSLClientHandler(context: NIOSSLContext(configuration: c), serverHostname: nil)
        clientTLS = tls
        try client.pipeline.syncOperations.addHandler(tls)
        try client.pipeline.syncOperations.addHandler(ErrorCatcher { [unowned self] in self.clientErrors.append($0) })
        try client.connect(to: localAddress).wait()
        if pump { self.pump() }
        return self
    }

    /// Connects the device without TLS.
    @discardableResult
    func connectPlain() throws -> Harness {
        client = EmbeddedChannel(loop: loop)
        try client.connect(to: localAddress).wait()
        return self
    }

    var handshakeCompleted: Bool { server.isActive && (try? server.pipeline.syncOperations.handler(
        type: GatewayHandler.self)) != nil }

    /// The server certificate the device was shown.
    var presentedCertificate: NIOSSLCertificate? { clientTLS?.peerCertificate }

    /// Carries bytes both ways until nothing moves.
    func pump() {
        for _ in 0..<10_000 {
            loop.run()
            var moved = false
            // Zero-length writes (NIO issues them to keep write promises in order) are skipped: a socket never delivers
            // a zero-length read, and BoringSSL would take one for an EOF without close_notify.
            while let data = try? client?.readOutbound(as: IOData.self) {
                guard case .byteBuffer(let bytes) = data, bytes.readableBytes > 0 else { continue }
                moved = true
                if server.isActive { _ = try? server.writeInbound(bytes) }
            }
            while let data = try? server.readOutbound(as: IOData.self) {
                guard case .byteBuffer(let bytes) = data, bytes.readableBytes > 0 else { continue }
                moved = true
                serverWire += bytes.readableBytesView
                if client?.isActive == true { _ = try? client.writeInbound(bytes) }
            }
            loop.run()
            while let bytes = try? client?.readInbound(as: ByteBuffer.self) {
                var b = bytes
                received.writeBuffer(&b)
            }
            if !moved { break }
        }
    }

    /// Sends raw request bytes from the device, and pumps.
    func send(_ text: String) {
        _ = try? client.writeOutbound(ByteBuffer(string: text))
        pump()
    }

    /// What the device has received so far, as text; `take` empties it.
    func receivedText(take: Bool = true) -> String {
        let text = String(buffer: received)
        if take { received.clear() }
        return text
    }

    /// The device's received responses, parsed.
    func responses(headRequests: Int = 0) -> [TestResponse] {
        TestResponse.parseAll(receivedText(), headRequests: headRequests)
    }

    // MARK: Upstreams

    func upstream(_ index: Int = 0) -> EmbeddedChannel? {
        index < connector.channels.count ? connector.channels[index] : nil
    }

    /// The raw bytes the engine has sent to an upstream.
    func upstreamReceived(_ index: Int = 0) -> String {
        guard let channel = upstream(index) else { return "" }
        var out = ByteBuffer()
        while let data = try? channel.readOutbound(as: IOData.self) {
            if case .byteBuffer(var b) = data { out.writeBuffer(&b) }
        }
        return String(buffer: out)
    }

    /// The upstream app answers with these raw bytes.
    func upstreamSends(_ text: String, _ index: Int = 0) {
        guard let channel = upstream(index), channel.isActive else { return }
        _ = try? channel.writeInbound(ByteBuffer(string: text))
        pump()
    }

    /// The upstream app closes its connection (EOF): for an EmbeddedChannel, closing it fires channelInactive.
    func upstreamCloses(_ index: Int = 0) {
        _ = try? upstream(index)?.close().wait()
        pump()
    }

    func advance(_ amount: TimeAmount) {
        loop.advanceTime(by: amount)
        pump()
    }

    /// A GET with `Host` the listener's own address and port.
    func get(_ path: String, host: String? = nil, headers: [String] = []) -> String {
        let host = host ?? "\(localAddress.ipAddress!):\(localAddress.port!)"
        return "GET \(path) HTTP/1.1\r\nHost: \(host)\r\n" + headers.map { $0 + "\r\n" }.joined() + "\r\n"
    }

    /// Never `finish()`: it waits on `close()`, and a TLS close waits for the peer's close_notify (or NIOSSL's shutdown
    /// timeout), which an EmbeddedEventLoop nobody runs never delivers. Close, pump, and let the timers lapse instead.
    deinit {
        client?.close(promise: nil)
        server.close(promise: nil)
        for channel in connector.channels { channel.close(promise: nil) }
        pump()
        loop.advanceTime(by: .hours(1))
        loop.run()
    }
}

/// Collects errors at the end of the device's pipeline.
final class ErrorCatcher: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer
    let onError: (any Error) -> Void
    init(_ onError: @escaping (any Error) -> Void) { self.onError = onError }
    func errorCaught(context: ChannelHandlerContext, error: any Error) { onError(error) }
    func channelRead(context: ChannelHandlerContext, data: NIOAny) { context.fireChannelRead(data) }
}

// MARK: Responses

/// A response as the device received it.
struct TestResponse {
    var status: Int
    var headers: [(String, String)]
    var body: String
    var chunked: Bool

    func header(_ name: String) -> String? {
        headers.first { $0.0.lowercased() == name.lowercased() }?.1
    }

    func headers(_ name: String) -> [String] {
        headers.filter { $0.0.lowercased() == name.lowercased() }.map(\.1)
    }

    /// Parses consecutive responses. `headRequests`: how many leading responses answer HEAD (they have no body).
    static func parseAll(_ text: String, headRequests: Int = 0) -> [TestResponse] {
        var rest = Substring(text)
        var out: [TestResponse] = []
        while let end = rest.range(of: "\r\n\r\n") {
            let headText = rest[..<end.lowerBound]
            rest = rest[end.upperBound...]
            var lines = headText.components(separatedBy: "\r\n")
            let statusLine = lines.removeFirst().split(separator: " ")
            guard statusLine.count >= 2, let status = Int(statusLine[1]) else { break }
            let headers = lines.map { line -> (String, String) in
                let parts = line.split(separator: ":", maxSplits: 1)
                return (String(parts[0]), parts.count > 1 ? parts[1].trimmingCharacters(in: .whitespaces) : "")
            }
            var r = TestResponse(status: status, headers: headers, body: "", chunked: false)
            let noBody = out.count < headRequests || (100..<200).contains(status) || status == 204 || status == 304
            if noBody {
                // no body
            } else if r.header("transfer-encoding")?.lowercased() == "chunked" {
                r.chunked = true
                while let lineEnd = rest.range(of: "\r\n") {
                    let size = Int(rest[..<lineEnd.lowerBound], radix: 16) ?? 0
                    rest = rest[lineEnd.upperBound...]
                    if size == 0 {
                        if let trailerEnd = rest.range(of: "\r\n") { rest = rest[trailerEnd.upperBound...] }
                        break
                    }
                    let utf8 = Array(rest.utf8)
                    let chunk = String(decoding: utf8.prefix(size), as: UTF8.self)
                    r.body += chunk
                    rest = Substring(String(decoding: utf8.dropFirst(min(utf8.count, size + 2)), as: UTF8.self))
                }
            } else if let length = r.header("content-length").flatMap(Int.init) {
                let utf8 = Array(rest.utf8)
                r.body = String(decoding: utf8.prefix(length), as: UTF8.self)
                rest = Substring(String(decoding: utf8.dropFirst(length), as: UTF8.self))
            } else {
                r.body = String(rest)
                rest = ""
            }
            out.append(r)
        }
        return out
    }
}

/// The request the upstream received, parsed (head only).
struct TestRequest {
    var requestLine: String
    var headers: [(String, String)]
    var body: String

    init?(_ text: String) {
        guard let end = text.range(of: "\r\n\r\n") else { return nil }
        var lines = text[..<end.lowerBound].components(separatedBy: "\r\n")
        requestLine = lines.removeFirst()
        headers = lines.map { line in
            let parts = line.split(separator: ":", maxSplits: 1)
            return (String(parts[0]), parts.count > 1 ? parts[1].trimmingCharacters(in: .whitespaces) : "")
        }
        body = String(text[end.upperBound...])
    }

    func header(_ name: String) -> String? { headers.first { $0.0.lowercased() == name.lowercased() }?.1 }
    func headers(_ name: String) -> [String] {
        headers.filter { $0.0.lowercased() == name.lowercased() }.map(\.1)
    }
}
