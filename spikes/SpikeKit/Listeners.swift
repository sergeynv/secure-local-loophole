// The spikes' listeners: plain HTTP for the profiles page, and HTTPS with a client certificate for the tests. Built
// as the design's engine is (smgw's SMGProxy/GatewayEngine.swift and SMGNet/NIOListenerFactory.swift, much reduced):
//
//   ServerBootstrap   SO_REUSEADDR; IP_BOUND_IF = the interface's index (read back after the bind); SO_REUSEPORT on
//                     the 0.0.0.0:443 pair; a connection that arrives at another address than the interface's closes
//   TLS               the leaf of the CA covering the address; the device-signing issuer as the only trust root, named in every
//                     CertificateRequest (sendCANameList); a verification callback that accepts only its leaves
//   HTTP              NIOHTTP1, with a WebSocket upgrade on /ws

import Crypto
import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOHTTP1
import NIOPosix
import NIOSSL
import NIOTLS
import NIOWebSocket
import X509

public enum SpikeLog {
    private static let lock = NIOLock()
    private static let counter = NIOLockedValueBox(0)

    public static func line(_ text: String) {
        let stamp = Date().formatted(.dateTime.hour(.twoDigits(amPM: .omitted)).minute(.twoDigits).second(.twoDigits))
        lock.withLock { print("\(stamp) \(text)") }
    }

    static func nextConnection() -> Int { counter.withLockedValue { $0 += 1; return $0 } }
}

/// `netinet/in.h`: pins a socket to one interface.
public let ipBoundIF: Int32 = 25

/// The spikes' ports: away from 9171, 8443 and the services a live gateway may already expose on this Mac, so the
/// spikes can run beside it. 443 is the one port the design itself is asking about.
public enum SpikePorts {
    public static let profiles = 47100
    public static let both = 47280
    public static let tls12 = 47281
    public static let tls13 = 47282
    public static let optional = 47283
    public static let home = 443
    public static let split = 47380
}

// MARK: What listens where

public struct ListenerSpec: Sendable {
    public enum Role: Sendable {
        /// Plain HTTP: the profiles to install, and links to every test.
        case profiles
        /// HTTPS with the CA's real leaf: the test page, fetch, SSE and WebSocket.
        case test(minimum: TLSVersion, maximum: TLSVersion?, required: Bool)
        /// HTTPS with a leaf the CA must not be able to vouch for.
        case badName(SpikeMaterial.BadName)
        /// HTTPS with the leaf of the split CA for this interface's subnet: a device holding two CA profiles.
        case split
    }

    public var role: Role
    public var interface: MacInterface
    public var port: Int
    /// Bind 0.0.0.0, still pinned to the interface, with SO_REUSEPORT: the only way to 443 without root.
    public var wildcard: Bool
    /// One line for the page and the log: what this listener is for.
    public var title: String
    /// What the device should show.
    public var expect: String

    public var isTLS: Bool { if case .profiles = role { return false } else { return true } }
    public var requiresCertificate: Bool {
        switch role {
        case .test(_, _, let required): return required
        case .split: return true
        case .profiles, .badName: return false
        }
    }
    public var url: String {
        "\(isTLS ? "https" : "http")://\(interface.address)\(isTLS && port == 443 ? "" : ":\(port)")/"
    }
    public var place: String { "\(wildcard ? "0.0.0.0" : interface.address.description):\(port) on \(interface.bsdName)" }

    /// Every listener `serve` opens, per interface, in the order the profiles page lists them. `split`: the material
    /// has split CAs (two or more subnets).
    public static func all(for interfaces: [MacInterface], localHostName: String, split: Bool) -> [ListenerSpec] {
        var specs: [ListenerSpec] = []
        for i in interfaces {
            specs.append(.init(role: .profiles, interface: i, port: SpikePorts.profiles, wildcard: false,
                title: "profiles page (plain HTTP)", expect: "the profiles page"))
        }
        for i in interfaces {
            specs += [
                .init(role: .test(minimum: .tlsv13, maximum: .tlsv13, required: true), interface: i, port: SpikePorts.tls13, wildcard: false,
                    title: "TLS 1.3 only, certificate required",
                    expect: "the one-tap certificate sheet, then the page with TLS 1.3 and three green lines"),
                .init(role: .test(minimum: .tlsv12, maximum: .tlsv12, required: true), interface: i, port: SpikePorts.tls12, wildcard: false,
                    title: "TLS 1.2 only, certificate required", expect: "the sheet, then the page with TLS 1.2"),
                .init(role: .test(minimum: .tlsv12, maximum: nil, required: true), interface: i, port: SpikePorts.both, wildcard: false,
                    title: "TLS 1.2 or 1.3, certificate required", expect: "the sheet, then the page"),
                .init(role: .test(minimum: .tlsv12, maximum: nil, required: false), interface: i, port: SpikePorts.optional, wildcard: false,
                    title: "certificate asked for, not required (diagnosis)",
                    expect: "the page; each line says whether that request carried the certificate"),
                .init(role: .test(minimum: .tlsv12, maximum: nil, required: true), interface: i, port: SpikePorts.home, wildcard: true,
                    title: "0.0.0.0:443 pinned to \(i.bsdName), certificate required",
                    expect: "the sheet, then the page naming \(i.bsdName); the URL has no port"),
            ]
        }
        if split {
            for i in interfaces {
                specs.append(.init(role: .split, interface: i, port: SpikePorts.split, wildcard: false,
                    title: "the leaf of the CA for \(i.subnet) only, certificate required",
                    expect: "the sheet, then the page, once the split CAs' profiles are trusted too"))
            }
        }
        for i in interfaces {
            for kind in SpikeMaterial.BadName.allCases {
                specs.append(.init(role: .badName(kind), interface: i, port: kind.port, wildcard: false,
                    title: "a leaf that \(kind.what(localHostName: localHostName))",
                    expect: "\"This Connection Is Not Private\": the CA can't vouch for it"))
            }
        }
        return specs
    }
}

// MARK: Opening

public enum SpikeServer {
    public struct Opened: Sendable {
        public var spec: ListenerSpec
        public var channel: any Channel
        public var pinnedTo: Int32
    }

    public struct Refused: Error, CustomStringConvertible {
        public let description: String
    }

    /// Opens one listener. Throws if the bind, the pin or the TLS context fails; nothing stays open then.
    public static func open(_ spec: ListenerSpec, material: SpikeMaterial, group: any EventLoopGroup) async throws -> Opened {
        guard let index = spec.interface.currentIndex else {
            throw Refused(description: "\(spec.interface.bsdName) has no interface index now")
        }
        guard let ca = material.ca(for: spec) else {
            throw Refused(description: "no spike CA covers \(spec.interface.address): run `sll-spike make` again")
        }
        let page = PageFacts(spec: spec, ca: ca, material: material)
        let context = try tlsContext(for: spec, ca: ca, deviceSigning: material.deviceSigning)
        let required = spec.requiresCertificate
        let expected = spec.interface.address.description
        let pin = ChannelOptions.Types.SocketOption(level: .ip, name: NIOBSDSocket.Option(rawValue: ipBoundIF))

        var bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(.backlog, value: 64)
            .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
            .serverChannelOption(pin, value: SocketOptionValue(index))
        if spec.wildcard { bootstrap = bootstrap.serverChannelOption(.socketOption(.so_reuseport), value: 1) }
        bootstrap = bootstrap.childChannelInitializer { channel in
            channel.eventLoop.makeCompletedFuture {
                let n = SpikeLog.nextConnection()
                let peer = channel.remoteAddress?.ipAddress ?? "?"
                // The weak-host model: a packet for another of the Mac's addresses can arrive on this interface, and a
                // 0.0.0.0 listener would take it. Only the interface's own address counts.
                guard let local = channel.localAddress?.ipAddress, local == expected else {
                    SpikeLog.line("#\(n) \(spec.place): dropped, arrived at \(channel.localAddress?.ipAddress ?? "?") from \(peer)")
                    throw Refused(description: "wrong local address")
                }
                try configure(channel, page: page, context: context, required: required,
                              tag: "#\(n) \(spec.place) from \(peer)")
            }
        }
        let address = try SocketAddress(ipAddress: spec.wildcard ? "0.0.0.0" : expected, port: spec.port)
        let server = try await bootstrap.bind(to: address).get()
        do {
            let pinned = try await server.getOption(pin).get()
            guard pinned == SocketOptionValue(index) else {
                throw Refused(description: "IP_BOUND_IF reads \(pinned), not \(index)")
            }
            return Opened(spec: spec, channel: server, pinnedTo: pinned)
        } catch {
            try? await server.close().get()
            throw error
        }
    }

    /// The TLS context a listener presents: the CA's leaf, or one of its bad leaves; nil for plain HTTP.
    static func tlsContext(for spec: ListenerSpec, ca: SpikeMaterial.ServerCA, deviceSigning: Certificate) throws -> NIOSSLContext? {
        switch spec.role {
        case .profiles:
            return nil
        case .split:
            return try NIOSSLContext(configuration: try tlsConfiguration(
                leaf: ca.leaf, key: ca.leafKey, deviceSigning: deviceSigning, required: true, minimum: .tlsv12, maximum: nil))
        case .test(let minimum, let maximum, let required):
            return try NIOSSLContext(configuration: try tlsConfiguration(
                leaf: ca.leaf, key: ca.leafKey, deviceSigning: deviceSigning, required: required,
                minimum: minimum, maximum: maximum))
        case .badName(let kind):
            return try NIOSSLContext(configuration: try tlsConfiguration(
                leaf: ca.badLeaves[kind]!, key: ca.leafKey, deviceSigning: deviceSigning, required: false,
                minimum: .tlsv12, maximum: nil))
        }
    }

    /// The design's TLS settings: the device-signing issuer named, the client certificate required or optional,
    /// HTTP/1.1, no renegotiation.
    public static func tlsConfiguration(
        leaf: Certificate, key: P256.Signing.PrivateKey, deviceSigning: Certificate, required: Bool,
        minimum: TLSVersion, maximum: TLSVersion?
    ) throws -> TLSConfiguration {
        var tls = TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(try NIOSSLCertificate(bytes: try leaf.derBytes(), format: .der))],
            privateKey: .privateKey(try NIOSSLPrivateKey(bytes: Array(key.pemRepresentation.utf8), format: .pem)))
        // Safari offers an identity only when the CertificateRequest names its issuer (smgw SPEC.md A.1). Default false.
        tls.sendCANameList = true
        tls.trustRoots = .certificates([try NIOSSLCertificate(bytes: try deviceSigning.derBytes(), format: .der)])
        tls.additionalTrustRoots = []
        tls.certificateVerification = required ? .noHostnameVerification : .optionalVerification
        tls.minimumTLSVersion = minimum
        tls.maximumTLSVersion = maximum
        tls.renegotiationSupport = .none
        tls.applicationProtocols = ["http/1.1"]
        return tls
    }

    /// An accepted connection's pipeline: TLS (if `context`), then HTTP with the WebSocket upgrade, then the pages.
    /// Call on the channel's event loop. The tests drive it on EmbeddedChannels.
    static func configure(
        _ channel: any Channel, page: PageFacts, context: NIOSSLContext?, required: Bool, tag: String
    ) throws {
        let sync = channel.pipeline.syncOperations
        if let context {
            let deviceSigning = page.material.deviceSigning
            // Replaces BoringSSL's own checks; completes at once, on the event loop.
            let tls = NIOSSLServerHandler(context: context, customVerificationCallback: { chain, promise in
                guard let first = chain.first, let der = try? first.toDERBytes(), let leaf = try? Certificate(derEncoded: der)
                else { return promise.succeed(.failed) }
                if let why = Templates.clientRefusal(leaf, deviceSigning: deviceSigning) {
                    SpikeLog.line("\(tag): refused the client certificate \"\(leaf.commonName)\": \(why)")
                    return promise.succeed(.failed)
                }
                promise.succeed(.certificateVerified)
            })
            try sync.addHandler(tls)
            try sync.addHandler(HandshakeLogger(tag: tag, required: required))
        }
        try configureHTTP(sync, page: page, tag: tag)
    }

    static func configureHTTP(_ sync: ChannelPipeline.SynchronousOperations, page: PageFacts, tag: String) throws {
        let upgrader = NIOWebSocketServerUpgrader(
            shouldUpgrade: { channel, head in
                channel.eventLoop.makeSucceededFuture(page.spec.isTLS && head.uri == "/ws" ? HTTPHeaders() : nil)
            },
            upgradePipelineHandler: { channel, _ in
                channel.eventLoop.makeCompletedFuture {
                    SpikeLog.line("\(tag): WebSocket open, \(ConnectionFacts(channel.pipeline.syncOperations).summary)")
                    try channel.pipeline.syncOperations.addHandler(WebSocketEcho(page: page))
                }
            })
        let pages = PageHandler(page: page, tag: tag)
        // After a 101 the HTTP handlers leave the pipeline, and so must the pages: they sit ahead of the frame
        // decoder the upgrader appends, and would get raw WebSocket bytes.
        try sync.configureHTTPServerPipeline(
            withServerUpgrade: (
                upgraders: [upgrader],
                completionHandler: { context in context.pipeline.removeHandler(name: PageHandler.name, promise: nil) }
            ),
            withErrorHandling: true)
        try sync.addHandler(pages, name: PageHandler.name)
    }
}

// MARK: Handlers

/// What a TLS connection turned out to be: its version and the client's certificate. Read from the pipeline's
/// NIOSSLHandler; nil on plain HTTP.
struct ConnectionFacts {
    var tls: String?
    var certificate: String?

    init(_ sync: ChannelPipeline.SynchronousOperations) {
        guard let version = try? sync.nioSSL_tlsVersion() else { return }
        tls = switch version {
        case .tlsv13: "1.3"
        case .tlsv12: "1.2"
        default: "\(version)"
        }
        if let peer = try? sync.nioSSL_peerCertificate(), let der = try? peer.toDERBytes(),
            let cert = try? Certificate(derEncoded: der)
        {
            certificate = cert.commonName
        }
    }

    var summary: String { tls.map { "TLS \($0), certificate: \(certificate ?? "none")" } ?? "plain HTTP" }

    var json: [String: String] { ["tls": tls ?? "none", "certificate": certificate ?? "none"] }
}

/// Logs how each handshake ends: the version and the client's certificate, or BoringSSL's reason.
final class HandshakeLogger: ChannelInboundHandler, RemovableChannelHandler {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer

    let tag: String
    let required: Bool
    var done = false

    init(tag: String, required: Bool) {
        self.tag = tag
        self.required = required
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if case TLSUserEvent.handshakeCompleted = event, !done {
            done = true
            SpikeLog.line("\(tag): handshake done, \(ConnectionFacts(context.pipeline.syncOperations).summary)")
        }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        if !done {
            done = true
            SpikeLog.line("\(tag): handshake failed: \(Self.reason(error))")
        }
        context.close(promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        if !done {
            done = true
            SpikeLog.line("\(tag): closed by the client during the handshake (a refused server certificate looks like this)")
        }
        context.fireChannelInactive()
    }

    /// BoringSSL's reason, e.g. PEER_DID_NOT_RETURN_A_CERTIFICATE, without the source paths around it.
    static func reason(_ error: any Error) -> String {
        let text = String(describing: error)
        if let range = text.range(of: "OPENSSL_internal:") {
            return String(text[range.upperBound...].prefix { $0 != " " && $0 != "]" && $0 != ")" })
        }
        return String(text.prefix(160))
    }
}

/// The facts the pages show, fixed when the listener opens.
struct PageFacts: Sendable {
    let spec: ListenerSpec
    /// The CA whose leaf this listener presents.
    let ca: SpikeMaterial.ServerCA
    let material: SpikeMaterial

    var json: [String: String] {
        ["listener": spec.place, "interface": "\(spec.interface.bsdName) (\(spec.interface.label))",
         "address": spec.interface.address.description, "port": String(spec.port), "ca": ca.certificate.commonName,
         "ca_ranges": ca.rangesText, "purpose": spec.title]
    }
}

extension SpikeMaterial {
    /// The CA whose leaf a listener presents: the split CA of its subnet for the split test, else the main CA.
    func ca(for spec: ListenerSpec) -> ServerCA? {
        if case .split = spec.role { return splitCA(for: spec.interface.address) }
        return main.covers(spec.interface.address) ? main : nil
    }
}

/// Answers HTTP requests: the profiles page and its downloads on plain HTTP; the test page, `/info` and `/events` on
/// HTTPS. Every request is logged with what the connection carried.
final class PageHandler: ChannelInboundHandler, RemovableChannelHandler {
    typealias InboundIn = HTTPServerRequestPart
    typealias OutboundOut = HTTPServerResponsePart

    static let name = "spike.pages"

    let page: PageFacts
    let tag: String
    var head: HTTPRequestHead?

    init(page: PageFacts, tag: String) {
        self.page = page
        self.tag = tag
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        switch unwrapInboundIn(data) {
        case .head(let h): head = h
        case .body: break
        case .end:
            guard let head else { return }
            self.head = nil
            respond(context, head)
        }
    }

    private func respond(_ context: ChannelHandlerContext, _ head: HTTPRequestHead) {
        let facts = ConnectionFacts(context.pipeline.syncOperations)
        SpikeLog.line("\(tag): \(head.method) \(head.uri), \(facts.summary)")
        let path = String(head.uri.prefix { $0 != "?" })
        guard head.method == .GET || head.method == .HEAD else { return send(context, head, .methodNotAllowed, "text/plain", Data("405\n".utf8)) }
        if page.spec.isTLS {
            switch path {
            case "/": send(context, head, .ok, "text/html; charset=utf-8", Data(Pages.test(page, facts).utf8))
            case "/info": send(context, head, .ok, "application/json", Pages.json(page.json.merging(facts.json) { a, _ in a }))
            case "/events": events(context, head, facts)
            default: send(context, head, .notFound, "text/plain", Data("404\n".utf8))
            }
        } else {
            let material = page.material
            if path == "/" {
                send(context, head, .ok, "text/html; charset=utf-8", Data(Pages.profiles(page).utf8))
            } else if path == "/device.mobileconfig" {
                SpikeLog.line("\(tag): the identity profile was downloaded")
                send(context, head, .ok, Profiles.contentType, material.identityProfile, attachment: "sll-spike-device.mobileconfig")
            } else if let ca = material.cas.first(where: { path == "/ca-\($0.id).mobileconfig" }) {
                SpikeLog.line("\(tag): the profile of \"\(ca.certificate.commonName)\" was downloaded")
                send(context, head, .ok, Profiles.contentType, ca.profile, attachment: "sll-spike-ca-\(ca.id).mobileconfig")
            } else {
                send(context, head, .notFound, "text/plain", Data("404\n".utf8))
            }
        }
    }

    private func send(
        _ context: ChannelHandlerContext, _ head: HTTPRequestHead, _ status: HTTPResponseStatus, _ type: String,
        _ body: Data, attachment: String? = nil
    ) {
        var headers = HTTPHeaders([("Content-Type", type), ("Content-Length", String(body.count)), ("Cache-Control", "no-store")])
        if let attachment { headers.add(name: "Content-Disposition", value: "attachment; filename=\"\(attachment)\"") }
        context.write(wrapOutboundOut(.head(HTTPResponseHead(version: head.version, status: status, headers: headers))), promise: nil)
        if head.method != .HEAD {
            context.write(wrapOutboundOut(.body(.byteBuffer(context.channel.allocator.buffer(bytes: body)))), promise: nil)
        }
        context.writeAndFlush(wrapOutboundOut(.end(nil)), promise: nil)
    }

    /// Three server-sent events, a second apart, then the end of the stream.
    private func events(_ context: ChannelHandlerContext, _ head: HTTPRequestHead, _ facts: ConnectionFacts) {
        let headers = HTTPHeaders([("Content-Type", "text/event-stream"), ("Cache-Control", "no-store")])
        context.writeAndFlush(wrapOutboundOut(.head(HTTPResponseHead(version: head.version, status: .ok, headers: headers))), promise: nil)
        let loop = context.eventLoop.assumeIsolated()
        let payload = String(decoding: Pages.json(page.json.merging(facts.json) { a, _ in a }), as: UTF8.self)
        for n in 1...3 {
            loop.scheduleTask(in: .seconds(Int64(n))) { [self] in
                guard context.channel.isActive else { return }
                let text = "data: \(payload)\n\n"
                context.write(wrapOutboundOut(.body(.byteBuffer(context.channel.allocator.buffer(string: text)))), promise: nil)
                if n == 3 {
                    context.writeAndFlush(wrapOutboundOut(.end(nil)), promise: nil)
                } else {
                    context.flush()
                }
            }
        }
    }
}

/// Echoes each text frame back as JSON, with what this connection carried.
final class WebSocketEcho: ChannelInboundHandler {
    typealias InboundIn = WebSocketFrame
    typealias OutboundOut = WebSocketFrame

    let page: PageFacts

    init(page: PageFacts) { self.page = page }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let frame = unwrapInboundIn(data)
        switch frame.opcode {
        case .text:
            var payload = frame.unmaskedData
            let text = payload.readString(length: payload.readableBytes) ?? ""
            var reply = page.json.merging(ConnectionFacts(context.pipeline.syncOperations).json) { a, _ in a }
            reply["echo"] = String(text.prefix(100))
            let buffer = context.channel.allocator.buffer(bytes: Pages.json(reply))
            context.writeAndFlush(wrapOutboundOut(WebSocketFrame(fin: true, opcode: .text, data: buffer)), promise: nil)
        case .ping:
            let pong = WebSocketFrame(fin: true, opcode: .pong, data: frame.unmaskedData)
            context.writeAndFlush(wrapOutboundOut(pong), promise: nil)
        case .connectionClose:
            var data = context.channel.allocator.buffer(capacity: 2)
            data.write(webSocketErrorCode: .normalClosure)
            context.writeAndFlush(wrapOutboundOut(WebSocketFrame(fin: true, opcode: .connectionClose, data: data)))
                .assumeIsolated().whenComplete { _ in context.close(promise: nil) }
        default:
            break
        }
    }
}
