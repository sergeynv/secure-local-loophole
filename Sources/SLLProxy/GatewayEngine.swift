// The engine: one per daemon, shared by every listener (docs/DESIGN.md 2, 10). Adapted from smgw's
// SMGProxy/GatewayEngine.swift: the client trust root is the device signer, each listener presents the server
// certificate of the CA covering its address, there's no TLS cap, no source filter, and required ports always refuse
// a certificate that isn't on the device list at the handshake.
//
//  accepted channel ─► ConnectionGuardHandler (caps; the registry, for removals)
//                   ─► PlainOrTLSHandler (the first byte: 0x16 is a TLS handshake)
//        TLS:   NIOSSLServerHandler (device signer named; verification callback)
//                   ─► TLSHandshakeHandler (120 s deadline; who it is)
//        plain: RawResponseWriter (for the 408)
//                   ─► HTTPResponseEncoder, HTTPRequestDecoder (limits), HTTPServerPipelineHandler, header validator
//                   ─► GatewayHandler (every request through RequestGate; then a local answer or the upstream)
//
// Binding (addresses, IP_BOUND_IF, the listener set) is SLLNet's: its NIOListenerFactory builds a ServerBootstrap per
// address and port, sets SocketOptions.child on every accepted connection, and calls `GatewayListener.configure`
// through the daemon's ListenerDirectory.

import Foundation
import NIOCore
import NIOHTTP1
import NIOSSL
import NIOTLS
import SwiftASN1
import X509

public final class GatewayEngine: Sendable {
    public let authorizer: any DeviceAuthorizer
    public let connector: any UpstreamConnector
    public let registry: ConnectionRegistry
    public let log: any ProxyLogSink
    public let timeouts: ProxyTimeouts
    public let limits: ProxyLimits
    /// Each service's last connect to its upstream, as its requests found it: for the admin page's state.
    public let upstreams: UpstreamOutcomes
    /// The clock certificate validity is checked against, and an upstream connect's time noted by.
    let now: @Sendable () -> Date

    public init(
        authorizer: any DeviceAuthorizer,
        connector: any UpstreamConnector = LoopbackUpstreamConnector(),
        registry: ConnectionRegistry = ConnectionRegistry(),
        log: any ProxyLogSink = DiscardingLogSink(),
        timeouts: ProxyTimeouts = ProxyTimeouts(),
        limits: ProxyLimits = ProxyLimits(),
        upstreams: UpstreamOutcomes = UpstreamOutcomes(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.authorizer = authorizer
        self.connector = connector
        self.registry = registry
        self.log = log
        self.timeouts = timeouts
        self.limits = limits
        self.upstreams = upstreams
        self.now = now
    }

    /// Prepares a listener: builds its TLS context once, to share across its connections.
    public func listener(_ configuration: ListenerConfiguration) throws -> GatewayListener {
        try GatewayListener(configuration: configuration, engine: self)
    }

    /// Closes the connections whose certificates the device list no longer authorizes, keep-alive, SSE and WebSocket
    /// included: call it after every change that shrinks the list (a removal; an expiry).
    @discardableResult
    public func reauthorizeConnections() -> Int {
        registry.reauthorize(using: authorizer, at: now())
    }
}

/// One listener, ready to set up the channels its server accepts.
public struct GatewayListener: Sendable {
    public let configuration: ListenerConfiguration
    public let engine: GatewayEngine
    let sslContext: NIOSSLContext
    let policy: ClientCertificatePolicy

    /// A listener configuration that would weaken the gateway.
    public enum ConfigurationError: Error, Equatable {
        /// A port outside 1...65535.
        case invalidPort(Int)
        /// A REQUIRED port answering plain http itself: plain http there may only redirect or be refused.
        case plainHTTPServedOnARequiredPort
    }

    init(configuration: ListenerConfiguration, engine: GatewayEngine) throws {
        let ports = [configuration.service.listenPort] + {
            if case .upstream(let port) = configuration.service.target { return [port] } else { return [] }
        }()
        if let bad = ports.first(where: { !(1...65535).contains($0) }) { throw ConfigurationError.invalidPort(bad) }
        if configuration.clientCertificates == .required, case .local = configuration.plainHTTP {
            throw ConfigurationError.plainHTTPServedOnARequiredPort
        }
        self.configuration = configuration
        self.engine = engine
        self.policy = try ClientCertificatePolicy(deviceSigner: configuration.tls.deviceSigner)
        self.sslContext = try NIOSSLContext(configuration: Self.tlsConfiguration(configuration))
    }

    /// The TLS configuration (docs/DESIGN.md 3, 10): this listener's server certificate, the device signer as the one
    /// trust root and named in every CertificateRequest, the client certificate required or optional, TLS 1.2 or 1.3
    /// with no cap (Safari's sheet works under both), HTTP/1.1 only, no renegotiation.
    static func tlsConfiguration(_ c: ListenerConfiguration) throws -> TLSConfiguration {
        let signer = try NIOSSLCertificate(bytes: try c.tls.deviceSigner.derBytesForTLS(), format: .der)
        var tls = TLSConfiguration.makeServerConfiguration(
            certificateChain: c.tls.certificateChain.map { .certificate($0) }, privateKey: .privateKey(c.tls.privateKey))
        // Safari offers a device identity only when the CertificateRequest names its issuer, even one the device doesn't
        // trust (spike B2). The default is false.
        tls.sendCANameList = true
        tls.trustRoots = .certificates([signer])
        tls.additionalTrustRoots = []
        tls.certificateVerification = c.clientCertificates == .required ? .noHostnameVerification : .optionalVerification
        tls.minimumTLSVersion = .tlsv12
        tls.maximumTLSVersion = nil
        tls.renegotiationSupport = .none
        tls.applicationProtocols = ["http/1.1"]
        return tls
    }

    /// Sets up an accepted channel. Call on the channel's event loop, before it becomes active.
    public func configure(_ channel: any Channel) throws {
        let connection = ConnectionState(channel: channel, sink: engine.log, service: configuration.service.name)
        let sync = channel.pipeline.syncOperations
        try sync.addHandler(ConnectionGuardHandler(registry: engine.registry, connection: connection))
        try sync.addHandler(PlainOrTLSHandler(listener: self, connection: connection))
    }

    /// For `ServerBootstrap.childChannelInitializer`.
    public var childChannelInitializer: @Sendable (any Channel) -> EventLoopFuture<Void> {
        let listener = self
        return { channel in
            channel.eventLoop.makeCompletedFuture { try listener.configure(channel) }
        }
    }

    // MARK: Stages

    /// The TLS stage, once the first byte says TLS.
    func addTLS(to pipeline: ChannelPipeline.SynchronousOperations, after handler: any ChannelHandler,
                connection: ConnectionState, deadline: NIODeadline) throws {
        let policy = self.policy
        let authorizer = engine.authorizer
        let now = engine.now
        // Required ports refuse at the handshake a certificate the device list doesn't authorize; the setup port lets
        // a signer-issued one through, and its responder decides.
        let requireAuthorized = configuration.clientCertificates == .required
        // Runs on the channel's event loop, during the handshake, and completes its promise at once (an asynchronous
        // one would stall the in-memory tests, and there's nothing slow to wait for).
        let tls = NIOSSLServerHandler(context: sslContext, customVerificationCallback: { chain, promise in
            switch policy.evaluate(
                peerChain: chain, now: now(), authorizer: authorizer, requireAuthorized: requireAuthorized)
            {
            case .success:
                promise.succeed(.certificateVerified)
            case .failure(let rejection):
                connection.rejection = rejection.rawValue
                promise.succeed(.failed)
            }
        })
        let watcher = TLSHandshakeHandler(listener: self, connection: connection, tls: tls, deadline: deadline)
        try pipeline.addHandler(tls, position: .after(handler))
        try pipeline.addHandler(watcher, position: .after(tls))
    }

    /// The HTTP stage: NIO's server codec and the gateway, after `handler`.
    func addHTTP(to pipeline: ChannelPipeline.SynchronousOperations, after handler: any ChannelHandler,
                 connection: ConnectionState, isTLS: Bool) throws {
        let watcher = ClientDepartureWatcher()
        try pipeline.addHandler(watcher, position: .after(handler))
        try pipeline.configureHTTPServerPipeline(
            position: .after(watcher),
            withPipeliningAssistance: true,
            withServerUpgrade: nil,
            withErrorHandling: false,  // the gateway answers parse errors itself: 431 for the header limits
            withOutboundHeaderValidation: true,
            withEncoderConfiguration: HTTPResponseEncoder.Configuration(),
            withDecoderLimitConfiguration: engine.limits.decoderLimits)
        try pipeline.addHandler(GatewayHandler(listener: self, connection: connection, isTLS: isTLS))
    }
}

extension Certificate {
    func derBytesForTLS() throws -> [UInt8] {
        var serializer = DER.Serializer()
        try serializer.serialize(self)
        return serializer.serializedBytes
    }
}

// MARK: The first byte

/// Waits for the first byte: 0x16 (a TLS handshake record) sets up TLS; anything else is plain http. Until then, and
/// through the TLS handshake, one deadline runs from accept: 120 s, for Safari's certificate sheet.
final class PlainOrTLSHandler: ChannelInboundHandler, RemovableChannelHandler {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer

    private let listener: GatewayListener
    private let connection: ConnectionState
    private var deadline: NIODeadline?
    private var timer: Scheduled<Void>?
    private var decided = false

    init(listener: GatewayListener, connection: ConnectionState) {
        self.listener = listener
        self.connection = connection
    }

    func handlerAdded(context: ChannelHandlerContext) {
        if context.channel.isActive { arm(context) }
    }

    func channelActive(context: ChannelHandlerContext) {
        arm(context)
        context.fireChannelActive()
    }

    private func arm(_ context: ChannelHandlerContext) {
        guard deadline == nil else { return }
        // The loop's clock, not the system's: they're the same in production, and an EmbeddedEventLoop's is virtual.
        let deadline = context.eventLoop.now + listener.engine.timeouts.handshake
        self.deadline = deadline
        timer = context.eventLoop.assumeIsolated().scheduleTask(deadline: deadline) { [connection] in
            connection.log.event(.handshakeTimedOut, reason: "nothing received")
            context.close(promise: nil)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard !decided else { return context.fireChannelRead(data) }
        let buffer = unwrapInboundIn(data)
        guard let first = buffer.getInteger(at: buffer.readerIndex, as: UInt8.self) else { return }
        decided = true
        timer?.cancel()
        timer = nil
        let sync = context.pipeline.syncOperations
        do {
            if first == 0x16 {
                try listener.addTLS(
                    to: sync, after: self, connection: connection,
                    deadline: deadline ?? context.eventLoop.now + listener.engine.timeouts.handshake)
            } else {
                if case .refuse = listener.configuration.plainHTTP {
                    connection.log.event(.connectionRefused, reason: "plain http")
                    context.close(promise: nil)
                    return
                }
                let writer = RawResponseWriter()
                try sync.addHandler(writer, position: .after(self))
                try listener.addHTTP(to: sync, after: writer, connection: connection, isTLS: false)
            }
        } catch {
            context.close(promise: nil)
            return
        }
        context.fireChannelRead(data)
        sync.removeHandler(context: context, promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        timer?.cancel()
        context.fireChannelInactive()
    }
}

// MARK: The TLS handshake

/// Closes the connection unless the handshake completes by the deadline; then decides who the client is, re-checks the
/// certificate (a resumed session skips the callback), registers the connection as the device's, adds the HTTP stage,
/// and steps out.
final class TLSHandshakeHandler: ChannelInboundHandler, RemovableChannelHandler {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer

    private let listener: GatewayListener
    private let connection: ConnectionState
    private let tls: NIOSSLServerHandler
    private let deadline: NIODeadline
    private var timer: Scheduled<Void>?
    private var finished = false

    init(listener: GatewayListener, connection: ConnectionState, tls: NIOSSLServerHandler, deadline: NIODeadline) {
        self.listener = listener
        self.connection = connection
        self.tls = tls
        self.deadline = deadline
    }

    func handlerAdded(context: ChannelHandlerContext) {
        timer = context.eventLoop.assumeIsolated().scheduleTask(deadline: deadline) { [weak self] in
            guard let self, !self.finished else { return }
            self.finished = true
            self.connection.log.event(.handshakeTimedOut, reason: "no completed handshake")
            context.close(promise: nil)
        }
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        timer?.cancel()
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        guard let tlsEvent = event as? TLSUserEvent, case .handshakeCompleted = tlsEvent, !finished else {
            return context.fireUserInboundEventTriggered(event)
        }
        finished = true
        timer?.cancel()
        guard establish(context) else {
            context.close(promise: nil)
            return
        }
        do {
            try listener.addHTTP(to: context.pipeline.syncOperations, after: self, connection: connection, isTLS: true)
        } catch {
            context.close(promise: nil)
            return
        }
        context.fireUserInboundEventTriggered(event)
        context.pipeline.syncOperations.removeHandler(context: context, promise: nil)
    }

    /// Who the client is. False means: close.
    private func establish(_ context: ChannelHandlerContext) -> Bool {
        let configuration = listener.configuration
        let engine = listener.engine
        guard let peer = tls.peerCertificate else {
            guard configuration.clientCertificates == .optional else {
                connection.log.event(.handshakeFailed, reason: "no certificate")
                return false
            }
            connection.identity = .anonymous
            return true
        }
        let fingerprint: CertificateFingerprint
        let now = engine.now()
        switch listener.policy.evaluate(
            peerChain: [peer], now: now, authorizer: engine.authorizer,
            requireAuthorized: configuration.clientCertificates == .required)
        {
        case .success(let fp):
            fingerprint = fp
        case .failure(let rejection):
            connection.log.event(
                .handshakeFailed, certificate: try? CertificateFingerprint(derBytes: peer.toDERBytes()),
                reason: rejection.rawValue)
            return false
        }
        connection.identity = .certificate(fingerprint)
        let device = engine.authorizer.authorization(forCertificateSHA256: fingerprint, at: now).authorizedDevice
        // Removed between the two looks: refused, so that every connection on a required port is a device's, and a
        // later removal finds it.
        if device == nil, configuration.clientCertificates == .required {
            connection.log.event(.handshakeFailed, certificate: fingerprint, reason: ClientCertificateRejection.notEnrolled.rawValue)
            return false
        }
        if let id = connection.registryID,
            case .failure(let refusal) = engine.registry.authenticate(id, fingerprint: fingerprint, device: device)
        {
            connection.log.event(.connectionRefused, device: device, reason: refusal.rawValue)
            return false
        }
        return true
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        guard !finished else { return context.fireErrorCaught(error) }
        finished = true
        timer?.cancel()
        connection.log.event(
            .handshakeFailed, reason: connection.rejection ?? TLSErrorText.summary(of: error))
        context.close(promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        timer?.cancel()
        if !finished {
            finished = true
            connection.log.event(.handshakeFailed, reason: "closed by the client during the handshake")
        }
        context.fireChannelInactive()
    }
}

enum TLSErrorText {
    /// BoringSSL's reason, e.g. "PEER_DID_NOT_RETURN_A_CERTIFICATE", without the source paths around it.
    static func summary(of error: any Error) -> String {
        let text = String(describing: error)
        if let range = text.range(of: "OPENSSL_internal:") {
            let rest = text[range.upperBound...]
            return String(rest.prefix { $0 != " " && $0 != "]" && $0 != ")" })
        }
        return String(text.prefix(80))
    }
}

// MARK: Raw answers below the HTTP codec

/// Writes a fixed raw response, then closes: for the plain-http 408, sent when no request head ever arrived (the HTTP
/// handlers above can't answer a request they never saw).
final class RawResponseWriter: ChannelOutboundHandler, RemovableChannelHandler {
    typealias OutboundIn = IOData
    typealias OutboundOut = ByteBuffer

    enum Event { case requestTimeout }

    func triggerUserOutboundEvent(context: ChannelHandlerContext, event: Any, promise: EventLoopPromise<Void>?) {
        guard case .requestTimeout? = event as? Event else {
            return context.triggerUserOutboundEvent(event, promise: promise)
        }
        let bytes = context.channel.allocator.buffer(
            string: "HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        context.writeAndFlush(wrapOutboundOut(bytes)).assumeIsolated().whenComplete { _ in
            context.close(promise: nil)
        }
        promise?.succeed(())
    }
}
