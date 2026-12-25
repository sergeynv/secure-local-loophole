// 9171's listeners (docs/DESIGN.md 8): plain http on 127.0.0.1 and [::1] only, NIO's HTTP/1.1 codec, one request per
// connection (each answer closes it), small heads and bodies, an idle timeout, and a cap on connections. A connection
// whose either end isn't loopback is refused: 9171 on a trusted address is the setup listener, a server socket of its
// own in the engine, and nothing here ever answers it. Copied from smgw's SMGLocalAPI/LocalUIServer.swift (37d8c24):
// no 9173.
//
// Every request is answered within a bound, and exactly once, whatever the router or the daemon does: 30 s for a read,
// 150 s for a POST (a setup's start waits on the setup app's Touch ID, up to 90 s). Past it, 503 `timeout`, and the
// connection closes; the work goes on unobserved. Until a request is answered NIO reads nothing more of its
// connection, so an answer that never came would also keep a connection the client closed long ago.
// The peer lookup of a request starts at its head (PeerLookup), unless it's for the page's static files.
// `AdminHandler` is what the tests drive on an EmbeddedChannel.

import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOHTTP1
import NIOPosix

final class AdminHandler: ChannelInboundHandler, RemovableChannelHandler {
    typealias InboundIn = HTTPServerRequestPart
    typealias OutboundOut = HTTPServerResponsePart

    /// How long a request may take to be answered (see above).
    static let readDeadline: TimeAmount = .seconds(30)
    static let postDeadline: TimeAmount = .seconds(150)

    private let router: any AdminRouter
    private let resolver: any LoopbackPeerResolver
    private var head: HTTPRequestHead?
    private var body = ByteBuffer()
    private var tooLarge = false
    /// The whole request arrived (or a malformed one was answered): what comes after it is ignored.
    private var answered = false
    /// The answer went out: only one ever does.
    private var responded = false
    private var deadline: Scheduled<Void>?
    private var lookup: PeerLookup?

    init(router: any AdminRouter, resolver: any LoopbackPeerResolver) {
        self.router = router
        self.resolver = resolver
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        deadline?.cancel()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        switch unwrapInboundIn(data) {
        case .head(let h):
            guard head == nil, !answered else { return }
            head = h
            // While the client is surely still connected: the router reads it once the body has arrived.
            let lookup = PeerLookup(resolver: resolver, remote: context.channel.remoteAddress, local: context.channel.localAddress)
            if router.needsPeer(h.method, h.uri) { lookup.start() }
            self.lookup = lookup
        case .body(var b):
            guard !tooLarge else { return }
            if body.readableBytes + b.readableBytes > AdminAPI.maxBody {
                tooLarge = true
                body.clear()
            } else {
                body.writeBuffer(&b)
            }
        case .end:
            guard let head, !answered else { return }
            answered = true
            if tooLarge {
                write(context, AdminAPI.error(413, "too-large", "the request is too large"), head: head)
                return
            }
            let lookup = self.lookup
                ?? PeerLookup(resolver: resolver, remote: context.channel.remoteAddress, local: context.channel.localAddress)
            let request = AdminRequest(
                method: head.method, uri: head.uri, headers: head.headers, body: Data(body.readableBytesView),
                peer: { await lookup.value() })
            let router = self.router
            let limit = head.method == .POST ? Self.postDeadline : Self.readDeadline
            deadline = context.eventLoop.assumeIsolated().scheduleTask(in: limit) {
                let s = limit.nanoseconds / 1_000_000_000
                self.write(context, AdminAPI.error(
                    503, "timeout",
                    "the daemon didn't answer within \(s) s: something on this Mac is holding it up. Its log says more; "
                        + "reload the page to see what's in force"),
                    head: head)
            }
            context.eventLoop.makeFutureWithTask { await router.handle(request) }.assumeIsolated().whenComplete { result in
                let response = (try? result.get()) ?? AdminAPI.error(500, "internal", "something went wrong")
                self.write(context, response, head: head)
            }
        }
    }

    private func write(_ context: ChannelHandlerContext, _ response: AdminResponse, head: HTTPRequestHead) {
        guard !responded else { return }
        responded = true
        deadline?.cancel()
        deadline = nil
        var headers = response.headers
        headers.replaceOrAdd(name: "Connection", value: "close")
        headers.replaceOrAdd(name: "Content-Length", value: String(response.body.count))
        context.write(wrapOutboundOut(.head(HTTPResponseHead(version: .http1_1, status: response.status, headers: headers))), promise: nil)
        if head.method != .HEAD, !response.body.isEmpty {
            context.write(wrapOutboundOut(.body(.byteBuffer(ByteBuffer(bytes: response.body)))), promise: nil)
        }
        context.writeAndFlush(wrapOutboundOut(.end(nil))).assumeIsolated().whenComplete { _ in
            context.close(promise: nil)
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is IdleStateHandler.IdleStateEvent {
            // Idle before a whole request arrived: close. Once it has, the answer may wait on the setup app's Touch ID,
            // with nothing on the wire meanwhile; the answer then closes it.
            guard !answered else { return }
            context.close(promise: nil)
        } else {
            context.fireUserInboundEventTriggered(event)
        }
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        // A head NIO's parser refused: answer once, then close.
        if !answered, error is HTTPParserError {
            answered = true
            let r = AdminAPI.error(400, "malformed", "the request can't be read")
            write(context, r, head: HTTPRequestHead(version: .http1_1, method: .GET, uri: "/"))
            return
        }
        context.close(promise: nil)
    }
}

public final class AdminServer: Sendable {
    public static let addresses = ["127.0.0.1", "::1"]
    public static let maxConnections = 64

    let router: any AdminRouter
    let resolver: any LoopbackPeerResolver
    let group: any EventLoopGroup
    private let channels = NIOLockedValueBox<[any Channel]>([])
    private let open = NIOLockedValueBox(0)
    /// Says what couldn't be bound, when one of the two addresses can't be.
    let warn: @Sendable (String) -> Void

    /// A connection refused at accept: over the cap, or not loopback at both ends.
    struct Refused: Error {}

    public struct Unbound: Error, CustomStringConvertible {
        public let message: String
        public var description: String { message }
    }

    public init(
        router: any AdminRouter, resolver: any LoopbackPeerResolver = LibprocPeerResolver(), group: any EventLoopGroup,
        warn: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        self.router = router
        self.warn = warn
        self.resolver = resolver
        self.group = group
    }

    /// Both ends loopback: the only connections the admin page answers.
    static func isLoopbackConnection(_ channel: any Channel) -> Bool {
        guard let remote = channel.remoteAddress, let local = channel.localAddress else { return false }
        return LibprocPeerResolver.loopbackBytes(remote) != nil && LibprocPeerResolver.loopbackBytes(local) != nil
    }

    /// The pipeline of one accepted connection.
    static func configure(_ channel: any Channel, router: any AdminRouter, resolver: any LoopbackPeerResolver) throws {
        var limits = NIOHTTPDecoderLimitConfiguration()
        limits.maxHeaderListSize = 16 * 1024
        limits.maxHeaderFieldSize = 16 * 1024
        limits.maxHeaderFieldCount = 64
        let sync = channel.pipeline.syncOperations
        try sync.addHandler(IdleStateHandler(allTimeout: .seconds(30)))
        try sync.configureHTTPServerPipeline(
            withPipeliningAssistance: true, withErrorHandling: false,
            withEncoderConfiguration: HTTPResponseEncoder.Configuration(), withDecoderLimitConfiguration: limits)
        try sync.addHandler(AdminHandler(router: router, resolver: resolver))
    }

    /// Binds 127.0.0.1:9171 and [::1]:9171. Throws if neither can be bound.
    public func start(port: Int = AdminAPI.port) async throws {
        let router = self.router
        let resolver = self.resolver
        let open = self.open
        var bound: [any Channel] = []
        var errors: [String] = []
        for address in Self.addresses {
            let bootstrap = ServerBootstrap(group: group)
                .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
                .serverChannelOption(ChannelOptions.backlog, value: 64)
                .childChannelInitializer { channel in
                    let admitted = open.withLockedValue { n -> Bool in
                        guard n < Self.maxConnections else { return false }
                        n += 1
                        return true
                    }
                    guard admitted, Self.isLoopbackConnection(channel) else {
                        if admitted { open.withLockedValue { $0 -= 1 } }
                        return channel.eventLoop.makeFailedFuture(Refused())
                    }
                    channel.closeFuture.whenComplete { _ in open.withLockedValue { $0 -= 1 } }
                    return channel.eventLoop.makeCompletedFuture {
                        try Self.configure(channel, router: router, resolver: resolver)
                    }
                }
            do {
                bound.append(try await bootstrap.bind(host: address, port: port).get())
            } catch {
                errors.append("\(address): \(error)")
            }
        }
        guard !bound.isEmpty else {
            throw Unbound(message: "\(port) can't be bound: \(errors.joined(separator: "; "))")
        }
        channels.withLockedValue { $0 = bound }
        for e in errors { warn("\(port) isn't on \(e)") }
    }

    public func stop() async {
        let all = channels.withLockedValue { c -> [any Channel] in
            let all = c
            c = []
            return all
        }
        for c in all { try? await c.close().get() }
    }
}
