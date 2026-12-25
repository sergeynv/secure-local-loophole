// Connecting to upstreams (docs/DESIGN.md 5, 10). Copied from smgw's SMGProxy/Upstream.swift: upstreams on 127.0.0.1
// only. The accepted connections' socket options are SLLNet's (SocketOptions.child).

import NIOCore
import NIOPosix

/// Opens the connection to a service's upstream on loopback. The engine uses `LoopbackUpstreamConnector`; the tests use
/// an in-memory one, since a sandboxed session can't listen.
public protocol UpstreamConnector: Sendable {
    /// Connects to `127.0.0.1:<port>` on `eventLoop` (the client connection's own loop, so both sides of a proxied
    /// exchange stay on one thread), runs `initializer` on the new channel, and returns it once connected.
    func connect(
        toPort port: Int,
        on eventLoop: any EventLoop,
        connectTimeout: TimeAmount,
        initializer: @escaping @Sendable (any Channel) -> EventLoopFuture<Void>
    ) -> EventLoopFuture<any Channel>
}

/// The real connector: NIO's `ClientBootstrap` to `127.0.0.1`, and nowhere else.
public struct LoopbackUpstreamConnector: UpstreamConnector {
    public struct InvalidPort: Error {}

    public init() {}

    public func connect(
        toPort port: Int,
        on eventLoop: any EventLoop,
        connectTimeout: TimeAmount,
        initializer: @escaping @Sendable (any Channel) -> EventLoopFuture<Void>
    ) -> EventLoopFuture<any Channel> {
        guard (1...65535).contains(port) else { return eventLoop.makeFailedFuture(InvalidPort()) }
        let address: SocketAddress
        do {
            address = try SocketAddress(ipAddress: "127.0.0.1", port: port)
        } catch {
            return eventLoop.makeFailedFuture(error)
        }
        // No half-closure: an upstream's EOF must reach the gateway as the connection closing, so that a response
        // cut short is noticed at once.
        return ClientBootstrap(group: eventLoop)
            .connectTimeout(connectTimeout)
            .channelOption(.tcpOption(.tcp_nodelay), value: 1)
            .channelInitializer(initializer)
            .connect(to: address)
    }
}
