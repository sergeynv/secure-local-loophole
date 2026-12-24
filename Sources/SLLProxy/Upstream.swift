// Connecting to upstreams, and the socket options of accepted connections (docs/DESIGN.md 5, 10). Copied from smgw's
// SMGProxy/Upstream.swift: upstreams on 127.0.0.1 only.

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

/// The child-channel options of every listener: TCP keepalive finds a vanished device (it walked away mid-stream,
/// or slept) and frees its connection in about a minute, values found on a real network.
public enum AcceptedSocketOptions {
    /// macOS's `<netinet/tcp.h>`: idle seconds before keepalive probes.
    public static let tcpKeepAlive: CInt = 0x10
    /// Seconds between probes.
    public static let tcpKeepInterval: CInt = 0x101
    /// Unanswered probes before the connection drops.
    public static let tcpKeepCount: CInt = 0x102
    /// How long unacknowledged data may be retransmitted before the connection drops.
    public static let tcpRetransmitDropTime: CInt = 0x80

    /// The options and their values, for `ServerBootstrap.childChannelOption` (or a client socket, to check them).
    public static let socketOptions: [(option: ChannelOptions.Types.SocketOption, value: SocketOptionValue)] = [
        (.socketOption(.so_keepalive), 1),
        (tcp(tcpKeepAlive), 30),
        (tcp(tcpKeepInterval), 10),
        (tcp(tcpKeepCount), 3),
        (tcp(tcpRetransmitDropTime), 60),
        (.tcpOption(.tcp_nodelay), 1),
    ]

    private static func tcp(_ name: CInt) -> ChannelOptions.Types.SocketOption {
        ChannelOptions.Types.SocketOption(level: .tcp, name: NIOBSDSocket.Option(rawValue: name))
    }
}

extension ServerBootstrap {
    /// Applies the accepted connections' options: dead-peer detection and no Nagle.
    ///
    /// Not `allowRemoteHalfClosure`: with it, NIOSSL (2.39.1) doesn't finish its own TLS shutdown when the device's
    /// close_notify arrives while the gateway is closing; it only reports the half-close, and the channel lingers
    /// until NIOSSL's shutdown timeout. Safari doesn't half-close TLS, so nothing is lost without it.
    public func sllAcceptedSocketOptions() -> ServerBootstrap {
        var bootstrap = self
        for (option, value) in AcceptedSocketOptions.socketOptions {
            bootstrap = bootstrap.childChannelOption(option, value: value)
        }
        return bootstrap
    }
}
