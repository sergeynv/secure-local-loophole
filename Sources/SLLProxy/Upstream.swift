// Connecting to upstreams (docs/DESIGN.md 5, 10). Copied from smgw's SMGProxy/Upstream.swift: upstreams on 127.0.0.1
// only. The accepted connections' socket options are SLLNet's (SocketOptions.child). New in SLL: each service's last
// connect, for the admin page's state (UpstreamOutcomes).

import Foundation
import NIOConcurrencyHelpers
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

// MARK: What the last connect did

/// How a service's most recent connect to its upstream on 127.0.0.1 went (docs/DESIGN.md 5, 8): it connected, or it
/// didn't (refused, any other connect error, or no connection within `ProxyTimeouts.upstreamConnect`), and when.
/// Only the TCP connect: what the app then answers, an HTTP error included, isn't this record's business.
public struct UpstreamOutcome: Sendable, Hashable {
    public var connected: Bool
    /// The port it connected to, or tried: the service's own.
    public var port: Int
    public var at: Date

    public init(connected: Bool, port: Int, at: Date) {
        self.connected = connected
        self.port = port
        self.at = at
    }
}

/// Each service's last upstream connect, by its name as its listener's options give it (a service's id), for the
/// admin page's state: whether a device's request found anybody on 127.0.0.1:<port>. New in SLL. In memory only,
/// never written to disk, and empty when the daemon starts. Nothing here connects, polls or keeps a timer: it only
/// notes what a device's request did. Event loops write it under a lock; the newest attempt wins, by its time.
public final class UpstreamOutcomes: Sendable {
    private let box = NIOLockedValueBox([String: UpstreamOutcome]())

    public init() {}

    /// Notes a connect that just ended. One older than the outcome held (two loops finishing out of order) is dropped.
    public func record(service: String, port: Int, connected: Bool, at: Date) {
        box.withLockedValue { all in
            if let held = all[service], held.at > at { return }
            all[service] = UpstreamOutcome(connected: connected, port: port, at: at)
        }
    }

    /// The service's last connect since the daemon started; nil before its first.
    public func outcome(of service: String) -> UpstreamOutcome? { box.withLockedValue { $0[service] } }

    /// Forgets a service's record: it was removed.
    public func forget(_ service: String) { _ = box.withLockedValue { $0.removeValue(forKey: service) } }
}
