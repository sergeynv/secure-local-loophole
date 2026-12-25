// The listeners themselves: one SwiftNIO ServerBootstrap per binding, on its one address, never a wildcard
// (docs/DESIGN.md 5). Pinned to its interface with IP_BOUND_IF, read back after the bind; each accepted connection's
// local address compared with the binding's. Thin: the options come from SocketOptions, the decisions from
// ListenerPlan and ListenerSet. The in-memory tests never bind a socket; `loophole selftest --sockets` exercises this
// for real. Copied from smgw's SMGNet/NIOListenerFactory.swift.
//
// The proxy engine plugs in through `ChildInitializer`, which gets each accepted channel and the binding it arrived
// on. This file knows nothing of SLLProxy's types.

import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOPosix
import SLLCore

public struct NIOListenerFactory: ListenerFactory {
    /// Sets up an accepted connection's pipeline (TLS, HTTP, the proxy). Called on the child's event loop.
    public typealias ChildInitializer = @Sendable (any Channel, Binding) -> EventLoopFuture<Void>

    public let group: any EventLoopGroup
    public let backlog: Int32
    public let childInitializer: ChildInitializer

    public init(group: any EventLoopGroup, backlog: Int32 = 256, childInitializer: @escaping ChildInitializer) {
        self.group = group
        self.backlog = backlog
        self.childInitializer = childInitializer
    }

    public func open(_ binding: Binding, isWanted: @escaping @Sendable (Binding) -> Bool) async throws -> any OpenListener {
        if let why = ListenerPlan.refusal(binding) { throw ListenerError.refused(binding, why) }
        guard let serverOptions = SocketOptions.server(interfaceIndex: binding.interfaceIndex),
            let pin = serverOptions.first(where: { $0.level == IPPROTO_IP && $0.name == SocketOptions.ipBoundIF })
        else {
            throw ListenerError.refused(binding, "no interface index to pin to")
        }
        let tracker = ChildChannelTracker()
        let initializer = childInitializer
        var bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.backlog, value: backlog)
        for o in serverOptions { bootstrap = bootstrap.serverChannelOption(Self.option(o), value: o.value) }
        // Not `allowRemoteHalfClosure`: with it, NIOSSL (2.39.1) doesn't finish its own TLS shutdown when the device's
        // close_notify arrives while the gateway is closing; it only reports the half-close, and the channel lingers
        // until NIOSSL's shutdown timeout. Safari doesn't half-close TLS, so nothing is lost without it.
        for o in SocketOptions.child { bootstrap = bootstrap.childChannelOption(Self.option(o), value: o.value) }
        bootstrap = bootstrap.childChannelInitializer { channel in
            // Refused: the listener is closing, the binding is no longer wanted, or the connection arrived at an
            // address it shouldn't have. The accept handler closes the channel on a failed initializer.
            guard isWanted(binding), tracker.track(channel) else {
                return channel.eventLoop.makeFailedFuture(ListenerError.notAccepting(binding))
            }
            guard let local = channel.localAddress?.ipAddress, local == binding.address.description else {
                return channel.eventLoop.makeFailedFuture(ListenerError.notAccepting(binding))
            }
            return initializer(channel, binding)
        }

        let address = try SocketAddress(ipAddress: binding.address.description, port: binding.port)
        let server = try await bootstrap.bind(to: address).get()
        // Belt and braces: the pin is what keeps en8's packets off an en0 listener.
        do {
            let pinned = try await server.getOption(Self.option(pin)).get()
            guard pinned == pin.value else {
                throw ListenerError.notPinned(binding, pinned)
            }
        } catch {
            try? await server.close().get()
            throw error
        }
        return NIOListener(binding: binding, server: server, tracker: tracker)
    }

    static func option(_ o: SocketOptionSetting) -> ChannelOptions.Types.SocketOption {
        ChannelOptions.Types.SocketOption(level: NIOBSDSocket.OptionLevel(rawValue: o.level), name: NIOBSDSocket.Option(rawValue: o.name))
    }
}

public enum ListenerError: Error, Equatable, CustomStringConvertible {
    case refused(Binding, String)
    case notPinned(Binding, Int32)
    case notAccepting(Binding)

    public var description: String {
        switch self {
        case .refused(let b, let why): return "\(b) refused: \(why)"
        case .notPinned(let b, let got): return "\(b) isn't pinned to interface \(b.interfaceIndex) (IP_BOUND_IF reads \(got))"
        case .notAccepting(let b): return "\(b) isn't accepting connections"
        }
    }
}

final class NIOListener: OpenListener {
    let binding: Binding
    let server: any Channel
    let tracker: ChildChannelTracker

    init(binding: Binding, server: any Channel, tracker: ChildChannelTracker) {
        self.binding = binding
        self.server = server
        self.tracker = tracker
    }

    func close() async {
        // No more children from here; then the server, then every connection it accepted.
        let children = tracker.closeAll()
        try? await server.close().get()
        for child in children { try? await child.close().get() }
    }
}

/// The connections one listener accepted, so closing the listener closes them too (docs/DESIGN.md 5: "Ports close at
/// once when an interface leaves the trusted network, connections included").
public final class ChildChannelTracker: Sendable {
    private struct State {
        var closed = false
        var children: [ObjectIdentifier: any Channel] = [:]
    }

    private let state = NIOLockedValueBox(State())

    public init() {}

    /// Starts tracking `channel` until it closes. False once the tracker is closed: the caller must refuse it.
    public func track(_ channel: any Channel) -> Bool {
        let id = ObjectIdentifier(channel)
        let accepted = state.withLockedValue { s -> Bool in
            guard !s.closed else { return false }
            s.children[id] = channel
            return true
        }
        if accepted {
            channel.closeFuture.whenComplete { [state] _ in
                state.withLockedValue { _ = $0.children.removeValue(forKey: id) }
            }
        }
        return accepted
    }

    /// Stops tracking, refuses every later `track`, and returns the connections still open, to close.
    public func closeAll() -> [any Channel] {
        state.withLockedValue { s in
            s.closed = true
            let all = Array(s.children.values)
            s.children = [:]
            return all
        }
    }

    public var count: Int { state.withLockedValue { $0.children.count } }
}
