// The listener set as a pure function (docs/DESIGN.md 5): from the listeners open now and the exposure plan's
// bindings, what to close and what to open. The ListenerSet applies it; this file decides it, so it's tested without
// a socket. Adapted from smgw's SMGNet/ListenerPlan.swift: bindings carry no subnet or source filter, and the port
// rule is one for every listener, since the plan doesn't know the config's home port.

import Foundation
import SLLCore

/// A socket's identity: two bindings on one address and port can't both be open.
public struct SocketKey: Hashable, Sendable, Comparable, CustomStringConvertible {
    public let address: IPv4Address
    public let port: Int

    public init(_ b: Binding) {
        address = b.address
        port = b.port
    }

    public static func < (a: Self, b: Self) -> Bool { (a.address, a.port) < (b.address, b.port) }
    public var description: String { "\(address):\(port)" }
}

/// What to do to the open listeners.
public struct ListenerChanges: Equatable, Sendable {
    /// Close these first, servers and their connections.
    public var close: [Binding]
    /// Then open these.
    public var open: [Binding]
    /// Bindings that are wanted but never opened, and why. Any of them that's open is in `close`.
    public var refused: [Binding: String]

    public var isEmpty: Bool { close.isEmpty && open.isEmpty }
}

public enum ListenerPlan {
    /// The order changes are made in, so logs and tests are stable.
    public static func sorted(_ bindings: some Sequence<Binding>) -> [Binding] {
        bindings.sorted {
            (SocketKey($0), $0.interface, $0.service.description) < (SocketKey($1), $1.interface, $1.service.description)
        }
    }

    /// Whether any listener but the setup's may be on `port`: unprivileged, not 9171 (the admin page's and the
    /// setup's), not the spikes'. The home page's port is allowed: its binding is on it. That a service doesn't take
    /// the home port is the config's rule (`Ports.isAllowedServicePort`), checked where the home port is known.
    public static func isAllowedListenerPort(_ port: Int) -> Bool {
        Ports.serviceRange.contains(port) && port != Ports.ui && !Ports.spikes.contains(port)
    }

    /// Why a binding must never be opened, whatever the plan says, or nil. SLLCore never plans these; this is the
    /// last check before a socket.
    public static func refusal(_ b: Binding) -> String? {
        if b.address.isLoopback { return "\(b.address) is loopback: listeners never go on loopback" }
        if b.address.isLinkLocal { return "\(b.address) is link-local" }
        if b.address.value == 0 { return "0.0.0.0 would listen on every interface" }
        if b.address.value == UInt32.max || b.address.octets[0] >= 224 { return "\(b.address) isn't a unicast address" }
        if b.service == .setup {
            // The one binding on a reserved port: the daemon's setup listener, only ever on 9171, and never on
            // loopback (checked above), where 9171 is the admin page's own server.
            if b.port != Ports.setup { return "the setup listener is only ever on \(Ports.setup)" }
        } else if !isAllowedListenerPort(b.port) {
            return "\(b.port) isn't allowed: a listener's port must be 1024-65535, and not \(Ports.ui) or "
                + "\(Ports.spikes.lowerBound) to \(Ports.spikes.upperBound)"
        }
        if b.interfaceIndex == 0 || b.interfaceIndex > UInt32(Int32.max) { return "no interface index to pin to" }
        return nil
    }

    /// The changes that take `open` to `desired`.
    ///
    /// - Every binding open now but not wanted is closed. Any change to a binding (its interface index or its CA)
    ///   closes it and opens the new one.
    /// - A binding that fails `refusal`, or shares its address and port with another wanted binding, is refused, and
    ///   closed if it's open: in a conflict none of them is believed.
    public static func changes(open: Set<Binding>, desired: Set<Binding>) -> ListenerChanges {
        var refused: [Binding: String] = [:]
        var valid: [Binding] = []
        for b in desired {
            if let why = refusal(b) { refused[b] = why } else { valid.append(b) }
        }
        let bySocket = Dictionary(grouping: valid, by: SocketKey.init)
        var wanted = Set<Binding>()
        for (key, group) in bySocket {
            if group.count == 1 {
                wanted.insert(group[0])
            } else {
                let who = sorted(group).map { "\($0.service) (\($0.interface))" }.joined(separator: " and ")
                for b in group { refused[b] = "\(key) is wanted twice: \(who)" }
            }
        }
        return ListenerChanges(
            close: sorted(open.subtracting(wanted)), open: sorted(wanted.subtracting(open)), refused: refused)
    }
}
