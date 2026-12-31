// `GET /api/v1/sockets` (docs/DESIGN.md 5, 8): the listening sockets, scanned when the page asks, each in
// exactly one place by where it's bound, with Expose on the loopback TCP lines a service could forward to. Pure: built
// from one `SocketTable` and the `GatewayState`, so it's tested over fixtures with no socket. Adapted from smgw's
// SMGDaemon/PortsView.swift: SLL's own listeners come from the state's open listeners, a service listens on its own
// port (no listen port apart from the upstream's), and the Expose dialog's facts are about one port at every trusted
// address. No regular scan: nothing here runs unless the page asks (its sockets pop-up while it's open; its Services
// table's Program column at load, after a service change and on Scan again).
//
//   bound to ─► `*`, not pinned                   "wildcard", by family: any IPv4, any IPv4 + IPv6 (dual-stack), IPv6
//            ─► `*`, pinned, interface unknown    "wildcard_pinned_unknown", by family
//            ─► loopback (127/8, ::1)             lo0's group, by address
//            ─► an address an interface has       that interface's group, by address (link-local under its scope)
//            ─► an address no interface has now   "no_interface"
//
// A wildcard is listed once, in its group; each interface's row counts the ones that may reach it (`Reach`).

import Foundation
import SLLCore
import SLLNet

public struct SocketsWire: Encodable, Sendable {
    public struct Group: Encodable, Sendable {
        /// `wildcard`, `wildcard_pinned_unknown`, `interface` or `no_interface`.
        let kind: String
        /// Stable across scans, for the page's open/closed folds: `wildcard`, `if:en0`, …
        let key: String
        let interface: StateWire.Interface?
        /// An interface the state lists (the watcher sees it), rather than lo0 or one known only from a socket.
        let listed: Bool?
        let count: Int
        /// How many are SLL's own.
        let own: Int
        let reach: Reach?
        /// Wildcards whose pinned bit couldn't be read.
        let unreadable: Int?
        let subgroups: [Subgroup]
    }

    public struct Subgroup: Encodable, Sendable {
        /// `any4`, `any46`, `any6` or `address`.
        let kind: String
        let key: String
        let address: String
        let count: Int
        let own: Int
        let sockets: [Socket]
    }

    /// The wildcards that may reach an interface: of a family it has an address of.
    public struct Reach: Encodable, Sendable, Equatable {
        /// `4`, `6`.
        let families: [String]
        /// Not pinned: reachable here.
        let any: Int
        /// Pinned to an interface that can't be read: maybe this one.
        let pinned: Int
        /// Pinned bit unreadable: maybe.
        let unknown: Int
    }

    public struct Socket: Encodable, Sendable, Hashable {
        let port: Int
        /// `tcp` or `udp`.
        let proto: String
        /// `4`, `6` or `46`.
        let family: String
        /// `loopback`, `pinned`, `wildcard` or `address`.
        let binding: String
        let address: String
        let pinned: Bool?
        let pinnedTo: String?
        let interface: String?
        let process: String
        let pid: Int
        /// SLL's own: a listener, or this page.
        let own: Bool
        /// What SLL serves there: "home", a service's name, "this page", "setup".
        let service: String?
        /// A loopback port a service forwards to: that service's name.
        let upstreamOf: String?
        let expose: Expose?
        /// Identical lines folded into one.
        var count: Int
    }

    /// What the page offers on a loopback TCP line: `add` a service there; `edit` the one that forwards there;
    /// `none`, and why.
    public struct Expose: Encodable, Sendable, Hashable {
        let action: String
        let service: String?
        let reason: String?
    }

    /// What the Expose dialog needs to say before a port is switched on: where it will answer, and what's in the way.
    public struct Exposure: Encodable, Sendable {
        /// Each trusted address a service would answer at, and what another app holds there.
        let targets: [Target]
        /// Ports another app listens on at every address: a service there would be held.
        let wildcardPorts: [Holder]
        /// Ports SLL has given out: home's, each service's.
        let claimed: [Holder]
        let portRange: [Int]
        let reserved: [Int]
    }

    public struct Target: Encodable, Sendable {
        let bsd: String
        let address: String
        /// Its label's facts, as the state's interfaces[] has them.
        let interface: StateWire.Interface?
        let taken: [Holder]
    }

    public struct Holder: Encodable, Sendable {
        let port: Int
        let by: String
        /// The service holding it, when SLL does.
        let service: String?
    }

    let pinnedReadable: Bool
    let problems: [String]
    let groups: [Group]
    let exposure: Exposure
}

public struct SocketsView {
    public let table: SocketTable
    public let state: GatewayState

    public init(table: SocketTable, state: GatewayState) {
        self.table = table
        self.state = state
    }

    static let loopbackBSD = "lo0"
    static let pageLabel = "this page"

    /// lo0's row: never trusted; 127.0.0.1 and ::1, where the services and this page listen.
    static let loopback = StateWire.Interface(
        bsd: loopbackBSD, kind: "loopback", label: "Loopback", name: "Loopback", address: "127.0.0.1",
        subnet: "127.0.0.0/8", ssid: nil, security: nil, router: nil, routerMAC: nil, network: nil, trusted: false,
        reason: "only this Mac reaches it", unusable: nil, ssidHidden: nil, switchedOff: nil)

    enum Place: Hashable {
        case wildcard(ListeningSocket.Family)
        case wildcardPinned(ListeningSocket.Family)
        case interface(String, Sub)
        case nowhere(String)
    }

    enum Sub: Hashable {
        case any(ListeningSocket.Family)
        case address(String)
    }

    static let families: [ListeningSocket.Family] = [.v4, .dual, .v6]

    static func kind(of family: ListeningSocket.Family) -> String {
        switch family {
        case .v4: return "any4"
        case .dual: return "any46"
        case .v6: return "any6"
        }
    }

    static func wildcardAddress(_ family: ListeningSocket.Family) -> String { family == .v4 ? "0.0.0.0" : "::" }

    /// Never offered: the admin page's and setup's 9171, home's port, the spikes'.
    var reservedPorts: Set<Int> { [Ports.ui, state.homePort] }

    /// What a service is called on the page.
    func label(_ ref: ServiceRef) -> String {
        switch ref {
        case .home: return "home"
        case .setup: return "setup"
        case .service(let id): return state.services.first { $0.service.id == id }?.service.name ?? id
        }
    }

    public func build() -> SocketsWire {
        let pid = table.ownPID
        let interfaces = state.interfaces.map(StateWire.Interface.init)

        // SLL's own: every open listener, matched to netstat's line, or made up from what the daemon knows.
        var sockets = table.sockets
        var ownLabel: [Int: (Binding, String)] = [:]
        for l in state.listeners where l.status == .open {
            let b = l.binding
            if let i = sockets.firstIndex(where: {
                $0.proto == .tcp && $0.family == .v4 && $0.address == b.address.description && $0.port == b.port
            }) {
                ownLabel[i] = (b, label(b.service))
            } else {
                sockets.append(ListeningSocket(
                    proto: .tcp, family: .v4, address: b.address.description, port: b.port, process: "loophole", pid: pid,
                    pinned: true))
                ownLabel[sockets.count - 1] = (b, label(b.service))
            }
        }
        var upstreams: [Int: String] = [:]
        for v in state.services { upstreams[v.service.port] = v.service.name }
        // A ::1 line's app reachable at 127.0.0.1 too gets nothing of its own: its 127.0.0.1 line has the offer.
        let v4Loopback = Set(sockets.filter { $0.proto == .tcp && $0.host == "127.0.0.1" }.map(\.port))

        var placed: [Place: [SocketsWire.Socket]] = [:]
        var taken: [String: [SocketsWire.Holder]] = [:]  // TCP, by address, or `if:<bsd>` for a pinned wildcard
        for (i, s) in sockets.enumerated() {
            let mine = ownLabel[i]
            let page = mine == nil && s.proto == .tcp && s.port == Ports.ui && s.isLoopback && s.pid == pid
                && (s.host == "127.0.0.1" || s.host == "::1")
            let own = mine != nil || page
            let pinned = mine != nil ? true : s.pinned
            let pinnedTo = mine?.0.interface ?? s.pinnedInterface
            let binding: String
            if s.isLoopback {
                binding = "loopback"
            } else if pinned == true {
                binding = "pinned"
            } else if s.isWildcard {
                binding = "wildcard"
            } else {
                binding = "address"
            }
            let owner = mine?.0.interface ?? table.owner(of: s)
                ?? (s.isWildcard ? nil : interfaces.first { $0.address == s.host }?.bsd)
            let process = own && s.pid == pid ? "loophole" : table.name(of: s)
            let upstream = !own && s.proto == .tcp && s.host == "127.0.0.1" ? upstreams[s.port] : nil
            let service = mine?.1 ?? (page ? Self.pageLabel : nil)

            let place: Place
            if s.isWildcard {
                if let pinnedTo {
                    place = .interface(pinnedTo, .any(s.family))
                } else if pinned == true {
                    place = .wildcardPinned(s.family)
                } else {
                    place = .wildcard(s.family)
                }
            } else if s.isLoopback {
                place = .interface(Self.loopbackBSD, .address(s.address))
            } else if let owner {
                place = .interface(owner, .address(s.address))
            } else {
                place = .nowhere(s.address)
            }

            placed[place, default: []].append(SocketsWire.Socket(
                port: s.port, proto: s.proto.rawValue, family: s.family.rawValue, binding: binding, address: s.address,
                pinned: pinned, pinnedTo: pinnedTo, interface: s.isWildcard ? nil : owner, process: process,
                pid: Int(s.pid), own: own, service: service, upstreamOf: upstream,
                expose: offer(s, own: own, v4Loopback: v4Loopback), count: 1))

            if s.proto == .tcp {
                let serviceID: String? = {
                    if case .service(let id)? = mine?.0.service { return id }
                    return nil
                }()
                let by = own ? "Secure Localhost Loophole: \(service ?? "its own")" : "\(process) (pid \(s.pid))"
                let holder = SocketsWire.Holder(port: s.port, by: by, service: serviceID)
                if s.isWildcard {
                    if let pinnedTo { taken["if:" + pinnedTo, default: []].append(holder) }
                } else {
                    taken[s.host, default: []].append(holder)
                }
            }
        }

        var groups: [SocketsWire.Group] = []
        func subgroup(_ sub: Sub, _ ports: [SocketsWire.Socket]) -> SocketsWire.Subgroup {
            let lines = Self.folded(ports)
            switch sub {
            case .any(let f):
                return .init(
                    kind: Self.kind(of: f), key: Self.kind(of: f), address: Self.wildcardAddress(f), count: ports.count,
                    own: ports.filter(\.own).count, sockets: lines)
            case .address(let a):
                return .init(kind: "address", key: a, address: a, count: ports.count, own: ports.filter(\.own).count, sockets: lines)
            }
        }
        func group(
            kind: String, key: String, interface: StateWire.Interface?, listed: Bool?, reach: SocketsWire.Reach?,
            unreadable: Int?, _ subs: [SocketsWire.Subgroup]
        ) -> SocketsWire.Group {
            .init(
                kind: kind, key: key, interface: interface, listed: listed, count: subs.reduce(0) { $0 + $1.count },
                own: subs.reduce(0) { $0 + $1.own }, reach: reach, unreadable: unreadable, subgroups: subs)
        }

        // The wildcard groups, always both, each split by family.
        let any = Self.families.compactMap { f in placed[.wildcard(f)].map { subgroup(.any(f), $0) } }
        let unreadable = Self.families.reduce(0) { n, f in n + (placed[.wildcard(f)] ?? []).filter { $0.pinned == nil }.count }
        groups.append(group(kind: "wildcard", key: "wildcard", interface: nil, listed: nil, reach: nil, unreadable: unreadable, any))
        let pinnedAny = Self.families.compactMap { f in placed[.wildcardPinned(f)].map { subgroup(.any(f), $0) } }
        groups.append(group(
            kind: "wildcard_pinned_unknown", key: "wildcard_pinned_unknown", interface: nil, listed: nil, reach: nil,
            unreadable: nil, pinnedAny))

        // Each interface's group: the state's rows (even with nothing bound), lo0, then any other with something bound.
        var bound: [String: [Sub: [SocketsWire.Socket]]] = [:]
        var nowhere: [String: [SocketsWire.Socket]] = [:]
        for (place, ports) in placed {
            switch place {
            case .interface(let bsd, let sub): bound[bsd, default: [:]][sub] = ports
            case .nowhere(let address): nowhere[address] = ports
            case .wildcard, .wildcardPinned: break
            }
        }
        let listed = Set(interfaces.map(\.bsd))
        let others = bound.keys.filter { !listed.contains($0) && $0 != Self.loopbackBSD }.sorted(by: Self.bsdOrder)
        let rows = interfaces.map { ($0, true) } + [(Self.loopback, false)] + others.map { (Self.other($0), false) }
        for (facts, isListed) in rows {
            let subs = (bound[facts.bsd] ?? [:]).sorted { Self.subOrder($0.key, $1.key) }.map { subgroup($0.key, $0.value) }
            groups.append(group(
                kind: "interface", key: "if:" + facts.bsd, interface: facts, listed: isListed,
                reach: reach(facts, placed: placed), unreadable: nil, subs))
        }
        if !nowhere.isEmpty {
            let subs = nowhere.sorted { Self.subOrder(.address($0.key), .address($1.key)) }.map { subgroup(.address($0.key), $0.value) }
            groups.append(group(kind: "no_interface", key: "no_interface", interface: nil, listed: nil, reach: nil, unreadable: nil, subs))
        }

        return SocketsWire(
            pinnedReadable: table.pinnedReadable, problems: table.problems, groups: groups,
            exposure: exposure(taken: taken, interfaces: interfaces))
    }

    // MARK: What reaches an interface

    func reach(_ facts: StateWire.Interface, placed: [Place: [SocketsWire.Socket]]) -> SocketsWire.Reach {
        var v4 = facts.address != nil || facts.bsd == Self.loopbackBSD
        var v6 = facts.bsd == Self.loopbackBSD || table.ipv6Interfaces.contains(facts.bsd)
        for (address, owner) in table.addressOwners where owner == facts.bsd {
            if address.contains(":") { v6 = true } else { v4 = true }
        }
        func takes(_ f: ListeningSocket.Family) -> Bool { (v4 && f.takesIPv4) || (v6 && f != .v4) }
        let open = Self.families.filter(takes).flatMap { placed[.wildcard($0)] ?? [] }
        let pinned = Self.families.filter(takes).flatMap { placed[.wildcardPinned($0)] ?? [] }
        return .init(
            families: (v4 ? ["4"] : []) + (v6 ? ["6"] : []), any: open.filter { $0.pinned == false }.count,
            pinned: pinned.count, unknown: open.filter { $0.pinned == nil }.count)
    }

    // MARK: What the page offers on loopback

    /// Expose on a 127.0.0.1 TCP line; edit where a service forwards there already; nothing on SLL's own or the
    /// reserved ports; and why not, on an app at ::1 (or another loopback address) alone: SLL forwards to 127.0.0.1
    /// only.
    func offer(_ s: ListeningSocket, own: Bool, v4Loopback: Set<Int>) -> SocketsWire.Expose? {
        guard s.proto == .tcp, s.isLoopback, !own, !reservedPorts.contains(s.port) else { return nil }
        guard s.host == "127.0.0.1" else {
            if v4Loopback.contains(s.port) { return nil }
            return .init(
                action: "none", service: nil,
                reason: "Secure Localhost Loophole forwards to 127.0.0.1 only, and this app listens on \(s.host) alone")
        }
        if let existing = state.services.first(where: { $0.service.port == s.port }) {
            return .init(action: "edit", service: existing.service.id, reason: nil)
        }
        guard Ports.isAllowedServicePort(s.port, homePort: state.homePort) else {
            return .init(action: "none", service: nil, reason: "port \(s.port) can't be a service's: it's below 1024 or one of SLL's own")
        }
        return .init(action: "add", service: nil, reason: nil)
    }

    /// For the Expose dialog: each trusted address and what holds a TCP port there (or pinned there on every
    /// address); the ports another app holds on every address; what SLL holds.
    func exposure(taken: [String: [SocketsWire.Holder]], interfaces: [StateWire.Interface]) -> SocketsWire.Exposure {
        let targets = interfaces.compactMap { i -> SocketsWire.Target? in
            guard i.trusted, i.unusable == nil, i.switchedOff != true, let address = i.address else { return nil }
            let holders = (taken[address] ?? []) + (taken["if:" + i.bsd] ?? [])
            return .init(bsd: i.bsd, address: address, interface: i, taken: holders.sorted { ($0.port, $0.by) < ($1.port, $1.by) })
        }
        let wildcardPorts = table.wildcardPorts.sorted().compactMap { port -> SocketsWire.Holder? in
            let who = table.sockets.filter { $0.proto == .tcp && $0.isWildcard && $0.port == port && $0.pid != table.ownPID }
                .map { table.name(of: $0) }
            guard !who.isEmpty else { return nil }
            let names = who.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
            return .init(port: port, by: names.joined(separator: ", "), service: nil)
        }
        var claimed: [SocketsWire.Holder] = [.init(port: state.homePort, by: "the home page", service: nil)]
        for v in state.services {
            claimed.append(.init(port: v.service.port, by: "service \(v.service.id) (\(v.service.name))", service: v.service.id))
        }
        return .init(
            targets: targets, wildcardPorts: wildcardPorts, claimed: claimed,
            portRange: [Ports.serviceRange.lowerBound, Ports.serviceRange.upperBound],
            reserved: [Ports.ui, state.homePort])
    }

    // MARK: Order and names

    /// An interface the state doesn't list, made a row when something is bound to it.
    static func other(_ bsd: String) -> StateWire.Interface {
        let byIndex = !bsd.isEmpty && bsd.allSatisfy { $0.isASCII && $0.isNumber }
        func family(_ prefix: String) -> Bool {
            bsd.hasPrefix(prefix) && !bsd.dropFirst(prefix.count).isEmpty
                && bsd.dropFirst(prefix.count).allSatisfy { $0.isASCII && $0.isNumber }
        }
        let name: String? = byIndex ? "known only by its index" : family("utun") ? "Tunnel" : family("awdl") ? "AWDL"
            : family("llw") ? "Low-latency WLAN" : nil
        let what = family("utun") ? ": a tunnel, a VPN's or a device link's"
            : family("anpi") ? ": a link to a phone or iPad" : family("awdl") || family("llw") ? ": AWDL (AirDrop, Sidecar)" : ""
        return .init(
            bsd: bsd, kind: "other", label: "", name: name, address: nil, subnet: nil, ssid: nil, security: nil, router: nil,
            routerMAC: nil, network: nil, trusted: false,
            reason: "the network watcher doesn't list it, so nothing is exposed on it\(what)", unusable: nil,
            ssidHidden: nil, switchedOff: nil)
    }

    /// `en21` < `utun4` < `utun10`: by the letters, then the number.
    static func bsdOrder(_ a: String, _ b: String) -> Bool {
        func split(_ s: String) -> (String, Int) {
            let letters = s.prefix { !$0.isNumber }
            return (String(letters), Int(s.dropFirst(letters.count)) ?? -1)
        }
        let (x, y) = (split(a), split(b))
        return x.0 != y.0 ? x.0 < y.0 : x.1 != y.1 ? x.1 < y.1 : a < b
    }

    /// Addresses first: IPv4 (by number), then IPv6, link-local last; then what's pinned here on every address.
    static func subOrder(_ a: Sub, _ b: Sub) -> Bool {
        func key(_ s: Sub) -> (Int, Int, UInt32, String) {
            switch s {
            case .any(let f): return (1, families.firstIndex(of: f) ?? 0, 0, "")
            case .address(let text):
                if let v4 = try? IPv4Address(text) { return (0, 0, v4.value, text) }
                return (0, text.lowercased().hasPrefix("fe80:") ? 2 : 1, 0, text)
            }
        }
        return key(a) < key(b)
    }

    /// Identical lines folded into one with a count, SLL's own first, then by port.
    static func folded(_ ports: [SocketsWire.Socket]) -> [SocketsWire.Socket] {
        var order: [SocketsWire.Socket] = []
        var counts: [SocketsWire.Socket: Int] = [:]
        for p in ports {
            if let n = counts[p] {
                counts[p] = n + 1
            } else {
                counts[p] = 1
                order.append(p)
            }
        }
        return order.map { p in
            var p = p
            p.count = counts[p]!
            return p
        }.sorted { a, b in
            (a.own ? 0 : 1, a.port, a.proto, a.family, a.address, a.pid) < (b.own ? 0 : 1, b.port, b.proto, b.family, b.address, b.pid)
        }
    }
}
