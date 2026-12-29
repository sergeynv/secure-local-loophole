// Network trust (docs/DESIGN.md 4), as a pure function: given what the network watcher observed about one interface,
// which of the config's rules (if any) it satisfies, and why not. Observing (ipconfig, SCDynamicStore, the routing
// table, getifaddrs) is SLLNet's job; deciding is here, so it's tested with fixtures and no sockets. Adapted from
// smgw's SMGCore/NetworkTrust.swift, without VPNs.

import Foundation

public enum InterfaceKind: String, Sendable, Codable {
    case wifi, ethernet
    /// Anything else, including what SLLNet knows is never trusted: iPhone USB, Thunderbolt Bridge.
    case other
}

/// What the network watcher saw on one interface, from `ipconfig getsummary`, SystemConfiguration, the routing table
/// and getifaddrs.
public struct InterfaceObservation: Equatable, Sendable {
    /// `en0`.
    public var bsdName: String
    /// `if_nametoindex`, for `IP_BOUND_IF`. Without it a listener can't be pinned, so it isn't opened.
    public var index: UInt32?
    public var kind: InterfaceKind
    /// The hardware port, e.g. "Wi-Fi" or "USB 10/100/1000 LAN", for the pages.
    public var label: String
    public var ipv4: IPv4Address?
    public var subnet: IPv4CIDR?
    /// The address came from DHCP (`ConfigMethod`), so the DHCP options below are the server's.
    public var viaDHCP: Bool
    public var dhcpDomain: String?
    public var router: IPv4Address?
    /// The router's hardware address: macOS's network signature for the interface, else the routing table's
    /// link-layer entry for the router there (SLLNet's RouterHardwareAddress). Nil while neither knows it.
    public var routerMAC: HardwareAddress?
    public var dhcpServer: IPv4Address?
    public var ssid: String?
    public var security: String?
    /// A Wi-Fi interface that's up with an address, whose network's name macOS hides: ipconfig printed none, or
    /// `<redacted>`, and Core Location didn't allow reading it in process (SLLNet's WiFiName.swift). `ssid` is nil.
    public var ssidHidden: Bool
    /// Set by SLLNet for an interface it can't vouch for, with the reason as a clause about it ("it isn't one of this
    /// Mac's hardware ports", "it is down"): then it's untrusted, and that's why.
    public var excludedReason: String?

    public init(
        bsdName: String, index: UInt32?, kind: InterfaceKind, label: String = "", ipv4: IPv4Address?,
        subnet: IPv4CIDR? = nil, viaDHCP: Bool = false, dhcpDomain: String? = nil, router: IPv4Address? = nil,
        routerMAC: HardwareAddress? = nil, dhcpServer: IPv4Address? = nil, ssid: String? = nil, security: String? = nil,
        ssidHidden: Bool = false, excludedReason: String? = nil
    ) {
        self.bsdName = bsdName
        self.index = index
        self.kind = kind
        self.label = label
        self.ipv4 = ipv4
        self.subnet = subnet
        self.viaDHCP = viaDHCP
        self.dhcpDomain = dhcpDomain
        self.router = router
        self.routerMAC = routerMAC
        self.dhcpServer = dhcpServer
        self.ssid = ssid
        self.security = security
        self.ssidHidden = ssidHidden
        self.excludedReason = excludedReason
    }
}

/// The trust decision for one interface, with the reason the pages show either way.
public struct TrustVerdict: Equatable, Sendable {
    /// The id of the rule it satisfies; nil when untrusted.
    public let networkID: String?
    /// Why, as a clause about the interface that names neither it nor its address: every place that shows a reason
    /// (the page, `loophole status`, the log) puts it after the interface's label and its verdict, "not trusted, it
    /// isn't one of this Mac's hardware ports".
    public let reason: String

    public var isTrusted: Bool { networkID != nil }

    static func trusted(_ id: String, _ reason: String) -> TrustVerdict { .init(networkID: id, reason: reason) }
    static func untrusted(_ reason: String) -> TrustVerdict { .init(networkID: nil, reason: reason) }
}

/// Interface families that are never on a trusted network (docs/DESIGN.md 4, "Never"): loopback, tunnels and VPNs,
/// AWDL, low-latency WLAN, access points, device links, bridges.
public let neverTrustedInterfaceFamilies = ["lo", "utun", "awdl", "llw", "ap", "anpi", "bridge", "gif", "stf", "ipsec", "ppp"]

extension Config {
    /// Which network rule `o` satisfies, if any. Untrusted unless every condition of some rule holds.
    public func trust(of o: InterfaceObservation) -> TrustVerdict {
        if let why = o.excludedReason { return .untrusted(why) }
        if let family = neverTrustedInterfaceFamilies.first(where: { Self.hasFamily(o.bsdName, $0) }) {
            return .untrusted("\(family) interfaces are never trusted")
        }
        guard let address = o.ipv4 else { return .untrusted("it has no IPv4 address") }
        if address.isLinkLocal { return .untrusted("its address is link-local") }
        if address.isLoopback { return .untrusted("its address is loopback") }

        let candidates = rules.filter { $0.kind.matches(o.kind) }
        guard !candidates.isEmpty else { return .untrusted("no rule trusts \(o.kind.rawValue) interfaces") }
        var firstFailure: String?
        for rule in candidates {
            if let failure = rule.failure(for: o, address: address) {
                if firstFailure == nil { firstFailure = failure }
            } else {
                return .trusted(rule.id, rule.summary(for: o))
            }
        }
        return .untrusted(firstFailure ?? "no rule matches")
    }

    /// Whether `name` is `prefix` followed by digits only: `ap1` is in family `ap`, `anpi0` is not.
    static func hasFamily(_ name: String, _ prefix: String) -> Bool {
        name.hasPrefix(prefix) && name.dropFirst(prefix.count).allSatisfy { $0.isASCII && $0.isNumber }
    }
}

extension NetworkKind {
    func matches(_ kind: InterfaceKind) -> Bool {
        switch (self, kind) {
        case (.wifi, .wifi), (.ethernet, .ethernet): return true
        default: return false
        }
    }
}

extension NetworkRule {
    /// The first condition `o` fails, worded for the pages; nil if it satisfies them all.
    func failure(for o: InterfaceObservation, address: IPv4Address) -> String? {
        switch kind {
        case .wifi:
            guard let want = ssid, o.ssid == want else {
                return o.ssid.map { "SSID \"\($0)\" isn't trusted" }
                    ?? (o.ssidHidden ? "macOS hides its network's name (SSID)" : "no SSID is reported")
            }
            guard let have = o.security, securityMatches(have) else {
                let need = securityAlternatives.filter { !$0.isEmpty }.joined(separator: " or ")
                return "security \(o.security ?? "unknown") on \(want) isn't \(need)"
            }
        case .ethernet:
            break
        }
        guard subnet.contains(address) else { return "its address isn't in \(subnet)" }
        // DHCP options are the network's word about itself; a manual address has none worth believing.
        if (serverIn != nil || dhcpDomain != nil) && !o.viaDHCP { return "its address isn't from DHCP" }
        if let block = routerIn {
            guard let r = o.router, block.contains(r) else { return "the router \(o.router?.description ?? "(none)") isn't in \(block)" }
        }
        // Fail closed: until the router's hardware address is read, this could be any network with these addresses.
        if let want = routerMAC {
            guard let have = o.routerMAC else { return "the router's hardware address isn't known yet" }
            guard have == want else { return "the router's hardware address \(have) isn't \(want)" }
        }
        if let block = serverIn {
            guard let s = o.dhcpServer, block.contains(s) else {
                return "the DHCP server \(o.dhcpServer?.description ?? "(none)") isn't in \(block)"
            }
        }
        if let domain = dhcpDomain {
            guard let d = o.dhcpDomain, d.caseInsensitiveCompare(domain) == .orderedSame else {
                return "the DHCP domain \(o.dhcpDomain ?? "(none)") isn't \(domain)"
            }
        }
        return nil
    }

    func summary(for o: InterfaceObservation) -> String {
        switch kind {
        case .wifi: return "on \(ssid ?? "") (\(o.security ?? ""))"
        case .ethernet:
            let router = o.router?.description ?? "unknown"
            return "on Ethernet (router \(routerMAC.map { "\(router), \($0)" } ?? router))"
        }
    }
}

/// A hardware port that is never on a trusted network, whatever it carries (docs/DESIGN.md 4, "Never"), and why, as a
/// reason says it; nil for the rest. SLLNet's `HardwarePort.exclusion` asks this.
public enum PortExclusion {
    public static func reason(label: String, type: String?) -> String? {
        if label.hasPrefix("iPhone") || label.hasPrefix("iPad") { return "an iPhone's or iPad's port is never trusted" }
        if label == "Thunderbolt Bridge" || type == "Bridge" { return "a Thunderbolt Bridge is never trusted" }
        // Thunderbolt 1, 2, 3: the bridge's members, IP over a Thunderbolt cable to another Mac.
        if label.hasPrefix("Thunderbolt "), label.dropFirst("Thunderbolt ".count).allSatisfy(\.isNumber) {
            return "Thunderbolt networking is never trusted"
        }
        return nil
    }
}
