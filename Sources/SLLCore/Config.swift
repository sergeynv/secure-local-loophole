// config.json (docs/DESIGN.md 12): the host label, the trust rules, the services, the home port and the CAs in use.
// Adapted from smgw's SMGCore/Policy.swift: no version chain, no signature, no `revoked` list, no pinned CA, no grid of
// selectors, no VPN rules, no source filter. ConfigValidation.swift has the rules every config must meet.
//
// The JSON keys are snake_case, spelled out in CodingKeys so the files don't depend on a key strategy.

import Foundation

public struct Config: Codable, Equatable, Sendable {
    public static let currentFormat = "sll/config/1"

    /// `sll/config/1`. Anything else is refused: there's no migration (docs/DESIGN.md 12).
    public var format: String
    /// In every certificate's name: "Example MacBook Pro" makes "Example MacBook Pro, SLL CA 1".
    public var hostLabel: String
    /// When an interface counts as being on a trusted network. Read from the system when trusting, never typed.
    public var rules: [NetworkRule]
    public var services: [Service]
    /// The home page's port, at every trusted address.
    public var homePort: Int
    /// The server CAs, retired ones included: their numbers are never used again.
    public var cas: [CARecord]
    /// The next CA's number: one more than any CA's ever made.
    public var nextCANumber: Int

    enum CodingKeys: String, CodingKey {
        case format
        case hostLabel = "host_label"
        case rules, services
        case homePort = "home_port"
        case cas
        case nextCANumber = "next_ca_number"
    }

    public init(
        format: String = Config.currentFormat, hostLabel: String, rules: [NetworkRule] = [], services: [Service] = [],
        homePort: Int = Ports.home, cas: [CARecord] = [], nextCANumber: Int = 1
    ) {
        self.format = format
        self.hostLabel = hostLabel
        self.rules = rules
        self.services = services
        self.homePort = homePort
        self.cas = cas
        self.nextCANumber = nextCANumber
    }

    /// A fresh install's (docs/DESIGN.md 4): no rule, no service, no CA. A normal state: the page says "Trust a
    /// network to start".
    public static func fresh(hostLabel: String) -> Config {
        Config(hostLabel: CertificateName.sanitize(hostLabel).isEmpty ? "Mac" : CertificateName.sanitize(hostLabel))
    }

    public func rule(id: String) -> NetworkRule? { rules.first { $0.id == id } }
    public func service(id: String) -> Service? { services.first { $0.id == id } }
    public func ca(number: Int) -> CARecord? { cas.first { $0.number == number } }

    /// The CAs that aren't retired: at most one of them covers any address.
    public var activeCAs: [CARecord] { cas.filter { !$0.retired } }

    /// The active CA whose ranges hold `address`, if any.
    public func ca(covering address: IPv4Address) -> CARecord? { activeCAs.first { $0.covers(address) } }
}

// MARK: Rules

public enum NetworkKind: String, Codable, Sendable {
    case wifi, ethernet
}

/// When an interface counts as being on a trusted network (docs/DESIGN.md 4). Every condition that is set must hold;
/// which conditions a kind must set is in ConfigValidation.swift.
public struct NetworkRule: Codable, Equatable, Sendable {
    /// Lowercase letters, digits and `-`.
    public var id: String
    public var kind: NetworkKind
    /// The interface's subnet when it was trusted: its address must be in it. What a CA's ranges are made of.
    public var subnet: IPv4CIDR
    /// Wi-Fi: the SSID, compared exactly.
    public var ssid: String?
    /// Wi-Fi: what the reported security must contain, `8021X` in `FT_8021X`, `PSK` in `WPA2_PSK`; or alternatives
    /// separated by `|`, any of which will do: `PSK|SAE`, WPA2 or WPA3 Personal.
    public var security: String?
    /// Ethernet: the router must be in this block, its /32.
    public var routerIn: IPv4CIDR?
    /// Ethernet: the router's hardware address must be this one, as macOS reports it for the interface; while none is
    /// known, the interface isn't trusted. Trusting sets it; a rule from before it has none, and doesn't check it.
    public var routerMAC: HardwareAddress?
    /// The DHCP server (`server_identifier`) must be in this block, its /32. Trusting no longer sets it, since an
    /// office's redundant DHCP servers take turns; an older or hand-made rule's is still checked.
    public var serverIn: IPv4CIDR?
    /// DHCP's `domain_name`, compared case-insensitively, when DHCP gave one.
    public var dhcpDomain: String?
    /// The interfaces SLL is switched off on while this rule trusts them, by BSD name (docs/DESIGN.md 5): trusted all the
    /// same, with nothing listening there until it's switched on again. Not a condition: it doesn't change what matches.
    /// nil for none, never empty, so a config.json without it is as it was.
    public var switchedOff: [String]?

    enum CodingKeys: String, CodingKey {
        case id, kind, subnet, ssid, security
        case routerIn = "router_in"
        case routerMAC = "router_mac"
        case serverIn = "server_in"
        case dhcpDomain = "dhcp_domain"
        case switchedOff = "switched_off"
    }

    public init(
        id: String, kind: NetworkKind, subnet: IPv4CIDR, ssid: String? = nil, security: String? = nil,
        routerIn: IPv4CIDR? = nil, routerMAC: HardwareAddress? = nil, serverIn: IPv4CIDR? = nil, dhcpDomain: String? = nil,
        switchedOff: [String]? = nil
    ) {
        self.id = id
        self.kind = kind
        self.subnet = subnet
        self.ssid = ssid
        self.security = security
        self.routerIn = routerIn
        self.routerMAC = routerMAC
        self.serverIn = serverIn
        self.dhcpDomain = dhcpDomain
        self.switchedOff = switchedOff
    }

    /// Whether SLL is switched off on the interface `bsd` while this rule trusts it.
    public func isSwitchedOff(_ bsd: String) -> Bool { switchedOff?.contains(bsd) ?? false }

    /// Switches SLL on or off there: the names sorted, each once, and none at all as nil.
    public mutating func setSwitchedOff(_ off: Bool, on bsd: String) {
        var names = Set(switchedOff ?? [])
        if off { names.insert(bsd) } else { names.remove(bsd) }
        switchedOff = names.isEmpty ? nil : names.sorted()
    }

    /// The most interfaces a rule keeps switched off.
    public static let maxSwitchedOff = 32

    /// An interface's BSD name as macOS gives it, `en0`, `en16`: lowercase letters then digits, at most 15 characters.
    public static func isInterfaceName(_ s: String) -> Bool {
        let letters = s.prefix { $0.isASCII && $0.isLowercase }
        let digits = s.dropFirst(letters.count)
        return (1...15).contains(s.utf8.count) && !letters.isEmpty && !digits.isEmpty
            && digits.allSatisfy { $0.isASCII && $0.isNumber }
    }
}

// MARK: Services

/// A service on `127.0.0.1:<port>`, listened on at the same port on every trusted address while it's on
/// (docs/DESIGN.md 5).
public struct Service: Codable, Equatable, Sendable {
    /// The largest request body; bigger ones get 413. The same for every service.
    public static let maxBodyBytes = 16 << 20
    /// How long the service may take to start its response: then 504. The same for every service.
    public static let responseTimeoutSeconds = 60

    /// For the page and the log: lowercase letters, digits and `-`.
    public var id: String
    /// For display only.
    public var name: String
    /// The port on `127.0.0.1`, and on every trusted address.
    public var port: Int
    public var enabled: Bool
    /// Allow WebSocket upgrades, same-origin only.
    public var websocket: Bool

    enum CodingKeys: String, CodingKey {
        case id, name, port, enabled, websocket
    }

    /// A new service: on, as Expose makes it, with WebSockets off.
    public init(id: String, name: String, port: Int, enabled: Bool = true, websocket: Bool = false) {
        self.id = id
        self.name = name
        self.port = port
        self.enabled = enabled
        self.websocket = websocket
    }
}

// MARK: CAs

/// A server CA's record (docs/DESIGN.md 3, 4): its number and the ranges its name constraints permit. Its certificate
/// and key are in `cas/<n>/` and the keychain.
public struct CARecord: Codable, Equatable, Sendable {
    /// `n` of "<host label>, SLL CA <n>": 1 and up, never reused.
    public var number: Int
    /// The subnets it names, each a permitted iPAddress range.
    public var ranges: [IPv4CIDR]
    /// Replaced by another CA: no listener presents its certificate any more. Kept so its number stays used.
    public var retired: Bool

    enum CodingKeys: String, CodingKey {
        case number, ranges, retired
    }

    public init(number: Int, ranges: [IPv4CIDR], retired: Bool = false) {
        self.number = number
        self.ranges = ranges
        self.retired = retired
    }

    public func covers(_ address: IPv4Address) -> Bool { ranges.contains { $0.contains(address) } }
    public func covers(_ subnet: IPv4CIDR) -> Bool { ranges.contains { $0.contains(subnet) } }
}
