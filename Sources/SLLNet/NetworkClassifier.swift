// From what the system shows to SLLCore's `InterfaceObservation`s (docs/DESIGN.md 4). This file is pure: a
// `NetworkSnapshot` holds the raw readings (getifaddrs, the hardware ports, each `ipconfig getsummary`), and
// `NetworkClassifier` turns them into observations. SLLCore then decides trust. Adapted from smgw's
// SMGNet/NetworkClassifier.swift, without VPN services: a utun is a column like any other interface with an address,
// and SLLCore's `neverTrustedInterfaceFamilies` says why it's never trusted.
//
// Fail closed, interface by interface: whatever can't be read or doesn't add up leaves that interface with
// `excludedReason` set, so it's untrusted and its listeners close. The cross-checks:
//   - the address must be on the interface (getifaddrs), not only in ipconfig's summary;
//   - ipconfig's `InterfaceType` must agree with SystemConfiguration's type for the port;
//   - the interface must be one of this Mac's hardware ports (a USB device's network interface isn't);
//   - the DHCP options count only while the lease is held, from an ACK;
//   - the router's hardware address counts only from a signature for that router, interface and address, else the
//     routing table's entry for the router on that interface (RouterHardwareAddress.swift).

import Foundation
import SLLCore

/// One interface as getifaddrs shows it.
public struct InterfaceAddresses: Equatable, Sendable {
    public struct Entry: Equatable, Sendable {
        public var address: IPv4Address
        public var mask: IPv4Address?

        public init(address: IPv4Address, mask: IPv4Address?) {
            self.address = address
            self.mask = mask
        }
    }

    public var bsdName: String
    /// `if_nametoindex`; nil if it has none (gone already).
    public var index: UInt32?
    /// IFF_UP and IFF_RUNNING.
    public var isUp: Bool
    public var ipv4: [Entry]

    public init(bsdName: String, index: UInt32?, isUp: Bool = true, ipv4: [Entry] = []) {
        self.bsdName = bsdName
        self.index = index
        self.isUp = isUp
        self.ipv4 = ipv4
    }

    /// Its addresses that could ever be listened on: not link-local, not loopback.
    public var routableIPv4: [Entry] { ipv4.filter { !$0.address.isLinkLocal && !$0.address.isLoopback } }
}

/// Why a reading failed, for the pages. Never holds anything secret: these are interface and tool errors.
public struct ObservationFailure: Error, Equatable, Sendable, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

/// Everything read from the system at one moment.
public struct NetworkSnapshot: Equatable, Sendable {
    public var interfaces: [InterfaceAddresses]
    /// Nil when the hardware ports couldn't be read: then no physical interface can be identified, or trusted.
    public var hardwarePorts: [HardwarePort]?
    /// `ipconfig getsummary`, for the interfaces `NetworkClassifier.needsSummary` names.
    public var summaries: [String: Result<IPConfigSummary, ObservationFailure>]
    /// The services' IPv4 states in the dynamic store, with their network signatures: the routers' hardware addresses.
    public var services: [ServiceIPv4State]
    /// The routing table's link-layer entries, where a router's hardware address is when no signature names it; nil
    /// when it wasn't read.
    public var linkLayer: [LinkLayerEntry]?

    public init(
        interfaces: [InterfaceAddresses], hardwarePorts: [HardwarePort]?,
        summaries: [String: Result<IPConfigSummary, ObservationFailure>] = [:], services: [ServiceIPv4State] = [],
        linkLayer: [LinkLayerEntry]? = nil
    ) {
        self.interfaces = interfaces
        self.hardwarePorts = hardwarePorts
        self.summaries = summaries
        self.services = services
        self.linkLayer = linkLayer
    }
}

public enum NetworkClassifier {
    /// Interface families never looked at: loopback, and the system's own pseudo-interfaces.
    static let ignoredFamilies = ["lo", "gif", "stf", "pktap", "droptap"]
    /// Families that are never trusted (docs/DESIGN.md 4, "Never"), shown on the page but never read with ipconfig.
    static let neverTrustedFamilies = ["awdl", "llw", "ap", "anpi", "bridge", "ipsec", "ppp", "utun"]

    static func family(of name: String) -> String { String(name.prefix { !$0.isNumber }) }

    /// Whether `ipconfig getsummary` is worth running for this interface: a hardware port that isn't excluded, with
    /// an address that could be listened on. The rest are untrusted without it.
    public static func needsSummary(_ i: InterfaceAddresses, hardwarePorts: [HardwarePort]?) -> Bool {
        let family = family(of: i.bsdName)
        guard !ignoredFamilies.contains(family), !neverTrustedFamilies.contains(family) else { return false }
        guard let port = hardwarePorts?.first(where: { $0.bsdName == i.bsdName }), port.exclusion == nil else { return false }
        return i.index != nil && !i.routableIPv4.isEmpty
    }

    /// The observations, sorted by BSD name: every interface with an IPv4 address, and every hardware port that's
    /// present.
    public static func observations(_ s: NetworkSnapshot) -> [InterfaceObservation] {
        var result: [InterfaceObservation] = []
        for i in s.interfaces {
            let family = family(of: i.bsdName)
            if ignoredFamilies.contains(family) { continue }
            let port = s.hardwarePorts?.first { $0.bsdName == i.bsdName }
            guard port != nil || !i.ipv4.isEmpty else { continue }  // not worth a column
            result.append(observe(i, port: port, snapshot: s))
        }
        return result.sorted { $0.bsdName < $1.bsdName }
    }

    static func observe(_ i: InterfaceAddresses, port: HardwarePort?, snapshot s: NetworkSnapshot) -> InterfaceObservation {
        let routable = i.routableIPv4
        var o = InterfaceObservation(
            bsdName: i.bsdName, index: i.index, kind: .other, label: port?.label ?? "",
            ipv4: (routable.first ?? i.ipv4.first)?.address)
        o.subnet = subnet(of: o.ipv4, in: i)
        func exclude(_ why: String) -> InterfaceObservation {
            o.excludedReason = why
            return o
        }

        if neverTrustedFamilies.contains(family(of: i.bsdName)) { return o }  // SLLCore says why
        if s.hardwarePorts == nil { return exclude("the hardware ports couldn't be read") }
        guard let port else { return exclude("it isn't one of this Mac's hardware ports") }
        if let why = port.exclusion { return exclude(why) }
        guard i.index != nil else { return o }  // SLLCore: nothing to pin to
        guard !routable.isEmpty else { return o }  // no address, or link-local only: SLLCore says which
        if !i.isUp { return exclude("it is down") }

        let summary: IPConfigSummary
        switch s.summaries[i.bsdName] {
        case nil: return exclude("its network wasn't read")
        case .failure(let f)?: return exclude("its network couldn't be read (\(f.message))")
        case .success(let got)?: summary = got
        }

        switch summary.interfaceType {
        case "WiFi":
            guard port.type == nil || port.type == "IEEE80211" else {
                return exclude("ipconfig calls it Wi-Fi, but SystemConfiguration calls it \(port.type ?? "")")
            }
            o.kind = .wifi
            o.ssid = summary.ssid
            o.security = summary.security
            // ipconfig printed no name, or `<redacted>`, on a link that's up, and Location didn't allow reading it
            // (WiFiName.swift).
            o.ssidHidden = WiFiNames.isHidden(summary)
        case "Ethernet":
            guard port.type == nil || port.type == "Ethernet" else {
                return exclude("ipconfig calls it Ethernet, but SystemConfiguration calls it \(port.type ?? "")")
            }
            o.kind = .ethernet
        default:
            o.kind = .other
        }

        // The configuration that holds an address the interface really has; DHCP first.
        let configs = summary.ipv4.filter { $0.configMethod != "LinkLocal" }
        let held = configs.sorted { ($0.configMethod == "DHCP" ? 0 : 1) < ($1.configMethod == "DHCP" ? 0 : 1) }
            .first { c in c.addresses.contains { a in routable.contains { $0.address == a } } }
        guard let config = held, let address = config.addresses.first(where: { a in routable.contains { $0.address == a } })
        else {
            // An address ipconfig doesn't account for (an alias, or a change in flight): nothing from DHCP counts.
            o.viaDHCP = false
            return o
        }
        o.ipv4 = address
        o.subnet = subnet(of: address, in: i)
            ?? config.subnetMasks.first.flatMap { try? IPv4CIDR(address: address, mask: $0) }
        o.router = config.router
        if config.configMethod == "DHCP", let dhcp = config.dhcp, dhcp.isLeaseHeld, let options = dhcp.options {
            o.viaDHCP = true
            o.dhcpDomain = options.domainName
            o.dhcpServer = options.serverIdentifier
            o.router = config.router ?? options.routers.first
        }
        if let router = o.router, let index = i.index {
            o.routerMAC = RouterHardwareAddress.find(
                router: router, bsdName: i.bsdName, index: index, address: address, serviceID: config.serviceID,
                services: s.services, linkLayer: s.linkLayer)
        }
        return o
    }

    static func subnet(of address: IPv4Address?, in i: InterfaceAddresses) -> IPv4CIDR? {
        guard let address, let mask = i.ipv4.first(where: { $0.address == address })?.mask else { return nil }
        return try? IPv4CIDR(address: address, mask: mask)
    }
}
