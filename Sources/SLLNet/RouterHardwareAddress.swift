// The router's hardware address on an interface (docs/DESIGN.md 4: what an Ethernet rule pins as `router_mac`), read
// in process, with no subprocess:
//
//   1. macOS's network signature for the interface: SCDynamicStore's State:/Network/Service/<id>/IPv4 for the service
//      ipconfig names for the interface's address, whose `NetworkSignature` reads
//      `IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff` (System Information shows it too);
//   2. else the routing table's link-layer entry for the router on that interface (sysctl NET_RT_FLAGS with
//      RTF_LLINFO: what `arp -n` prints), by the interface's index.
//
// Each is read once per snapshot, one SCDynamicStoreCopyMultiple and one sysctl, a fraction of a millisecond, and only
// when some interface's network is read at all; the watcher takes snapshots on network events and every 60 s. What
// can't be read or doesn't add up (a signature for another router, another interface or another address; answers that
// disagree) leaves the address unknown, so a rule that pins one doesn't trust the interface: fail closed. The decision
// (`find`) and both parsers are pure, tested over fixtures.

import Darwin
import Foundation
import SLLCore
import SystemConfiguration

/// What a service's IPv4 state in the dynamic store says, as far as the router's hardware address goes.
public struct ServiceIPv4State: Equatable, Sendable {
    /// The `<id>` of `State:/Network/Service/<id>/IPv4`: ipconfig's `ServiceID` for the configuration.
    public var serviceID: String
    public var interfaceName: String?
    public var addresses: [IPv4Address]
    /// `NetworkSignature`, as configd publishes it.
    public var networkSignature: String?

    public init(serviceID: String, interfaceName: String?, addresses: [IPv4Address] = [], networkSignature: String? = nil) {
        self.serviceID = serviceID
        self.interfaceName = interfaceName
        self.addresses = addresses
        self.networkSignature = networkSignature
    }
}

/// The router and its hardware address that a network signature names.
public struct NetworkSignature: Equatable, Sendable {
    public var router: IPv4Address
    public var routerHardwareAddress: HardwareAddress

    public init(router: IPv4Address, routerHardwareAddress: HardwareAddress) {
        self.router = router
        self.routerHardwareAddress = routerHardwareAddress
    }

    /// `IPv4.Router=<address>;IPv4.RouterHardwareAddress=<mac>`: `;`-separated `key=value` pairs, any order, other keys
    /// ignored, none twice. Nil without both, or with either malformed, or a hardware address no router has (all
    /// zeros, multicast).
    public init?(parsing text: String) {
        var fields: [Substring: Substring] = [:]
        for pair in text.split(separator: ";") {
            guard let eq = pair.firstIndex(of: "=") else { return nil }
            let key = pair[..<eq]
            guard !key.isEmpty, fields[key] == nil else { return nil }
            fields[key] = pair[pair.index(after: eq)...]
        }
        guard let r = fields["IPv4.Router"], let router = try? IPv4Address(String(r)),
            let m = fields["IPv4.RouterHardwareAddress"], let mac = HardwareAddress(reported: String(m)), mac.isStation
        else { return nil }
        self.init(router: router, routerHardwareAddress: mac)
    }
}

/// A link-layer (ARP) entry of the routing table: an IPv4 neighbour on an interface, and its hardware address once
/// resolved.
public struct LinkLayerEntry: Equatable, Sendable {
    /// The interface's index (`sdl_index`), as `if_nametoindex` gives it.
    public var interfaceIndex: UInt32
    public var address: IPv4Address
    /// Nil while unresolved (`(incomplete)` in arp's words), or when it isn't six bytes.
    public var hardwareAddress: HardwareAddress?

    public init(interfaceIndex: UInt32, address: IPv4Address, hardwareAddress: HardwareAddress?) {
        self.interfaceIndex = interfaceIndex
        self.address = address
        self.hardwareAddress = hardwareAddress
    }
}

public enum RouterHardwareAddress {
    /// The dynamic store's keys read: every service's IPv4 state.
    public static let servicePattern = "State:/Network/Service/[^/]+/IPv4"

    /// The hardware address of `router` on the interface `bsdName` (index `index`) at `address`, whose configuration
    /// ipconfig names `serviceID`; nil when it isn't known. The signature first: the services on that interface with
    /// that address (that service, when ipconfig names one) whose signature names this router, all agreeing. Only when
    /// none does, the routing table: the entries for the router on that interface, all agreeing.
    public static func find(
        router: IPv4Address, bsdName: String, index: UInt32, address: IPv4Address, serviceID: String?,
        services: [ServiceIPv4State], linkLayer: [LinkLayerEntry]?
    ) -> HardwareAddress? {
        let signed = services
            .filter { $0.interfaceName == bsdName && $0.addresses.contains(address) && (serviceID == nil || $0.serviceID == serviceID) }
            .compactMap { $0.networkSignature.flatMap(NetworkSignature.init(parsing:)) }
            .filter { $0.router == router }
            .map(\.routerHardwareAddress)
        if !signed.isEmpty { return Set(signed).count == 1 ? signed[0] : nil }
        let seen = (linkLayer ?? [])
            .filter { $0.interfaceIndex == index && $0.address == router }
            .compactMap(\.hardwareAddress)
            .filter(\.isStation)
        return Set(seen).count == 1 ? seen[0] : nil
    }

    // MARK: The dynamic store

    /// Every service's IPv4 state, from one SCDynamicStoreCopyMultiple. Empty if the store can't be read.
    public static func services() -> [ServiceIPv4State] {
        guard let store = SCDynamicStoreCreate(nil, "secure-local-loophole" as CFString, nil, nil),
            let all = SCDynamicStoreCopyMultiple(store, nil, [servicePattern] as CFArray) as? [String: Any]
        else { return [] }
        return all.compactMap { serviceState(key: $0.key, value: $0.value) }.sorted { $0.serviceID < $1.serviceID }
    }

    /// One store entry, or nil when it isn't a service's IPv4 state: `State:/Network/Service/<id>/IPv4`, a dictionary.
    /// Values of the wrong type count as absent.
    static func serviceState(key: String, value: Any) -> ServiceIPv4State? {
        let parts = key.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 5, parts[0] == "State:", parts[1] == "Network", parts[2] == "Service", !parts[3].isEmpty,
            parts[4] == "IPv4", let d = value as? [String: Any]
        else { return nil }
        return ServiceIPv4State(
            serviceID: String(parts[3]), interfaceName: d["InterfaceName"] as? String,
            addresses: (d["Addresses"] as? [String] ?? []).compactMap { try? IPv4Address($0) },
            networkSignature: d["NetworkSignature"] as? String)
    }

    // MARK: The routing table

    /// The routing table's IPv4 link-layer entries, from sysctl NET_RT_FLAGS with RTF_LLINFO; nil if it can't be read.
    public static func linkLayerEntries() -> [LinkLayerEntry]? {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO]
        // The table may grow between the two calls: a little room, and a retry if it outgrew that.
        for _ in 0..<3 {
            var size = 0
            guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0 else { return nil }
            if size == 0 { return [] }
            size += size / 4 + 512
            var buffer = [UInt8](repeating: 0, count: size)
            if sysctl(&mib, u_int(mib.count), &buffer, &size, nil, 0) == 0 { return parseLinkLayer(buffer[..<size]) }
            guard errno == ENOMEM else { return nil }
        }
        return nil
    }

    /// The entries of a NET_RT_FLAGS dump: `rt_msghdr`s, each followed by the sockaddrs its `rtm_addrs` names, each
    /// padded to 4 bytes; the destination a `sockaddr_in`, the gateway a `sockaddr_dl`. An entry without both is
    /// skipped; a dump that doesn't add up (a length past its end, another message version) gives nil.
    static func parseLinkLayer(_ bytes: ArraySlice<UInt8>) -> [LinkLayerEntry]? {
        let b = Array(bytes)
        let header = MemoryLayout<rt_msghdr>.size
        let lengthAt = MemoryLayout<rt_msghdr>.offset(of: \.rtm_msglen)!
        let versionAt = MemoryLayout<rt_msghdr>.offset(of: \.rtm_version)!
        let addrsAt = MemoryLayout<rt_msghdr>.offset(of: \.rtm_addrs)!
        let dlIndexAt = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_index)!
        let dlNameLengthAt = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_nlen)!
        let dlAddressLengthAt = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_alen)!
        let dlDataAt = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_data)!
        let inAddrAt = MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)!
        /// A field in the host's byte order, as the kernel writes them.
        func load<T: FixedWidthInteger>(_ at: Int, _: T.Type) -> T { b.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: at, as: T.self) } }
        func padded(_ n: Int) -> Int { n > 0 ? 1 + ((n - 1) | 3) : 4 }

        var entries: [LinkLayerEntry] = []
        var offset = 0
        while offset < b.count {
            guard offset + header <= b.count else { return nil }
            let length = Int(load(offset + lengthAt, UInt16.self))
            guard length >= header, offset + length <= b.count, Int32(b[offset + versionAt]) == RTM_VERSION else { return nil }
            let end = offset + length
            let addrs = load(offset + addrsAt, Int32.self)
            var cursor = offset + header
            var destination: IPv4Address?
            var gateway: (index: UInt32, mac: HardwareAddress?)?
            for slot in 0..<Int(RTAX_MAX) where addrs & (1 << Int32(slot)) != 0 {
                guard cursor < end else { return nil }
                let saLength = Int(b[cursor])
                guard cursor + saLength <= end else { return nil }
                let family = saLength >= 2 ? Int32(b[cursor + 1]) : AF_UNSPEC
                if slot == Int(RTAX_DST), family == AF_INET, saLength >= inAddrAt + 4 {
                    let a = cursor + inAddrAt
                    destination = IPv4Address(b[a], b[a + 1], b[a + 2], b[a + 3])
                } else if slot == Int(RTAX_GATEWAY), family == AF_LINK, saLength >= dlDataAt {
                    // sockaddr_dl: the interface's index, then in sdl_data its name (sdl_nlen) and address (sdl_alen).
                    let at = cursor + dlDataAt + Int(b[cursor + dlNameLengthAt])
                    let count = Int(b[cursor + dlAddressLengthAt])
                    let mac = at + count <= cursor + saLength ? HardwareAddress(bytes: b[at..<at + count]) : nil
                    gateway = (UInt32(load(cursor + dlIndexAt, UInt16.self)), mac)
                }
                cursor += padded(saLength)
            }
            if let destination, let gateway {
                entries.append(LinkLayerEntry(interfaceIndex: gateway.index, address: destination, hardwareAddress: gateway.mac))
            }
            offset = end
        }
        return entries
    }
}
