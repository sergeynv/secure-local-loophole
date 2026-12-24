// The Mac's IPv4 interfaces that a trusted network could be on: getifaddrs for the addresses and masks,
// SystemConfiguration for which hardware port each is. Trimmed from smgw's SMGNet/SystemNetworkSource.swift and
// HardwarePorts.swift; no trust rules here, the spikes take whatever Wi-Fi and Ethernet ports have an address.

import Darwin
import Foundation
import SystemConfiguration

public struct MacInterface: Codable, Hashable, Sendable, CustomStringConvertible {
    /// `en0`.
    public var bsdName: String
    /// The hardware port's name: "Wi-Fi", "USB 10/100/1000 LAN".
    public var label: String
    public var address: IPv4Address
    public var subnet: IPv4CIDR

    public init(bsdName: String, label: String, address: IPv4Address, subnet: IPv4CIDR) {
        self.bsdName = bsdName
        self.label = label
        self.address = address
        self.subnet = subnet
    }

    /// `if_nametoindex` now, for `IP_BOUND_IF`: an adapter plugged in again may get another index.
    public var currentIndex: UInt32? {
        let i = if_nametoindex(bsdName)
        return i == 0 ? nil : i
    }

    public var description: String { "\(bsdName) (\(label)) \(address) in \(subnet)" }
}

public enum MacInterfaces {
    /// Families never listened on: loopback, tunnels, AWDL, bridges, device links.
    static let skippedFamilies = ["lo", "gif", "stf", "utun", "ipsec", "ppp", "awdl", "llw", "ap", "anpi", "bridge", "pktap"]

    /// The up interfaces that are this Mac's own Wi-Fi or Ethernet ports, each with its first routable IPv4 address
    /// and its subnet. `only`, if not empty, picks interfaces by BSD name instead of by kind.
    public static func current(only: [String] = []) -> [MacInterface] {
        let ports = hardwarePorts()
        var result: [MacInterface] = []
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let p = cursor {
            defer { cursor = p.pointee.ifa_next }
            guard let cName = p.pointee.ifa_name, let sa = p.pointee.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET),
                let maskPointer = p.pointee.ifa_netmask
            else { continue }
            let name = String(cString: cName)
            let flags = p.pointee.ifa_flags
            guard flags & UInt32(IFF_UP) != 0, flags & UInt32(IFF_RUNNING) != 0 else { continue }
            guard !result.contains(where: { $0.bsdName == name }) else { continue }
            let address = inAddr(sa)
            let mask = inAddr(maskPointer)
            guard !address.isLinkLocal, !address.isLoopback, mask.value != 0,
                let subnet = try? IPv4CIDR(address: address, mask: mask)
            else { continue }
            if only.isEmpty {
                let family = String(name.prefix { !$0.isNumber })
                guard !skippedFamilies.contains(family), let port = ports[name], port.isWiFiOrEthernet else { continue }
                result.append(MacInterface(bsdName: name, label: port.label, address: address, subnet: subnet))
            } else if only.contains(name) {
                result.append(MacInterface(bsdName: name, label: ports[name]?.label ?? name, address: address, subnet: subnet))
            }
        }
        return result.sorted { $0.bsdName < $1.bsdName }
    }

    /// The Mac's LocalHostName, as `<name>.local` resolves on the network.
    public static func localHostName() -> String {
        (SCDynamicStoreCopyLocalHostName(nil) as String?) ?? "mac"
    }

    struct Port {
        var label: String
        var type: String?

        /// Wi-Fi, or an Ethernet port that isn't an iPhone's or iPad's link or a Thunderbolt Bridge member.
        var isWiFiOrEthernet: Bool {
            if label.hasPrefix("iPhone") || label.hasPrefix("iPad") || label.hasPrefix("Thunderbolt") { return false }
            return type == "IEEE80211" || type == "Ethernet"
        }
    }

    static func hardwarePorts() -> [String: Port] {
        guard let all = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else { return [:] }
        var ports: [String: Port] = [:]
        for i in all {
            guard let bsd = SCNetworkInterfaceGetBSDName(i) as String?,
                let label = SCNetworkInterfaceGetLocalizedDisplayName(i) as String?
            else { continue }
            ports[bsd] = Port(label: label, type: SCNetworkInterfaceGetInterfaceType(i) as String?)
        }
        return ports
    }

    /// The four bytes of `sin_addr`, reading only within `sa_len` (a netmask's sockaddr may be cut short).
    static func inAddr(_ sa: UnsafeMutablePointer<sockaddr>) -> IPv4Address {
        let length = Int(sa.pointee.sa_len)
        let raw = UnsafeRawPointer(sa)
        var value: UInt32 = 0
        for offset in 4..<8 {
            value = value << 8 | UInt32(offset < length ? raw.load(fromByteOffset: offset, as: UInt8.self) : 0)
        }
        return IPv4Address(value)
    }
}
