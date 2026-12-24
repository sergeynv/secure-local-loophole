// The Mac's hardware ports (`networksetup -listallhardwareports`, or SCNetworkInterfaceCopyAll in process): which
// BSD name is the Wi-Fi, the USB 10/100/1000 LAN, the iPhone over USB or the Thunderbolt Bridge (docs/DESIGN.md 4).
// An interface's label and exclusion come from here; its network from `ipconfig getsummary`. And the system's
// interface order (`scutil --nwi`), for the QR's address (docs/DESIGN.md 6). Copied from smgw's
// SMGNet/HardwarePorts.swift, without the VPN services.

import Foundation
import SLLCore
import SystemConfiguration

public struct HardwarePort: Equatable, Sendable {
    /// "Wi-Fi", "USB 10/100/1000 LAN", "iPhone USB".
    public var label: String
    public var bsdName: String
    /// SystemConfiguration's interface type (`IEEE80211`, `Ethernet`, `Bridge`, ...). Unknown when read from
    /// networksetup's output.
    public var type: String?

    public init(label: String, bsdName: String, type: String? = nil) {
        self.label = label
        self.bsdName = bsdName
        self.type = type
    }

    /// Why this port is never on a trusted network, whatever it carries, or nil (docs/DESIGN.md 4, "Never"):
    /// SLLCore's `PortExclusion`.
    public var exclusion: String? { PortExclusion.reason(label: label, type: type) }
}

public enum HardwarePorts {
    public static let networksetup = "/usr/sbin/networksetup"

    /// Parses `networksetup -listallhardwareports`: blocks of `Hardware Port:`, `Device:`, `Ethernet Address:`.
    /// A block without both a label and a device is skipped; a device listed twice is an error.
    public static func parse(networksetup text: String) throws -> [HardwarePort] {
        var ports: [HardwarePort] = []
        var label: String?
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            if line.hasPrefix("Hardware Port: ") {
                label = String(line.dropFirst("Hardware Port: ".count))
            } else if line.hasPrefix("Device: "), let l = label {
                let device = String(line.dropFirst("Device: ".count))
                guard !device.isEmpty else { continue }
                guard !ports.contains(where: { $0.bsdName == device }) else {
                    throw HardwarePortError.duplicateDevice(device)
                }
                ports.append(HardwarePort(label: l, bsdName: device))
                label = nil
            } else if line.isEmpty {
                label = nil
            }
        }
        return ports
    }

    /// The ports as SystemConfiguration lists them, with their types. Nil if it can't be read: then no interface
    /// can be identified, so none is trusted.
    public static func system() -> [HardwarePort]? {
        guard let all = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else { return nil }
        var ports: [HardwarePort] = []
        for i in all {
            guard let bsd = SCNetworkInterfaceGetBSDName(i) as String?,
                let label = SCNetworkInterfaceGetLocalizedDisplayName(i) as String?
            else { continue }
            let type = SCNetworkInterfaceGetInterfaceType(i) as String?
            ports.append(HardwarePort(label: label, bsdName: bsd, type: type))
        }
        return ports
    }
}

public enum HardwarePortError: Error, Equatable, CustomStringConvertible {
    case duplicateDevice(String)

    public var description: String {
        switch self {
        case .duplicateDevice(let d): return "networksetup lists \(d) twice"
        }
    }
}

// MARK: The system's interface order

/// One line group of `scutil --nwi`'s IPv4 section, in the system's order.
public struct NWIInterface: Equatable, Sendable {
    public var bsdName: String
    public var address: IPv4Address?
    public var reachable: Bool

    public init(bsdName: String, address: IPv4Address?, reachable: Bool) {
        self.bsdName = bsdName
        self.address = address
        self.reachable = reachable
    }
}

public enum NetworkInterfaceOrder {
    public static let scutil = "/usr/sbin/scutil"

    /// Parses the IPv4 section of `scutil --nwi`: the interfaces in the order the system uses them, for picking the
    /// QR's address when Wi-Fi isn't trusted (docs/DESIGN.md 6: "the first trusted interface in the system's
    /// order").
    public static func parse(nwi text: String) -> [NWIInterface] {
        var result: [NWIInterface] = []
        var inIPv4 = false
        for raw in text.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("IPv4 network interface information") { inIPv4 = true; continue }
            if line.hasPrefix("IPv6 network interface information") { inIPv4 = false; continue }
            guard inIPv4 else { continue }
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2 else { continue }
            if parts[1].hasPrefix("flags"), !parts[0].contains(" "), parts[0] != "REACH" {
                // `en8 : flags      : 0x5 (IPv4,DNS)`
                result.append(NWIInterface(bsdName: parts[0], address: nil, reachable: false))
            } else if parts[0] == "address", !result.isEmpty {
                result[result.count - 1].address = try? IPv4Address(parts[1])
            } else if parts[0] == "reach", !result.isEmpty {
                result[result.count - 1].reachable = parts[1].contains("(Reachable")
            }
        }
        return result
    }

    public static func system(runner: any CommandRunning = SystemCommandRunner()) throws -> [NWIInterface] {
        parse(nwi: try runner.text(scutil, ["--nwi"], timeout: 10))
    }
}
