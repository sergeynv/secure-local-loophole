// IPv4 addresses and CIDR blocks, parsed strictly. Copied from smgw's SMGCore/IPv4.swift. Addresses appear in trust
// rules (`subnet`, `router_in`, `server_in`), in the CAs' ranges, and in what the network watcher observes. SLL is IPv4
// only (docs/DESIGN.md 1), so no IPv6 is modelled. The hardware address a rule may pin is in HardwareAddress.swift.

import Foundation

public struct IPv4Address: Hashable, Sendable, Comparable, Codable, CustomStringConvertible {
    /// The address in host byte order: 192.168.1.20 is 0xC0A80114.
    public let value: UInt32

    public init(_ value: UInt32) { self.value = value }

    public init(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) {
        value = UInt32(a) << 24 | UInt32(b) << 16 | UInt32(c) << 8 | UInt32(d)
    }

    /// Dotted quad only: four decimal parts, 0 to 255, no leading zeros, no signs, no spaces.
    public init(_ text: String) throws {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { throw AddressError.notIPv4(text) }
        var v: UInt32 = 0
        for part in parts {
            guard !part.isEmpty, part.count <= 3, part.allSatisfy({ $0.isASCII && $0.isNumber }),
                let n = UInt8(part), String(n) == part
            else { throw AddressError.notIPv4(text) }
            v = v << 8 | UInt32(n)
        }
        value = v
    }

    public var octets: [UInt8] { [UInt8(value >> 24), UInt8(value >> 16 & 0xff), UInt8(value >> 8 & 0xff), UInt8(value & 0xff)] }

    public var description: String { octets.map(String.init).joined(separator: ".") }

    /// 169.254/16: never trusted, never listened on.
    public var isLinkLocal: Bool { value >> 16 == 0xA9FE }
    public var isLoopback: Bool { value >> 24 == 127 }

    public static func < (a: Self, b: Self) -> Bool { a.value < b.value }

    public init(from decoder: Decoder) throws {
        self = try decoder.decodeParsed { try Self($0) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}

/// An IPv4 block such as `192.168.0.0/16`. The network must have no host bits set: `192.168.1.0/16` is refused, since it most
/// likely means a typo and silently widening it would be the wrong way to fail.
public struct IPv4CIDR: Hashable, Sendable, Codable, CustomStringConvertible {
    public let network: IPv4Address
    public let prefixLength: Int

    public init(network: IPv4Address, prefixLength: Int) throws {
        guard (0...32).contains(prefixLength) else { throw AddressError.notCIDR("\(network)/\(prefixLength)") }
        let mask = Self.mask(prefixLength)
        guard network.value & ~mask == 0 else { throw AddressError.hostBitsSet("\(network)/\(prefixLength)") }
        self.network = network
        self.prefixLength = prefixLength
    }

    /// The block of an interface's address and subnet mask, e.g. 192.168.1.20 and 255.255.254.0 give 192.168.0.0/23.
    public init(address: IPv4Address, mask: IPv4Address) throws {
        let m = mask.value
        let length = m.nonzeroBitCount
        guard m == Self.mask(length) else { throw AddressError.notAMask(mask.description) }
        try self.init(network: IPv4Address(address.value & m), prefixLength: length)
    }

    public init(_ text: String) throws {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let n = Int(parts[1]), String(n) == parts[1] else { throw AddressError.notCIDR(text) }
        try self.init(network: try IPv4Address(String(parts[0])), prefixLength: n)
    }

    public var mask: UInt32 { Self.mask(prefixLength) }

    public func contains(_ address: IPv4Address) -> Bool { address.value & mask == network.value }

    /// Whether every address of `other` is in this block.
    public func contains(_ other: IPv4CIDR) -> Bool { other.prefixLength >= prefixLength && contains(other.network) }

    public var description: String { "\(network)/\(prefixLength)" }

    /// `10-20-30-0-23`: for file names and profile identifiers.
    public var slug: String { "\(network.octets.map(String.init).joined(separator: "-"))-\(prefixLength)" }

    /// Whether the two blocks share an address. CIDR blocks are nested or disjoint, so they overlap exactly when one
    /// holds the other.
    public func overlaps(_ other: IPv4CIDR) -> Bool { contains(other) || other.contains(self) }

    private static func mask(_ length: Int) -> UInt32 { length == 0 ? 0 : UInt32.max << (32 - length) }

    public init(from decoder: Decoder) throws {
        self = try decoder.decodeParsed { try Self($0) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}

public enum AddressError: Error, Equatable, CustomStringConvertible {
    case notIPv4(String)
    case notCIDR(String)
    case hostBitsSet(String)
    case notAMask(String)
    case notHardwareAddress(String)

    public var description: String {
        switch self {
        case .notIPv4(let s): return "\"\(s)\" isn't an IPv4 address in dotted-quad form"
        case .notCIDR(let s): return "\"\(s)\" isn't an IPv4 block such as 192.168.0.0/16"
        case .hostBitsSet(let s): return "\"\(s)\" has host bits set: write the network address"
        case .notAMask(let s): return "\"\(s)\" isn't a contiguous subnet mask"
        case .notHardwareAddress(let s):
            return "\"\(s)\" isn't a hardware address written as aa:bb:cc:dd:ee:ff: six pairs of lowercase hex digits"
        }
    }
}
