// IPv4 addresses and CIDR blocks, parsed strictly. Copied from smgw's SMGCore/IPv4.swift, trimmed.

import Foundation

public struct IPv4Address: Hashable, Sendable, Comparable, Codable, CustomStringConvertible {
    /// Host byte order: 192.168.1.20 is 0xC0A80114.
    public let value: UInt32

    public init(_ value: UInt32) { self.value = value }

    public init(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) {
        value = UInt32(a) << 24 | UInt32(b) << 16 | UInt32(c) << 8 | UInt32(d)
    }

    /// Dotted quad only: four decimal parts, 0 to 255, no leading zeros.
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
    public var isLinkLocal: Bool { value >> 16 == 0xA9FE }
    public var isLoopback: Bool { value >> 24 == 127 }

    public static func < (a: Self, b: Self) -> Bool { a.value < b.value }

    public init(from decoder: Decoder) throws { try self.init(try decoder.singleValueContainer().decode(String.self)) }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}

/// A block such as `10.20.30.0/23`. Host bits must be clear: `10.20.31.0/23` is refused.
public struct IPv4CIDR: Hashable, Sendable, Codable, CustomStringConvertible {
    public let network: IPv4Address
    public let prefixLength: Int

    public init(network: IPv4Address, prefixLength: Int) throws {
        guard (0...32).contains(prefixLength) else { throw AddressError.notCIDR("\(network)/\(prefixLength)") }
        guard network.value & ~Self.mask(prefixLength) == 0 else { throw AddressError.hostBitsSet("\(network)/\(prefixLength)") }
        self.network = network
        self.prefixLength = prefixLength
    }

    /// The block of an interface's address and mask: 10.20.30.15 and 255.255.254.0 give 10.20.30.0/23.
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
    public func contains(_ other: IPv4CIDR) -> Bool { other.prefixLength >= prefixLength && contains(other.network) }
    public var description: String { "\(network)/\(prefixLength)" }
    /// `10-20-30-0-23`: for file names and profile identifiers.
    public var slug: String { "\(network.octets.map(String.init).joined(separator: "-"))-\(prefixLength)" }

    private static func mask(_ length: Int) -> UInt32 { length == 0 ? 0 : UInt32.max << (32 - length) }

    public init(from decoder: Decoder) throws { try self.init(try decoder.singleValueContainer().decode(String.self)) }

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

    public var description: String {
        switch self {
        case .notIPv4(let s): return "\"\(s)\" isn't an IPv4 address in dotted-quad form"
        case .notCIDR(let s): return "\"\(s)\" isn't an IPv4 block such as 10.20.30.0/23"
        case .hostBitsSet(let s): return "\"\(s)\" has host bits set: write the network address"
        case .notAMask(let s): return "\"\(s)\" isn't a contiguous subnet mask"
        }
    }
}
