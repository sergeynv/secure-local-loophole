// A hardware (MAC, EUI-48) address, such as the router's that an Ethernet rule pins (`router_mac`, docs/DESIGN.md 4).
// Written one way only, `aa:bb:cc:dd:ee:ff`: six pairs of lowercase hex digits, colon-separated, zero-padded. A rule's
// is parsed in exactly that form, so two spellings of one address can't sit in config.json; what the system reports
// (`0:b:9:...` from arp, uppercase elsewhere) is normalized to it with `init(reported:)`.

import Foundation

public struct HardwareAddress: Hashable, Sendable, Codable, CustomStringConvertible {
    /// The six bytes, in transmission order.
    public let octets: [UInt8]

    /// Exactly six bytes, else nil.
    public init?(bytes: some Collection<UInt8>) {
        guard bytes.count == 6 else { return nil }
        octets = Array(bytes)
    }

    /// The canonical form only: `aa:bb:cc:dd:ee:ff`. Uppercase, a missing zero, `-` or `.` separators are refused.
    public init(_ text: String) throws {
        let u = Array(text.utf8)
        guard u.count == 17 else { throw AddressError.notHardwareAddress(text) }
        var bytes: [UInt8] = []
        for i in 0..<6 {
            if i > 0, u[3 * i - 1] != UInt8(ascii: ":") { throw AddressError.notHardwareAddress(text) }
            guard let hi = Self.lowerHex(u[3 * i]), let lo = Self.lowerHex(u[3 * i + 1]) else {
                throw AddressError.notHardwareAddress(text)
            }
            bytes.append(hi << 4 | lo)
        }
        octets = bytes
    }

    /// As the system writes one: six parts separated by `:`, each one or two hex digits of either case (arp drops a
    /// leading zero: `0:b:9:45:a:1`). Nil for anything else.
    public init?(reported text: String) {
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 6 else { return nil }
        var bytes: [UInt8] = []
        for p in parts {
            guard (1...2).contains(p.utf8.count), p.utf8.allSatisfy({ Self.anyHex($0) != nil }), let b = UInt8(p, radix: 16)
            else { return nil }
            bytes.append(b)
        }
        octets = bytes
    }

    /// `aa:bb:cc:dd:ee:ff`.
    public var description: String {
        octets.map { b in
            let s = String(b, radix: 16)
            return s.count == 1 ? "0" + s : s
        }.joined(separator: ":")
    }

    /// The group bit is clear: one station's address, not a multicast group's or the broadcast address.
    public var isUnicast: Bool { octets[0] & 1 == 0 }
    /// 00:00:00:00:00:00, what an unresolved entry may hold.
    public var isZero: Bool { octets.allSatisfy { $0 == 0 } }
    /// What a router can answer from: unicast, and not all zeros.
    public var isStation: Bool { isUnicast && !isZero }

    private static func lowerHex(_ c: UInt8) -> UInt8? {
        switch c {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return c - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return c - UInt8(ascii: "a") + 10
        default: return nil
        }
    }

    private static func anyHex(_ c: UInt8) -> UInt8? {
        if let v = lowerHex(c) { return v }
        if (UInt8(ascii: "A")...UInt8(ascii: "F")).contains(c) { return c - UInt8(ascii: "A") + 10 }
        return nil
    }

    public init(from decoder: Decoder) throws {
        self = try decoder.decodeParsed { try Self($0) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}
