// SHA-256 fingerprints of certificates: the device list's, and the CAs' as the pages show them. Always 32 bytes, written
// as 64 lowercase hex digits. Copied from smgw's SMGCore/Fingerprint.swift.

import Crypto
import Foundation

public struct SHA256Fingerprint: Hashable, Sendable, Comparable, Codable, CustomStringConvertible {
    /// The 32 digest bytes.
    public let bytes: [UInt8]

    public init(bytes: [UInt8]) throws {
        guard bytes.count == 32 else { throw FingerprintError.wrongLength(bytes.count) }
        self.bytes = bytes
    }

    /// The SHA-256 of `data`.
    public init(of data: some DataProtocol) {
        bytes = Array(SHA256.hash(data: data))
    }

    /// Parses exactly 64 lowercase hex digits. Uppercase is refused, so one fingerprint has one spelling.
    public init(hex: String) throws {
        let scalars = Array(hex.unicodeScalars)
        guard scalars.count == 64 else { throw FingerprintError.notHex(hex) }
        var out: [UInt8] = []
        out.reserveCapacity(32)
        var i = 0
        while i < 64 {
            guard let hi = Self.nibble(scalars[i]), let lo = Self.nibble(scalars[i + 1]) else {
                throw FingerprintError.notHex(hex)
            }
            out.append(hi << 4 | lo)
            i += 2
        }
        bytes = out
    }

    /// 64 lowercase hex digits.
    public var hex: String { bytes.map { String(format: "%02x", $0) }.joined() }

    /// Uppercase hex in groups of four, as the QR window, the pages, the profile's description and Settings show it.
    public var grouped: String {
        let h = hex.uppercased()
        return stride(from: 0, to: h.count, by: 4).map { i -> String in
            let start = h.index(h.startIndex, offsetBy: i)
            return String(h[start..<h.index(start, offsetBy: 4)])
        }.joined(separator: " ")
    }

    /// The first 16 hex digits (8 bytes), for the device list and the log, which never holds more than a short
    /// fingerprint. The engine's `CertificateFingerprint.short` is the same 16, so one certificate has one short form
    /// wherever the log names it.
    public var short: String { String(hex.prefix(16)) }

    public var description: String { hex }

    public static func < (a: Self, b: Self) -> Bool { a.bytes.lexicographicallyPrecedes(b.bytes) }

    public init(from decoder: Decoder) throws {
        self = try decoder.decodeParsed { try Self(hex: $0) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(hex)
    }

    private static func nibble(_ u: Unicode.Scalar) -> UInt8? {
        switch u.value {
        case 0x30...0x39: return UInt8(u.value - 0x30)
        case 0x61...0x66: return UInt8(u.value - 0x61 + 10)
        default: return nil
        }
    }
}

public enum FingerprintError: Error, Equatable, CustomStringConvertible {
    case wrongLength(Int)
    case notHex(String)

    public var description: String {
        switch self {
        case .wrongLength(let n): return "a SHA-256 fingerprint is 32 bytes, not \(n)"
        case .notHex: return "a SHA-256 fingerprint is 64 lowercase hex digits"
        }
    }
}
