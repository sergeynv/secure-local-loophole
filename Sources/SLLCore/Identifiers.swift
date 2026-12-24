// Identifiers and display names. Adapted from smgw's SMGCore/Identifiers.swift and the `Identifier` of its Policy.swift.

import Foundation

/// A device's id: 32 lowercase hex digits (128 random bits).
///
/// Lowercase hex rather than base64url because ids become file names (`devices/<id>.pem`) on a case-insensitive
/// file system, where two base64url ids differing only in case would collide. The strict syntax also rules out path
/// traversal through an id.
public struct DeviceID: Hashable, Sendable, Comparable, Codable, CustomStringConvertible {
    public let rawValue: String

    public init(_ rawValue: String) throws {
        guard rawValue.utf8.count == 32,
            rawValue.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
        else { throw IdentifierError.badDeviceID(rawValue) }
        self.rawValue = rawValue
    }

    /// A fresh id from the system's CSPRNG.
    public static func random() -> DeviceID {
        var g = SystemRandomNumberGenerator()
        let hex = (0..<16).map { _ in String(format: "%02x", UInt8.random(in: 0...255, using: &g)) }.joined()
        return try! DeviceID(hex)  // 32 lowercase hex digits by construction
    }

    public var description: String { rawValue }

    public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }

    public init(from decoder: Decoder) throws {
        self = try decoder.decodeParsed { try Self($0) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(rawValue)
    }
}

public enum IdentifierError: Error, Equatable, CustomStringConvertible {
    case badDeviceID(String)

    public var description: String {
        switch self {
        case .badDeviceID: return "a device id is 32 lowercase hex digits"
        }
    }
}

/// Ids of services and network rules: lowercase letters, digits and `-`, starting with a letter or digit, at most 32.
public enum Identifier {
    public static func isValid(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard (1...32).contains(u.count) else { return false }
        func ok(_ c: UInt8) -> Bool { (0x61...0x7a).contains(c) || (0x30...0x39).contains(c) || c == 0x2d }
        return u.allSatisfy(ok) && u[0] != 0x2d
    }
}

/// Names shown on the pages only, never in a certificate: a service's.
public enum DisplayName {
    /// 1 to 64 characters, with no control characters.
    public static func isValid(_ s: String) -> Bool {
        (1...64).contains(s.count) && !s.unicodeScalars.contains { $0.properties.generalCategory == .control }
    }
}

/// Names that end up inside certificates and on the device's screens: the host label and the device name.
public enum CertificateName {
    /// At most this many characters.
    public static let maxLength = 40

    /// Keeps ASCII letters, digits, space and `._-`, trims spaces, and cuts to 40 characters.
    public static func sanitize(_ s: String) -> String {
        let kept = s.unicodeScalars.filter { u in
            u.isASCII && (CharacterSet.alphanumerics.contains(u) || " ._-".unicodeScalars.contains(u))
        }
        let trimmed = String(String.UnicodeScalarView(kept)).trimmingCharacters(in: .whitespaces)
        return String(trimmed.prefix(maxLength)).trimmingCharacters(in: .whitespaces)
    }

    /// Whether `s` is already in sanitized form and not empty: what the config's `host_label` must be, since it is in
    /// every certificate's name.
    public static func isSanitized(_ s: String) -> Bool { !s.isEmpty && sanitize(s) == s }
}
