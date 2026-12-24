// The single-use enrollment code (docs/DESIGN.md 6). Copied from smgw's SMGCore/Enrollment.swift, the code only:
// nothing on disk is signed any more, so there's no grant, no device record and no code-derived key.

import Crypto
import Foundation

/// The single-use enrollment code: 16 random bytes, carried in the QR's URL fragment as 22 base64url characters.
///
/// It's a secret until redeemed: its description is redacted, and the daemon keeps only its SHA-256.
public struct EnrollmentCode: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public static let byteCount = 16
    let bytes: [UInt8]

    /// A fresh code from the system's CSPRNG.
    public static func random() -> EnrollmentCode {
        var g = SystemRandomNumberGenerator()
        return EnrollmentCode(bytes: (0..<byteCount).map { _ in UInt8.random(in: 0...255, using: &g) })
    }

    init(bytes: [UInt8]) { self.bytes = bytes }

    /// Parses the fragment's 22 base64url characters, unpadded. Anything else is refused.
    public init(base64url text: String) throws {
        guard text.utf8.count == 22,
            text.utf8.allSatisfy({ c in
                (0x41...0x5a).contains(c) || (0x61...0x7a).contains(c) || (0x30...0x39).contains(c) || c == 0x2d
                    || c == 0x5f
            })
        else { throw EnrollmentError.badCode }
        let b64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + "=="
        guard let data = Data(base64Encoded: b64), data.count == Self.byteCount else { throw EnrollmentError.badCode }
        // 22 characters carry 132 bits; the last 4 must be zero, so each code has exactly one spelling.
        guard EnrollmentCode(bytes: Array(data)).base64url == text else { throw EnrollmentError.badCode }
        bytes = Array(data)
    }

    /// For the QR's `#c=` fragment only. Never log it, put it on disk, in argv, or on the clipboard.
    public var base64url: String {
        Data(bytes).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// What the daemon keeps instead of the code.
    public var sha256: SHA256Fingerprint { SHA256Fingerprint(of: bytes) }

    /// Compares this code's SHA-256 with `hash` in constant time.
    public func matches(_ hash: SHA256Fingerprint) -> Bool {
        zip(sha256.bytes, hash.bytes).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    public var description: String { "EnrollmentCode(redacted)" }
    public var debugDescription: String { description }
}

public enum EnrollmentError: Error, Equatable, CustomStringConvertible {
    case badCode

    public var description: String {
        switch self {
        case .badCode: return "the enrollment code isn't 22 base64url characters"
        }
    }
}
