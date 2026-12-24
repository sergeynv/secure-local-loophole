// The device's PKCS#12 (docs/DESIGN.md 3): its key and certificate only, never an issuer (an ECDSA PKCS#12 that
// includes its issuer never shows up in iOS Safari: smgw's device findings). Neither swift-nio-ssl nor swift-certificates writes
// PKCS#12, so it comes from the root-owned `/usr/bin/openssl` (LibreSSL), with the legacy PBE that iOS installs
// without trouble: PBE-SHA1-3DES for key and certificate, MAC SHA-1. Copied from smgw's SMGCerts/PKCS12.swift.

import Crypto
import Foundation
import SLLCore
import X509

/// The PKCS#12's password: 24 random bytes as 32 base64url characters. It travels inside profile 2 only.
public struct PKCS12Password: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    /// For the profile's `Password` key only. Never log it.
    public let text: String

    public static func random() -> PKCS12Password {
        var g = SystemRandomNumberGenerator()
        let bytes = (0..<24).map { _ in UInt8.random(in: 0...255, using: &g) }
        let b64 = Data(bytes).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
        return PKCS12Password(text: b64)
    }

    init(text: String) { self.text = text }

    public var description: String { "PKCS12Password(redacted)" }
    public var debugDescription: String { description }
}

public enum PKCS12Error: Error, Equatable, CustomStringConvertible {
    case badFriendlyName
    case unencodableKey
    case openssl(String)
    case empty

    public var description: String {
        switch self {
        case .badFriendlyName: return "the friendly name must be a cleaned certificate name"
        case .unencodableKey: return "the key's scalar starts with a zero byte, which openssl pkcs12 encodes wrongly"
        case .openssl(let why): return "openssl pkcs12 failed: \(why)"
        case .empty: return "openssl pkcs12 produced nothing"
        }
    }
}

public enum PKCS12Builder {
    /// Root-owned and signed as part of macOS; never a PATH lookup.
    public static let openssl = "/usr/bin/openssl"

    /// A fresh device key that `export` can encode: one whose scalar doesn't start with a zero byte.
    ///
    /// For such a key (1 in 256), LibreSSL's `pkcs12 -export` writes the ECPrivateKey's OCTET STRING with 31 bytes,
    /// not RFC 5915's 32, and Security then finds no identity in the PKCS#12: `SecPKCS12Import` succeeds with no
    /// items (checked on macOS 26.6). The device would get a profile 2 it can't use, after its one-time
    /// code is spent. Skipping those keys costs under 0.006 bits.
    public static func deviceKey() -> P256.Signing.PrivateKey {
        while true {
            let key = P256.Signing.PrivateKey()
            if key.rawRepresentation.first != 0 { return key }
        }
    }

    /// Appendix G's command, with the key on fd 3, the certificate on fd 4 and the password on fd 5.
    static func arguments(friendlyName: String) -> [String] {
        [
            "pkcs12", "-export", "-inkey", "/dev/fd/3", "-in", "/dev/fd/4", "-name", friendlyName,
            "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1", "-passout", "fd:5",
        ]
    }

    /// The PKCS#12 of `key` and `certificate`, protected by `password`. Nothing touches the disk.
    ///
    /// - Parameter friendlyName: shown by Settings; the certificate's CN. In argv, so it must not be secret.
    public static func export(
        key: P256.Signing.PrivateKey, certificate: Certificate, friendlyName: String, password: PKCS12Password
    ) throws -> Data {
        guard !friendlyName.isEmpty, friendlyName.count <= 128,
            friendlyName.unicodeScalars.allSatisfy({ $0.isASCII && $0.value >= 0x20 && $0.value < 0x7f })
        else { throw PKCS12Error.badFriendlyName }
        // Refused rather than encoded wrongly: see `deviceKey()`.
        guard key.rawRepresentation.first != 0 else { throw PKCS12Error.unencodableKey }
        var inputs: [[UInt8]] = [
            Array(key.pemRepresentation.utf8), Array(try certificate.pem().utf8), Array((password.text + "\n").utf8),
        ]
        let result: SpawnedTool.Result
        do {
            result = try SpawnedTool.run(openssl, arguments(friendlyName: friendlyName), inputs: &inputs)
        } catch let e as SpawnedTool.Failure {
            throw PKCS12Error.openssl(e.description)
        }
        guard result.status == 0 else {
            // openssl's stderr names files and algorithms, never the key or the password; still, keep it short.
            let why = String(decoding: result.stderr.prefix(300), as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            throw PKCS12Error.openssl("status \(result.status): \(why)")
        }
        guard !result.stdout.isEmpty else { throw PKCS12Error.empty }
        return result.stdout
    }
}
