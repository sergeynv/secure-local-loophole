// The device's PKCS#12: its key and certificate only, never an issuer. Adapted from smgw's SMGCerts/PKCS12.swift.
//
// Platform findings this keeps (smgw SPEC.md A.1, A.4, both checked on devices):
//   - an ECDSA PKCS#12 that includes its issuing CA never shows up in iOS Safari: never add -certfile or -chain;
//   - iOS installs the legacy PBE without trouble: PBE-SHA1-3DES for key and certificate, MAC SHA-1;
//   - LibreSSL's `pkcs12 -export` encodes an EC key whose scalar starts with a zero byte with 31 bytes, and Security
//     then finds no identity in the file: such keys are never used.
// Neither swift-nio-ssl nor swift-certificates writes PKCS#12, so it comes from /usr/bin/openssl, with the key, the
// certificate and the password on pipes.

import Crypto
import Foundation
import X509

public enum PKCS12 {
    public static let openssl = "/usr/bin/openssl"

    public enum Failure: Error, CustomStringConvertible {
        case badFriendlyName
        case unencodableKey
        case openssl(String)

        public var description: String {
            switch self {
            case .badFriendlyName: return "the friendly name must be printable ASCII"
            case .unencodableKey: return "the key's scalar starts with a zero byte, which openssl pkcs12 encodes wrongly"
            case .openssl(let why): return "openssl pkcs12 failed: \(why)"
            }
        }
    }

    /// A fresh P-256 key that `export` can encode: its scalar doesn't start with a zero byte.
    public static func deviceKey() -> P256.Signing.PrivateKey {
        while true {
            let key = P256.Signing.PrivateKey()
            if key.rawRepresentation.first != 0 { return key }
        }
    }

    /// 24 random bytes as base64url: the PKCS#12's password, carried inside the identity profile.
    public static func randomPassword() -> String {
        var g = SystemRandomNumberGenerator()
        let bytes = (0..<24).map { _ in UInt8.random(in: 0...255, using: &g) }
        return Data(bytes).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
    }

    public static func export(
        key: P256.Signing.PrivateKey, certificate: Certificate, friendlyName: String, password: String
    ) throws -> Data {
        guard !friendlyName.isEmpty, friendlyName.unicodeScalars.allSatisfy({ $0.isASCII && $0.value >= 0x20 && $0.value < 0x7f })
        else { throw Failure.badFriendlyName }
        guard key.rawRepresentation.first != 0 else { throw Failure.unencodableKey }
        var inputs: [[UInt8]] = [
            Array(key.pemRepresentation.utf8), Array(try certificate.pem().utf8), Array((password + "\n").utf8),
        ]
        let arguments = [
            "pkcs12", "-export", "-inkey", "/dev/fd/3", "-in", "/dev/fd/4", "-name", friendlyName,
            "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1", "-passout", "fd:5",
        ]
        let result: SpawnedTool.Result
        do {
            result = try SpawnedTool.run(openssl, arguments, inputs: &inputs)
        } catch {
            throw Failure.openssl("\(error)")
        }
        guard result.status == 0, !result.stdout.isEmpty else {
            let why = String(decoding: result.stderr.prefix(300), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            throw Failure.openssl("status \(result.status): \(why)")
        }
        return result.stdout
    }
}
