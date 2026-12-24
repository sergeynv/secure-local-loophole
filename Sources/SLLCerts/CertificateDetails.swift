// A certificate taken apart for people (the 9171 page's certificate dialog, docs/DESIGN.md 8): every field of the
// X.509 v3 certificate, named, in the order Keychain Access shows them. Decoded with swift-certificates (the names, the
// validity, the extensions' own types) and swift-asn1 (the outer structure: the signature algorithm, the
// SubjectPublicKeyInfo, the signature), never by string-matching anyone's printout.
//
//   version · serial · signature algorithm · issuer and subject (each RDN, in order) · validity (and days left)
//   public key (algorithm, curve, size, SPKI SHA-256) · each extension (OID, name, critical, decoded value)
//   fingerprints (SHA-256, SHA-1) · the PEM
//
// Only public data goes in: a certificate holds no secret. Decoding never trusts the certificate for anything.
// Copied from smgw's SMGCerts/CertificateDetails.swift.

import Crypto
import Foundation
import SLLCore
import SwiftASN1
import X509

public struct CertificateDetails: Encodable, Equatable, Sendable {
    /// One attribute of a name: `CN = Example MacBook Pro, SLL CA 1`.
    public struct Attribute: Encodable, Equatable, Sendable {
        public let oid: String
        /// "CN", "O", …; nil for an attribute without a usual abbreviation.
        public let short: String?
        /// "Common name", or the OID when it has no name here.
        public let name: String
        public let value: String
    }

    public struct Algorithm: Encodable, Equatable, Sendable {
        public let oid: String
        /// "ECDSA with SHA-256", or the OID.
        public let name: String
    }

    public struct Validity: Encodable, Equatable, Sendable {
        public let notBefore: Date
        public let notAfter: Date
        /// Whole days until notAfter, negative once expired.
        public let daysLeft: Int
        /// "valid", "not-yet-valid" or "expired", at the time it was decoded.
        public let state: String
    }

    public struct PublicKey: Encodable, Equatable, Sendable {
        /// `id-ecPublicKey` as "EC public key".
        public let algorithm: Algorithm
        /// The named curve, for an EC key: "P-256".
        public let curve: Algorithm?
        /// In bits: 256 for P-256, the modulus for RSA.
        public let keySize: Int?
        /// SHA-256 of the whole DER SubjectPublicKeyInfo, lowercase hex (what key pinning uses).
        public let spkiSHA256: String
        /// The subjectPublicKey's bits, lowercase hex (`04…` for an uncompressed EC point).
        public let bytes: String
    }

    /// A GeneralName as a person reads it: `ip` 192.168.1.20, `ip-range` 192.168.0.0/16, `dns` local.
    public struct Name: Encodable, Equatable, Sendable {
        /// "dns", "ip", "ip-range", "email", "uri", "directory", "registered-id" or "other".
        public let type: String
        public let value: String
    }

    public struct Usage: Encodable, Equatable, Sendable {
        public let oid: String
        public let name: String
    }

    /// An extension's value, decoded by its type.
    public enum Value: Encodable, Equatable, Sendable {
        case basicConstraints(ca: Bool, pathLength: Int?)
        /// Keychain's names: "Digital Signature", "Certificate Signing", …
        case keyUsage([String])
        case extendedKeyUsage([Usage])
        case subjectAlternativeNames([Name])
        /// IP ranges as CIDR.
        case nameConstraints(permitted: [Name], excluded: [Name])
        /// Lowercase hex.
        case subjectKeyIdentifier(String)
        case authorityKeyIdentifier(keyIdentifier: String?, issuer: [Name]?, serial: String?)
        /// An extension this view doesn't decode: its value's bytes, lowercase hex.
        case unknown(hex: String)
        /// A known extension whose value doesn't parse.
        case malformed(reason: String, hex: String)

        enum CodingKeys: String, CodingKey {
            case kind, ca, pathLength, usages, names, permitted, excluded, keyIdentifier, issuer, serial, hex, reason
        }

        public func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            switch self {
            case .basicConstraints(let ca, let pathLength):
                try c.encode("basic-constraints", forKey: .kind)
                try c.encode(ca, forKey: .ca)
                try c.encodeIfPresent(pathLength, forKey: .pathLength)
            case .keyUsage(let usages):
                try c.encode("key-usage", forKey: .kind)
                try c.encode(usages, forKey: .usages)
            case .extendedKeyUsage(let usages):
                try c.encode("extended-key-usage", forKey: .kind)
                try c.encode(usages, forKey: .usages)
            case .subjectAlternativeNames(let names):
                try c.encode("subject-alternative-names", forKey: .kind)
                try c.encode(names, forKey: .names)
            case .nameConstraints(let permitted, let excluded):
                try c.encode("name-constraints", forKey: .kind)
                try c.encode(permitted, forKey: .permitted)
                try c.encode(excluded, forKey: .excluded)
            case .subjectKeyIdentifier(let hex):
                try c.encode("key-identifier", forKey: .kind)
                try c.encode(hex, forKey: .keyIdentifier)
            case .authorityKeyIdentifier(let keyIdentifier, let issuer, let serial):
                try c.encode("authority-key-identifier", forKey: .kind)
                try c.encodeIfPresent(keyIdentifier, forKey: .keyIdentifier)
                try c.encodeIfPresent(issuer, forKey: .issuer)
                try c.encodeIfPresent(serial, forKey: .serial)
            case .unknown(let hex):
                try c.encode("unknown", forKey: .kind)
                try c.encode(hex, forKey: .hex)
            case .malformed(let reason, let hex):
                try c.encode("malformed", forKey: .kind)
                try c.encode(reason, forKey: .reason)
                try c.encode(hex, forKey: .hex)
            }
        }
    }

    public struct Extension: Encodable, Equatable, Sendable {
        public let oid: String
        public let name: String
        public let critical: Bool
        public let value: Value
    }

    public struct Fingerprints: Encodable, Equatable, Sendable {
        /// Lowercase hex, of the DER.
        public let sha256: String
        public let sha1: String
    }

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case notACertificate(String)

        public var description: String {
            switch self {
            case .notACertificate(let why): return "not an X.509 certificate: \(why)"
            }
        }
    }

    /// 1, 2 or 3.
    public let version: Int
    /// Lowercase hex, as the DER INTEGER holds it.
    public let serial: String
    public let signatureAlgorithm: Algorithm
    /// Each RDN, in order, each with its attributes.
    public let issuer: [[Attribute]]
    public let subject: [[Attribute]]
    /// The subject's first common name: the view's title.
    public let commonName: String?
    public let validity: Validity
    public let publicKey: PublicKey
    public let extensions: [Extension]
    /// The signature's bits, lowercase hex.
    public let signature: String
    public let fingerprints: Fingerprints
    public let pem: String

    /// Takes `der` apart. Throws only for bytes that aren't a certificate at all; an extension that doesn't parse is
    /// shown as `malformed`, with its bytes.
    public init(der: [UInt8], now: Date = Date()) throws {
        let certificate: Certificate
        let outer: Outer
        do {
            certificate = try Certificate(derEncoded: der)
            outer = try Outer(der: der)
        } catch {
            throw Failure.notACertificate("\(error)")
        }
        switch certificate.version {
        case .v1: version = 1
        case .v3: version = 3
        default: version = 2
        }
        serial = Self.hex(certificate.serialNumber.bytes)
        signatureAlgorithm = Self.algorithm(outer.signatureAlgorithm, names: Self.signatureAlgorithms)
        issuer = Self.rdns(certificate.issuer)
        subject = Self.rdns(certificate.subject)
        commonName = certificate.subject.commonNames.first
        let left = certificate.notValidAfter.timeIntervalSince(now) / 86400
        validity = Validity(
            notBefore: certificate.notValidBefore, notAfter: certificate.notValidAfter, daysLeft: Int(left.rounded(.down)),
            state: now < certificate.notValidBefore ? "not-yet-valid" : now >= certificate.notValidAfter ? "expired" : "valid")
        publicKey = PublicKey(
            algorithm: Self.algorithm(outer.keyAlgorithm, names: Self.keyAlgorithms),
            curve: outer.keyCurve.map { Self.algorithm($0, names: Self.curves) },
            keySize: outer.keySize, spkiSHA256: Self.hex(SHA256.hash(data: outer.spki)), bytes: Self.hex(outer.keyBits))
        extensions = certificate.extensions.map(Self.extensionDetails)
        signature = Self.hex(outer.signature)
        fingerprints = Fingerprints(
            sha256: Self.hex(SHA256.hash(data: der)), sha1: Self.hex(Insecure.SHA1.hash(data: der)))
        pem = PEMDocument(type: "CERTIFICATE", derBytes: der).pemString
    }

    // MARK: The outer structure, read with swift-asn1

    /// What swift-certificates keeps to itself: the algorithms' OIDs, the SPKI's exact bytes, the signature's bits.
    struct Outer {
        var signatureAlgorithm: ASN1ObjectIdentifier
        var spki: ArraySlice<UInt8>
        var keyAlgorithm: ASN1ObjectIdentifier
        var keyCurve: ASN1ObjectIdentifier?
        var keyBits: ArraySlice<UInt8>
        var keySize: Int?
        var signature: ArraySlice<UInt8>

        struct Malformed: Error {}

        /// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm AlgorithmIdentifier, signature BIT STRING }
        /// TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serial, signature, issuer, validity, subject,
        ///                               subjectPublicKeyInfo SEQUENCE { AlgorithmIdentifier, BIT STRING }, … }
        init(der: [UInt8]) throws {
            let top = try Self.children(of: try DER.parse(der))
            guard top.count == 3 else { throw Malformed() }
            var tbs = try Self.children(of: top[0])
            if tbs.first?.identifier == ASN1Identifier(tagWithNumber: 0, tagClass: .contextSpecific) { tbs.removeFirst() }
            guard tbs.count >= 6 else { throw Malformed() }
            let spkiNode = tbs[5]
            let spkiParts = try Self.children(of: spkiNode)
            guard spkiParts.count == 2 else { throw Malformed() }
            let (keyAlgorithm, keyParameters) = try Self.algorithm(spkiParts[0])
            let keyBits = try ASN1BitString(derEncoded: spkiParts[1]).bytes
            spki = spkiNode.encodedBytes
            self.keyAlgorithm = keyAlgorithm
            self.keyBits = keyBits
            keyCurve = keyAlgorithm == Self.ecPublicKey ? keyParameters.flatMap { try? ASN1ObjectIdentifier(derEncoded: $0) } : nil
            keySize = Self.keySize(algorithm: keyAlgorithm, curve: keyCurve, bits: keyBits)
            signatureAlgorithm = try Self.algorithm(top[1]).0
            signature = try ASN1BitString(derEncoded: top[2]).bytes
        }

        static let ecPublicKey: ASN1ObjectIdentifier = [1, 2, 840, 10045, 2, 1]
        static let rsaEncryption: ASN1ObjectIdentifier = [1, 2, 840, 113549, 1, 1, 1]

        static func children(of node: ASN1Node) throws -> [ASN1Node] {
            guard case .constructed(let nodes) = node.content else { throw Malformed() }
            return Array(nodes)
        }

        /// AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }
        static func algorithm(_ node: ASN1Node) throws -> (ASN1ObjectIdentifier, ASN1Node?) {
            let parts = try children(of: node)
            guard let first = parts.first else { throw Malformed() }
            return (try ASN1ObjectIdentifier(derEncoded: first), parts.count > 1 ? parts[1] : nil)
        }

        static func keySize(algorithm: ASN1ObjectIdentifier, curve: ASN1ObjectIdentifier?, bits: ArraySlice<UInt8>) -> Int? {
            if let curve { return CertificateDetails.curveSizes[curve.description] }
            if algorithm == [1, 3, 101, 112] { return 256 }  // Ed25519
            guard algorithm == rsaEncryption, let key = try? DER.parse(bits), let parts = try? children(of: key),
                case .primitive(let modulus)? = parts.first?.content
            else { return nil }
            let digits = modulus.drop { $0 == 0 }
            guard let lead = digits.first else { return 0 }
            return digits.count * 8 - lead.leadingZeroBitCount
        }
    }

    // MARK: Names

    static let attributes: [String: (short: String?, name: String)] = [
        "2.5.4.3": ("CN", "Common name"),
        "2.5.4.10": ("O", "Organization"),
        "2.5.4.11": ("OU", "Organizational unit"),
        "2.5.4.6": ("C", "Country"),
        "2.5.4.8": ("ST", "State or province"),
        "2.5.4.7": ("L", "Locality"),
        "2.5.4.9": ("STREET", "Street address"),
        "2.5.4.5": (nil, "Serial number"),
        "0.9.2342.19200300.100.1.25": ("DC", "Domain component"),
        "0.9.2342.19200300.100.1.1": ("UID", "User ID"),
        "1.2.840.113549.1.9.1": (nil, "Email address"),
    ]

    static func rdns(_ name: DistinguishedName) -> [[Attribute]] {
        name.map { rdn in
            rdn.map { a in
                let oid = a.type.description
                let known = attributes[oid]
                return Attribute(oid: oid, short: known?.short, name: known?.name ?? oid, value: String(a.value) ?? a.value.description)
            }
        }
    }

    /// `CN=…, O=…`, for a directory name inside an extension.
    static func text(of name: DistinguishedName) -> String {
        rdns(name).map { rdn in
            rdn.map { "\($0.short ?? $0.oid)=\($0.value)" }.joined(separator: " + ")
        }.joined(separator: ", ")
    }

    // MARK: Algorithms

    static let signatureAlgorithms = [
        "1.2.840.10045.4.3.2": "ECDSA with SHA-256",
        "1.2.840.10045.4.3.3": "ECDSA with SHA-384",
        "1.2.840.10045.4.3.4": "ECDSA with SHA-512",
        "1.2.840.10045.4.1": "ECDSA with SHA-1",
        "1.2.840.113549.1.1.11": "RSA with SHA-256",
        "1.2.840.113549.1.1.12": "RSA with SHA-384",
        "1.2.840.113549.1.1.13": "RSA with SHA-512",
        "1.2.840.113549.1.1.5": "RSA with SHA-1",
        "1.2.840.113549.1.1.10": "RSASSA-PSS",
        "1.3.101.112": "Ed25519",
    ]

    static let keyAlgorithms = [
        "1.2.840.10045.2.1": "EC public key",
        "1.2.840.113549.1.1.1": "RSA encryption",
        "1.3.101.112": "Ed25519",
    ]

    static let curves = ["1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"]
    static let curveSizes = ["1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521]

    static func algorithm(_ oid: ASN1ObjectIdentifier, names: [String: String]) -> Algorithm {
        Algorithm(oid: oid.description, name: names[oid.description] ?? oid.description)
    }

    // MARK: Extensions

    static let extensionNames = [
        "2.5.29.19": "Basic constraints",
        "2.5.29.15": "Key usage",
        "2.5.29.37": "Extended key usage",
        "2.5.29.17": "Subject alternative name",
        "2.5.29.30": "Name constraints",
        "2.5.29.14": "Subject key identifier",
        "2.5.29.35": "Authority key identifier",
        "2.5.29.31": "CRL distribution points",
        "2.5.29.32": "Certificate policies",
        "1.3.6.1.5.5.7.1.1": "Authority information access",
    ]

    static let extendedKeyUsages = [
        "1.3.6.1.5.5.7.3.1": "TLS server authentication",
        "1.3.6.1.5.5.7.3.2": "TLS client authentication",
        "1.3.6.1.5.5.7.3.3": "Code signing",
        "1.3.6.1.5.5.7.3.4": "Email protection",
        "1.3.6.1.5.5.7.3.8": "Time stamping",
        "1.3.6.1.5.5.7.3.9": "OCSP signing",
        "2.5.29.37.0": "Any extended key usage",
    ]

    static func extensionDetails(_ e: Certificate.Extension) -> Extension {
        let oid = e.oid.description
        let value: Value
        do {
            switch e.oid {
            case .X509ExtensionID.basicConstraints:
                switch try BasicConstraints(e) {
                case .isCertificateAuthority(let path): value = .basicConstraints(ca: true, pathLength: path)
                case .notCertificateAuthority: value = .basicConstraints(ca: false, pathLength: nil)
                }
            case .X509ExtensionID.keyUsage:
                value = .keyUsage(keyUsages(try KeyUsage(e)))
            case .X509ExtensionID.extendedKeyUsage:
                value = .extendedKeyUsage(try ExtendedKeyUsage(e).map { usage in
                    let oid = ASN1ObjectIdentifier(usage).description
                    return Usage(oid: oid, name: extendedKeyUsages[oid] ?? oid)
                })
            case .X509ExtensionID.subjectAlternativeName:
                value = .subjectAlternativeNames(try SubjectAlternativeNames(e).map { name($0, range: false) })
            case .X509ExtensionID.nameConstraints:
                let nc = try NameConstraints(e)
                value = .nameConstraints(
                    permitted: nc.permittedSubtrees.map { name($0, range: true) },
                    excluded: nc.excludedSubtrees.map { name($0, range: true) })
            case .X509ExtensionID.subjectKeyIdentifier:
                value = .subjectKeyIdentifier(hex(try SubjectKeyIdentifier(e).keyIdentifier))
            case .X509ExtensionID.authorityKeyIdentifier:
                let aki = try AuthorityKeyIdentifier(e)
                value = .authorityKeyIdentifier(
                    keyIdentifier: aki.keyIdentifier.map { hex($0) },
                    issuer: aki.authorityCertIssuer.map { $0.map { name($0, range: false) } },
                    serial: aki.authorityCertSerialNumber.map { hex($0.bytes) })
            default:
                value = .unknown(hex: hex(e.value))
            }
        } catch {
            value = .malformed(reason: "\(error)", hex: hex(e.value))
        }
        return Extension(oid: oid, name: extensionNames[oid] ?? "Unknown extension", critical: e.critical, value: value)
    }

    static func keyUsages(_ ku: KeyUsage) -> [String] {
        [
            (ku.digitalSignature, "Digital Signature"), (ku.nonRepudiation, "Non-Repudiation"),
            (ku.keyEncipherment, "Key Encipherment"), (ku.dataEncipherment, "Data Encipherment"),
            (ku.keyAgreement, "Key Agreement"), (ku.keyCertSign, "Certificate Signing"), (ku.cRLSign, "CRL Signing"),
            (ku.encipherOnly, "Encipher Only"), (ku.decipherOnly, "Decipher Only"),
        ].filter(\.0).map(\.1)
    }

    /// A GeneralName as text. In name constraints (`range`), an iPAddress is an address and a mask: shown as CIDR.
    static func name(_ n: GeneralName, range: Bool) -> Name {
        switch n {
        case .dnsName(let s): return Name(type: "dns", value: s)
        case .rfc822Name(let s): return Name(type: "email", value: s)
        case .uniformResourceIdentifier(let s): return Name(type: "uri", value: s)
        case .directoryName(let dn): return Name(type: "directory", value: text(of: dn))
        case .registeredID(let oid): return Name(type: "registered-id", value: oid.description)
        case .ipAddress(let octets):
            let bytes = Array(octets.bytes)
            if range, let cidr = cidr(bytes) { return Name(type: "ip-range", value: cidr) }
            if !range, let address = address(bytes) { return Name(type: "ip", value: address) }
            return Name(type: range ? "ip-range" : "ip", value: hex(bytes))
        default: return Name(type: "other", value: "\(n)")
        }
    }

    /// 4 bytes as 192.168.1.20; 16 as an IPv6 address.
    static func address(_ bytes: [UInt8]) -> String? {
        switch bytes.count {
        case 4: return bytes.map(String.init).joined(separator: ".")
        case 16:
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            return bytes.withUnsafeBytes { raw in
                inet_ntop(AF_INET6, raw.baseAddress, &buffer, socklen_t(buffer.count)).map { _ in
                    String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                }
            }
        default: return nil
        }
    }

    /// An address and its mask (8 or 32 bytes) as 192.168.0.0/16; a mask that isn't a prefix as 192.168.0.0/255.0.255.0.
    static func cidr(_ bytes: [UInt8]) -> String? {
        guard bytes.count == 8 || bytes.count == 32 else { return nil }
        let half = bytes.count / 2
        guard let network = address(Array(bytes[..<half])) else { return nil }
        let mask = Array(bytes[half...])
        let ones = mask.reduce(0) { $0 + $1.nonzeroBitCount }
        let prefix = (0..<mask.count * 8).map { i in i < ones }
        let isPrefix = mask.enumerated().allSatisfy { i, byte in
            (0..<8).allSatisfy { bit in (byte >> (7 - bit)) & 1 == (prefix[i * 8 + bit] ? 1 : 0) }
        }
        return network + "/" + (isPrefix ? String(ones) : address(mask) ?? hex(mask))
    }

    static func hex(_ bytes: some Sequence<UInt8>) -> String { bytes.map { String(format: "%02x", $0) }.joined() }
}
