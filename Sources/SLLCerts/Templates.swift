// The certificate templates (docs/DESIGN.md 3), as the device spikes checked them on the iPad: the spike's
// spikes/SpikeKit/Templates.swift with the design's names and validity. Adapted from smgw's SMGCerts/SMGCertificates.swift.
//
//   server CA       "<host label>, SLL CA <n>"            10 years; names the subnets it may vouch for, and sll.invalid;
//                                                         EKU serverAuth
//     server leaf   "<host label>, SLL server"            397 days; EKU serverAuth; SANs: the Mac's addresses in its ranges
//   device signing  "<host label>, SLL device signing"    10 years; signs device certificates only; never on a device
//     device leaf   "<host label>, SLL device (<name>)"   825 days; EKU clientAuth; no SANs
//
// The keys are passed in, so the same code signs with a software key (tests, server leaves) or a Secure Enclave key.

import Crypto
import Foundation
import SLLCore
import SwiftASN1
import X509

public enum Templates {
    /// The one DNS name, email domain and URI domain every server CA permits. `.invalid` never resolves (RFC 6761), so
    /// the CA can vouch for no usable host name. Without a subtree of each type, that type would be unconstrained: an
    /// IP limit alone doesn't restrict DNS names.
    public static let permittedDNSDomain = "sll.invalid"
    public static let organization = "Secure Localhost Loophole"
    public static let caValidityDays = 3650
    /// iOS refuses server certificates valid for more than 825 days when they chain to a user-added root; 397 is the
    /// public limit, which Safari also applies.
    public static let serverValidityDays = 397
    public static let deviceValidityDays = 825
    /// Certificates start this long before they're made, for clocks a little behind.
    public static let backdating: TimeInterval = 300

    /// Who signs a certificate: its certificate, and the key it signs with.
    public struct Issuer: Sendable {
        public let certificate: Certificate
        public let privateKey: Certificate.PrivateKey

        public init(certificate: Certificate, privateKey: Certificate.PrivateKey) {
            self.certificate = certificate
            self.privateKey = privateKey
        }
    }

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case emptyName
        case noRanges
        case nothingNamed

        public var description: String {
            switch self {
            case .emptyName: return "the name is empty once cleaned"
            case .noRanges: return "a server CA names at least one subnet"
            case .nothingNamed: return "a server certificate names at least one address"
            }
        }
    }

    // MARK: Names

    public static func caCommonName(hostLabel: String, number: Int) -> String { "\(clean(hostLabel)), SLL CA \(number)" }
    public static func serverCommonName(hostLabel: String) -> String { "\(clean(hostLabel)), SLL server" }
    public static func deviceSigningCommonName(hostLabel: String) -> String { "\(clean(hostLabel)), SLL device signing" }
    public static func deviceCommonName(hostLabel: String, deviceName: String) -> String {
        "\(clean(hostLabel)), SLL device (\(clean(deviceName)))"
    }

    /// Letters, digits, space and `._-`, at most 40 characters: what a certificate name shown on a device may hold.
    public static func clean(_ s: String) -> String { CertificateName.sanitize(s) }

    // MARK: Server CAs

    /// A server CA for one or more subnets: self-signed, critical CA:TRUE pathlen 0 and keyCertSign, and critical name
    /// constraints that permit only `subnets` among IP addresses (one permitted iPAddress range each), and only
    /// `sll.invalid` among DNS names, email addresses and URIs. All IPv6 is excluded: the iPAddress ranges are IPv4
    /// blocks, and a verifier that keeps IPv4 and IPv6 apart would leave IPv6 open. EKU serverAuth only, a lock as the
    /// device signer's clientAuth is: a verifier that checks EKUs along the chain refuses anything it issues for another
    /// purpose (a client certificate, code signing, S/MIME).
    public static func serverCA(
        subnets: [IPv4CIDR], number: Int, hostLabel: String, key: Certificate.PrivateKey,
        days: Int = caValidityDays, now: Date = Date()
    ) throws -> Certificate {
        guard !subnets.isEmpty else { throw Failure.noRanges }
        guard !clean(hostLabel).isEmpty else { throw Failure.emptyName }
        let name = try DistinguishedName {
            CommonName(caCommonName(hostLabel: hostLabel, number: number))
            OrganizationName(organization)
        }
        let constraints = NameConstraints(
            permittedDNSDomains: [permittedDNSDomain],
            permittedIPRanges: subnets.map(ipRange),
            excludedIPRanges: [allIPv6],
            permittedEmailAddresses: [permittedDNSDomain],
            permittedURIDomains: [permittedDNSDomain]
        )
        return try Certificate(
            version: .v3,
            serialNumber: randomSerial(),
            publicKey: key.publicKey,
            notValidBefore: now.addingTimeInterval(-backdating),
            notValidAfter: now.addingTimeInterval(Double(days) * 86400),
            issuer: name,
            subject: name,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
                Critical(KeyUsage(keyCertSign: true, cRLSign: true))
                SubjectKeyIdentifier(hash: key.publicKey)
                try ExtendedKeyUsage([.serverAuth])
                Critical(constraints)
            },
            issuerPrivateKey: key
        )
    }

    // MARK: The device-signing issuer

    /// The issuer of device certificates. Devices never trust it; the Mac names it in every CertificateRequest so
    /// that Safari offers the identity it issued (spike B2b: offered, and it works, while the device doesn't trust it).
    ///
    /// Two locks keep it useless for servers even if someone trusts it by mistake: EKU clientAuth only, and name
    /// constraints that permit only `sll.invalid` and exclude every IP address (spike A1, cases 15 and 16).
    public static func deviceSigning(
        hostLabel: String, key: Certificate.PrivateKey, days: Int = caValidityDays, now: Date = Date()
    ) throws -> Certificate {
        guard !clean(hostLabel).isEmpty else { throw Failure.emptyName }
        let name = try DistinguishedName {
            CommonName(deviceSigningCommonName(hostLabel: hostLabel))
            OrganizationName(organization)
        }
        return try Certificate(
            version: .v3,
            serialNumber: randomSerial(),
            publicKey: key.publicKey,
            notValidBefore: now.addingTimeInterval(-backdating),
            notValidAfter: now.addingTimeInterval(Double(days) * 86400),
            issuer: name,
            subject: name,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
                Critical(KeyUsage(keyCertSign: true))
                SubjectKeyIdentifier(hash: key.publicKey)
                try ExtendedKeyUsage([.clientAuth])
                Critical(
                    NameConstraints(
                        permittedDNSDomains: [permittedDNSDomain],
                        excludedIPRanges: [allIPv4, allIPv6],
                        permittedEmailAddresses: [permittedDNSDomain],
                        permittedURIDomains: [permittedDNSDomain]))
            },
            issuerPrivateKey: key
        )
    }

    // MARK: Leaves

    /// A server leaf: EKU serverAuth, its SANs the given addresses, sorted. The product names IPv4 addresses only;
    /// `ipv6` and `dns` are for the tests' leaves that a CA must refuse.
    public static func serverLeaf(
        hostLabel: String, publicKey: Certificate.PublicKey, ipv4: [IPv4Address], ipv6: [[UInt8]] = [], dns: [String] = [],
        issuer: Issuer, days: Int = serverValidityDays, now: Date = Date()
    ) throws -> Certificate {
        var names: [GeneralName] = Set(ipv4).sorted().map { .ipAddress(ASN1OctetString(contentBytes: ArraySlice($0.octets))) }
        names += ipv6.map { .ipAddress(ASN1OctetString(contentBytes: ArraySlice($0))) }
        names += dns.map { .dnsName($0) }
        guard !names.isEmpty else { throw Failure.nothingNamed }
        let subject = try DistinguishedName {
            CommonName(serverCommonName(hostLabel: hostLabel))
            OrganizationName(organization)
        }
        return try leaf(
            subject: subject, publicKey: publicKey, issuer: issuer, days: days, now: now, usage: .serverAuth, names: names)
    }

    /// A device's leaf: EKU clientAuth, no SANs, so no name constraint ever applies to it. Safari's sheet shows its
    /// CN: "Use the certificate '<CN>'".
    public static func deviceLeaf(
        hostLabel: String, deviceName: String, publicKey: Certificate.PublicKey, issuer: Issuer,
        days: Int = deviceValidityDays, now: Date = Date()
    ) throws -> Certificate {
        guard !clean(deviceName).isEmpty else { throw Failure.emptyName }
        let subject = try DistinguishedName {
            CommonName(deviceCommonName(hostLabel: hostLabel, deviceName: deviceName))
            OrganizationName(organization)
        }
        return try leaf(
            subject: subject, publicKey: publicKey, issuer: issuer, days: days, now: now, usage: .clientAuth, names: nil)
    }

    private static func leaf(
        subject: DistinguishedName, publicKey: Certificate.PublicKey, issuer: Issuer, days: Int, now: Date,
        usage: ExtendedKeyUsage.Usage, names: [GeneralName]?
    ) throws -> Certificate {
        let issuerKeyID = try issuer.certificate.extensions.subjectKeyIdentifier?.keyIdentifier
        return try Certificate(
            version: .v3,
            serialNumber: randomSerial(),
            publicKey: publicKey,
            notValidBefore: now.addingTimeInterval(-backdating),
            notValidAfter: now.addingTimeInterval(Double(days) * 86400),
            issuer: issuer.certificate.subject,
            subject: subject,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.notCertificateAuthority)
                Critical(KeyUsage(digitalSignature: true))
                try ExtendedKeyUsage([usage])
                SubjectKeyIdentifier(hash: publicKey)
                AuthorityKeyIdentifier(keyIdentifier: issuerKeyID)
                if let names { SubjectAlternativeNames(names) }
            },
            issuerPrivateKey: issuer.privateKey
        )
    }

    // MARK: Reading them back

    /// The IPv4 blocks a CA's name constraints permit, in order; nil if it has none, or one that isn't an IPv4 block
    /// on a prefix boundary.
    public static func permittedIPv4Ranges(of ca: Certificate) -> [IPv4CIDR]? {
        guard let nc = try? ca.extensions.nameConstraints else { return nil }
        var blocks: [IPv4CIDR] = []
        for range in nc.permittedIPRanges {
            let b = Array(range.bytes)
            guard b.count == 8 else { return nil }
            let mask = UInt32(b[4]) << 24 | UInt32(b[5]) << 16 | UInt32(b[6]) << 8 | UInt32(b[7])
            let prefix = mask.nonzeroBitCount
            guard mask == (prefix == 0 ? 0 : UInt32.max << (32 - prefix)),
                let block = try? IPv4CIDR(network: IPv4Address(b[0], b[1], b[2], b[3]), prefixLength: prefix)
            else { return nil }
            blocks.append(block)
        }
        return blocks
    }

    /// The IPv4 addresses a server leaf names, in order; nil if it names anything else too.
    public static func ipv4Names(of leaf: Certificate) -> [IPv4Address]? {
        let names = (try? leaf.extensions.subjectAlternativeNames).map { Array($0) } ?? []
        var out: [IPv4Address] = []
        for name in names {
            guard case .ipAddress(let o) = name, o.bytes.count == 4 else { return nil }
            let b = Array(o.bytes)
            out.append(IPv4Address(b[0], b[1], b[2], b[3]))
        }
        return out
    }

    // MARK: Encoding

    /// A constraint's encoding: the network's bytes, then the mask's (RFC 5280 4.2.1.10).
    public static func ipRange(_ block: IPv4CIDR) -> ASN1OctetString {
        ASN1OctetString(contentBytes: ArraySlice(block.network.octets + IPv4Address(block.mask).octets))
    }

    static let allIPv4 = ASN1OctetString(contentBytes: ArraySlice([UInt8](repeating: 0, count: 8)))
    static let allIPv6 = ASN1OctetString(contentBytes: ArraySlice([UInt8](repeating: 0, count: 32)))

    /// A random 128-bit serial, positive and exactly 16 bytes: the top bit cleared, the next one set.
    public static func randomSerial() -> Certificate.SerialNumber {
        var g = SystemRandomNumberGenerator()
        var bytes = (0..<16).map { _ in UInt8.random(in: 0...255, using: &g) }
        bytes[0] = bytes[0] & 0x7f | 0x40
        return Certificate.SerialNumber(bytes: bytes)
    }
}

/// The key a CA or the device signer signs with: a software P-256 key in the tests, the Secure Enclave in the daemon
/// (docs/PLAN.md step 5), which swift-certificates signs with directly:
/// `Certificate.PrivateKey(SecureEnclave.P256.Signing.PrivateKey)`.
public protocol SigningKey: Sendable {
    var certificateKey: Certificate.PrivateKey { get }
}

/// A P-256 key in memory.
public struct SoftwareSigningKey: SigningKey {
    public let certificateKey: Certificate.PrivateKey

    public init(_ key: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) {
        certificateKey = Certificate.PrivateKey(key)
    }
}

extension Certificate {
    public func derBytes() throws -> [UInt8] {
        var serializer = DER.Serializer()
        try serializer.serialize(self)
        return serializer.serializedBytes
    }

    public func pem() throws -> String { try serializeAsPEM().pemString }

    /// SHA-256 of the DER: what the device list holds, and what Settings' More Details shows.
    public func sha256() throws -> SHA256Fingerprint { SHA256Fingerprint(of: try derBytes()) }

    /// The serial in lowercase hex, as the device list holds it.
    public var serialHex: String { serialNumber.bytes.map { String(format: "%02x", $0) }.joined() }

    /// The first CN, for the log and the pages.
    public var commonName: String { subject.commonNames.first ?? "?" }
}

extension DistinguishedName {
    /// The DER bytes of the name, as a TLS CertificateRequest lists it.
    public func derBytes() throws -> [UInt8] {
        var serializer = DER.Serializer()
        try serializer.serialize(self)
        return serializer.serializedBytes
    }

    /// Every CN in the name, in order.
    public var commonNames: [String] {
        flatMap { rdn in rdn.filter { $0.type == .RDNAttributeType.commonName }.compactMap { String($0.value) } }
    }
}
