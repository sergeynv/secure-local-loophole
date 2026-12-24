// The certificate templates the spikes test: the design's (docs/DESIGN.md, "Keys and certificates"), with throwaway
// software keys and short validity. Adapted from smgw's SMGCerts/SMGCertificates.swift.
//
//   server CA       made when networks are trusted, naming the subnets trusted in that step; trusted by the
//                   devices; may vouch only for those subnets and sll.invalid
//   server leaf     one per server CA; EKU serverAuth; its SANs: the Mac's addresses in that CA's subnets
//   device signing  signs device certificates only; never trusted by a device; named in the CertificateRequest
//   device leaf     one per device; EKU clientAuth; no SANs

import Crypto
import Foundation
import SwiftASN1
import X509

public enum Templates {
    /// The one DNS name every server CA permits. `.invalid` never resolves (RFC 6761), so the CA can vouch for no
    /// usable host name. Without a DNS subtree at all, the CA's DNS names would be unconstrained: an IP limit alone
    /// doesn't restrict them.
    public static let permittedDNSDomain = "sll.invalid"
    /// Throwaway material expires soon, so a spike CA left trusted on a device stops mattering.
    public static let spikeValidityDays = 30
    /// Certificates start this long before they're made, for clocks a little behind.
    public static let backdating: TimeInterval = 300

    public struct Issuer: Sendable {
        public let certificate: Certificate
        public let privateKey: Certificate.PrivateKey

        public init(certificate: Certificate, privateKey: Certificate.PrivateKey) {
            self.certificate = certificate
            self.privateKey = privateKey
        }
    }

    // MARK: Server CAs

    /// A server CA for one or more subnets: self-signed, CA:TRUE pathlen 0, and critical name constraints that permit
    /// only `subnets` among IP addresses (one permitted iPAddress range each), and only `sll.invalid` among DNS names,
    /// email addresses and URIs (a name type with no permitted subtree is unconstrained, RFC 5280 4.2.1.10). All IPv6
    /// is excluded: the iPAddress ranges are IPv4 blocks, and a verifier that keeps IPv4 and IPv6 apart would leave
    /// IPv6 open.
    ///
    /// - Parameter commonName: must differ between CAs, so Certificate Trust Settings tells them apart and a device
    ///   never sees two roots with one name.
    public static func serverCA(
        subnets: [IPv4CIDR], commonName: String, organization: String, key: Certificate.PrivateKey,
        days: Int = spikeValidityDays, now: Date = Date()
    ) throws -> Certificate {
        precondition(!subnets.isEmpty, "a server CA names at least one subnet")
        let name = try DistinguishedName {
            CommonName(commonName)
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
                Critical(constraints)
            },
            issuerPrivateKey: key
        )
    }

    // MARK: The device-signing issuer

    /// The issuer of device certificates. Devices never trust it; the Mac names it in every CertificateRequest so
    /// that Safari offers the identity it issued (SPEC.md A.1 in smgw: an identity whose issuer the device doesn't
    /// trust is still offered, and works).
    ///
    /// - Parameter plain: false (the design) adds two locks that keep it useless for servers even if someone trusts
    ///   it by mistake: EKU clientAuth only, and name constraints that permit only `sll.invalid` and exclude every IP
    ///   address. True leaves them out, to tell apart a Safari that dislikes them from one that dislikes the rest.
    public static func deviceSigning(
        label: String, key: Certificate.PrivateKey, plain: Bool, days: Int = spikeValidityDays, now: Date = Date()
    ) throws -> Certificate {
        let name = try DistinguishedName {
            CommonName("\(label) device signing")
            OrganizationName(label)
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
                if !plain {
                    try ExtendedKeyUsage([.clientAuth])
                    Critical(
                        NameConstraints(
                            permittedDNSDomains: [permittedDNSDomain],
                            excludedIPRanges: [allIPv4, allIPv6],
                            permittedEmailAddresses: [permittedDNSDomain],
                            permittedURIDomains: [permittedDNSDomain]))
                }
            },
            issuerPrivateKey: key
        )
    }

    // MARK: Leaves

    /// A server leaf: EKU serverAuth, its SANs the given addresses and names. The spikes' negative cases add names a
    /// server CA must refuse (a public name, a `.local` name, an address outside the subnet).
    public static func serverLeaf(
        label: String, publicKey: Certificate.PublicKey, ipv4: [IPv4Address], ipv6: [[UInt8]] = [], dns: [String] = [],
        issuer: Issuer, days: Int = spikeValidityDays, now: Date = Date()
    ) throws -> Certificate {
        var names: [GeneralName] = Set(ipv4).sorted().map { .ipAddress(ASN1OctetString(contentBytes: ArraySlice($0.octets))) }
        names += ipv6.map { .ipAddress(ASN1OctetString(contentBytes: ArraySlice($0))) }
        names += dns.map { .dnsName($0) }
        precondition(!names.isEmpty, "a server leaf names something")
        let subject = try DistinguishedName {
            CommonName("\(label) server")
            OrganizationName(label)
        }
        return try leaf(
            subject: subject, publicKey: publicKey, issuer: issuer, days: days, now: now, usage: .serverAuth,
            names: names)
    }

    /// A device's leaf: EKU clientAuth, no SANs, so no name constraint ever applies to it. Safari's sheet shows its
    /// CN: "Use the certificate '<CN>'".
    public static func deviceLeaf(
        label: String, deviceName: String, publicKey: Certificate.PublicKey, issuer: Issuer,
        days: Int = spikeValidityDays, now: Date = Date()
    ) throws -> Certificate {
        let subject = try DistinguishedName {
            CommonName("\(label) device (\(deviceName))")
            OrganizationName(label)
        }
        return try leaf(
            subject: subject, publicKey: publicKey, issuer: issuer, days: days, now: now, usage: .clientAuth,
            names: nil)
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

    // MARK: Checks

    /// What the Mac accepts from a client at the handshake: a leaf the device-signing issuer signed, valid now, not a
    /// CA, for clientAuth, with no SANs. (The product then checks the device list on every request.)
    public static func clientRefusal(_ leaf: Certificate, deviceSigning: Certificate, now: Date = Date()) -> String? {
        guard leaf.issuer == deviceSigning.subject else { return "not issued by the device-signing key" }
        guard deviceSigning.publicKey.isValidSignature(leaf.signature, for: leaf) else { return "bad signature" }
        guard leaf.notValidBefore <= now, now < leaf.notValidAfter else { return "not valid now" }
        let ext = leaf.extensions
        guard let bc = try? ext.basicConstraints, bc == .notCertificateAuthority else { return "a CA certificate" }
        guard let eku = try? ext.extendedKeyUsage, eku.contains(.clientAuth) else { return "no EKU clientAuth" }
        if ext[oid: .X509ExtensionID.subjectAlternativeName] != nil { return "has names" }
        return nil
    }

    // MARK: Encoding

    /// A constraint's encoding: the network's bytes, then the mask's (RFC 5280 4.2.1.10).
    public static func ipRange(_ block: IPv4CIDR) -> ASN1OctetString {
        ASN1OctetString(contentBytes: ArraySlice(block.network.octets + IPv4Address(block.mask).octets))
    }

    static let allIPv4 = ASN1OctetString(contentBytes: ArraySlice([UInt8](repeating: 0, count: 8)))
    static let allIPv6 = ASN1OctetString(contentBytes: ArraySlice([UInt8](repeating: 0, count: 32)))

    /// A random 128-bit serial, positive and exactly 16 bytes.
    public static func randomSerial() -> Certificate.SerialNumber {
        var g = SystemRandomNumberGenerator()
        var bytes = (0..<16).map { _ in UInt8.random(in: 0...255, using: &g) }
        bytes[0] = bytes[0] & 0x7f | 0x40
        return Certificate.SerialNumber(bytes: bytes)
    }
}

extension Certificate {
    public func derBytes() throws -> [UInt8] {
        var serializer = DER.Serializer()
        try serializer.serialize(self)
        return serializer.serializedBytes
    }

    public func pem() throws -> String { try serializeAsPEM().pemString }

    /// SHA-256 of the DER, uppercase hex in groups of four: as Settings' More Details and the Mac show it.
    public func groupedSHA256() throws -> String {
        let hex = SHA256.hash(data: try derBytes()).map { String(format: "%02X", $0) }.joined()
        return stride(from: 0, to: hex.count, by: 4).map { i in
            let start = hex.index(hex.startIndex, offsetBy: i)
            return String(hex[start..<hex.index(start, offsetBy: 4)])
        }.joined(separator: " ")
    }

    /// The first CN, for the log.
    public var commonName: String {
        subject.flatMap { rdn in rdn.filter { $0.type == .RDNAttributeType.commonName }.compactMap { String($0.value) } }
            .first ?? "?"
    }
}

extension DistinguishedName {
    public func derBytes() throws -> [UInt8] {
        var serializer = DER.Serializer()
        try serializer.serialize(self)
        return serializer.serializedBytes
    }
}
