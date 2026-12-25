// Shared certificates for SLLCerts' tests: the design's sample subnets (docs/DESIGN.md 3), made once.

import Crypto
import Foundation
@testable import SLLCerts
import SLLCore
import X509

enum CertFixtures {
    static let hostLabel = "Example MacBook Pro"
    static let hostID = "Example-MacBook-Pro"
    static let now = Date(timeIntervalSince1970: 1_798_099_200)  // 2026-12-24T08:00:00Z, a fixed sample time

    static func ip(_ s: String) -> IPv4Address { try! IPv4Address(s) }
    static func cidr(_ s: String) -> IPv4CIDR { try! IPv4CIDR(s) }

    /// Wi-Fi's and Ethernet's subnets, trusted in one step; and a subnet trusted later.
    static let subnetA = cidr("10.20.30.0/23")
    static let subnetB = cidr("10.20.40.0/23")
    static let subnetC = cidr("10.20.50.0/23")
    static let hostA = ip("10.20.30.15")
    static let hostB = ip("10.20.40.15")
    static let hostC = ip("10.20.50.15")

    static func ca(_ number: Int, _ ranges: [IPv4CIDR], key: P256.Signing.PrivateKey = .init(), now: Date = now) throws -> ServerCA {
        try ServerCA.create(
            record: CARecord(number: number, ranges: ranges), hostLabel: hostLabel, key: SoftwareSigningKey(key), now: now)
    }

    static func signer(key: P256.Signing.PrivateKey = .init(), now: Date = now) throws -> DeviceSigner {
        try DeviceSigner.create(hostLabel: hostLabel, key: SoftwareSigningKey(key), now: now)
    }

    /// A server CA as the template makes it, but without its EKU lock: the control that shows the lock is what refuses
    /// a client certificate the CA issued, where a verifier checks EKUs along the chain.
    static func plainServerCA(key: P256.Signing.PrivateKey, _ subnets: [IPv4CIDR], now: Date) throws -> Templates.Issuer {
        let name = try DistinguishedName {
            CommonName("Example MacBook Pro, SLL CA 9 (no EKU)")
            OrganizationName(Templates.organization)
        }
        let certificate = try Certificate(
            version: .v3, serialNumber: Templates.randomSerial(), publicKey: .init(key.publicKey),
            notValidBefore: now.addingTimeInterval(-300), notValidAfter: now.addingTimeInterval(30 * 86400),
            issuer: name, subject: name, signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
                Critical(KeyUsage(keyCertSign: true, cRLSign: true))
                SubjectKeyIdentifier(hash: .init(key.publicKey))
                Critical(NameConstraints(
                    permittedDNSDomains: [Templates.permittedDNSDomain], permittedIPRanges: subnets.map(Templates.ipRange),
                    excludedIPRanges: [Templates.allIPv6], permittedEmailAddresses: [Templates.permittedDNSDomain],
                    permittedURIDomains: [Templates.permittedDNSDomain]))
            },
            issuerPrivateKey: .init(key))
        return Templates.Issuer(certificate: certificate, privateKey: .init(key))
    }

    /// A fresh folder under the temporary directory, removed by the caller.
    static func folder() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("sll-certs-tests-\(UUID().uuidString)", isDirectory: true)
    }
}
