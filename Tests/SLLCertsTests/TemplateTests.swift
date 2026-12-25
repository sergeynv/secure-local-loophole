// The templates' extensions, and the checks a stored CA or device signer must pass to be loaded.

import Crypto
import Foundation
@testable import SLLCerts
import SLLCore
import SwiftASN1
import X509
import XCTest

final class TemplateTests: XCTestCase {
    typealias F = CertFixtures

    // MARK: The templates

    func testAServerCANamesItsRangesAndNothingUsable() throws {
        let ca = try F.ca(1, [F.subnetA, F.subnetB])
        let cert = ca.certificate
        XCTAssertEqual(cert.subject.commonNames, ["Example MacBook Pro, SLL CA 1"])
        XCTAssertEqual(cert.issuer, cert.subject)
        let ext = cert.extensions
        XCTAssertEqual(try ext.basicConstraints, .isCertificateAuthority(maxPathLength: 0))
        XCTAssertEqual(ext[oid: .X509ExtensionID.basicConstraints]?.critical, true)
        let ku = try XCTUnwrap(try ext.keyUsage)
        XCTAssertTrue(ku.keyCertSign && ku.cRLSign && !ku.digitalSignature)
        XCTAssertEqual(ext[oid: .X509ExtensionID.keyUsage]?.critical, true)
        XCTAssertEqual(ext[oid: .X509ExtensionID.nameConstraints]?.critical, true)
        let nc = try XCTUnwrap(try ext.nameConstraints)
        XCTAssertEqual(Array(nc.permittedDNSDomains), ["sll.invalid"])
        XCTAssertEqual(Array(nc.permittedEmailAddresses), ["sll.invalid"])
        XCTAssertEqual(Array(nc.permittedURIDomains), ["sll.invalid"])
        XCTAssertEqual(Array(nc.permittedIPRanges), [F.subnetA, F.subnetB].map(Templates.ipRange))
        XCTAssertEqual(Array(nc.excludedIPRanges).map { Array($0.bytes) }, [[UInt8](repeating: 0, count: 32)], "all of IPv6")
        XCTAssertEqual(Array(try XCTUnwrap(try ext.extendedKeyUsage)), [.serverAuth], "the lock: serverAuth only")
        XCTAssertEqual(ext[oid: .X509ExtensionID.extendedKeyUsage]?.critical, false, "as the device signer's")
        XCTAssertEqual(Templates.permittedIPv4Ranges(of: cert), [F.subnetA, F.subnetB])
        XCTAssertEqual(cert.notValidAfter.timeIntervalSince(cert.notValidBefore), 3650 * 86400 + 300, "10 years")
        XCTAssertEqual(cert.serialNumber.bytes.count, 16)
        XCTAssertEqual(cert.serialNumber.bytes[0] & 0xc0, 0x40, "positive, never a leading zero")
    }

    func testTheDeviceSignerHasItsLocks() throws {
        let signer = try F.signer()
        let ext = signer.certificate.extensions
        XCTAssertEqual(signer.certificate.subject.commonNames, ["Example MacBook Pro, SLL device signing"])
        XCTAssertEqual(try ext.basicConstraints, .isCertificateAuthority(maxPathLength: 0))
        XCTAssertEqual(try ext.keyUsage, KeyUsage(keyCertSign: true))
        XCTAssertEqual(Array(try XCTUnwrap(try ext.extendedKeyUsage)), [.clientAuth], "lock 1: clientAuth only")
        let nc = try XCTUnwrap(try ext.nameConstraints)
        XCTAssertEqual(ext[oid: .X509ExtensionID.nameConstraints]?.critical, true)
        XCTAssertEqual(Array(nc.permittedDNSDomains), ["sll.invalid"], "lock 2: no usable name")
        XCTAssertTrue(nc.permittedIPRanges.isEmpty)
        XCTAssertEqual(Array(nc.excludedIPRanges).map(\.bytes.count), [8, 32], "every IPv4 and IPv6 address excluded")
        XCTAssertEqual(signer.hostLabel, "Example MacBook Pro")
    }

    func testTheServerLeaf() throws {
        let ca = try F.ca(1, [F.subnetA, F.subnetB])
        let server = try ServerCertificates.issue(ca: ca, addresses: [F.hostB, F.hostA, F.hostA], now: F.now)
        let cert = server.certificate
        XCTAssertEqual(cert.subject.commonNames, ["Example MacBook Pro, SLL server"])
        XCTAssertEqual(cert.issuer, ca.certificate.subject)
        XCTAssertTrue(ca.certificate.publicKey.isValidSignature(cert.signature, for: cert))
        let ext = cert.extensions
        XCTAssertEqual(try ext.basicConstraints, .notCertificateAuthority)
        XCTAssertEqual(Array(try XCTUnwrap(try ext.extendedKeyUsage)), [.serverAuth])
        XCTAssertEqual(try ext.keyUsage, KeyUsage(digitalSignature: true))
        XCTAssertEqual(server.addresses, [F.hostA, F.hostB], "sorted, each once, IP only")
        XCTAssertEqual(
            try ext.authorityKeyIdentifier?.keyIdentifier, try ca.certificate.extensions.subjectKeyIdentifier?.keyIdentifier)
        XCTAssertEqual(cert.notValidAfter.timeIntervalSince(F.now), 397 * 86400)
        XCTAssertTrue("\(server)".contains("key redacted"))
        XCTAssertFalse("\(server)".contains("PRIVATE"))
        XCTAssertThrowsError(try ServerCertificates.issue(ca: ca, addresses: [], now: F.now)) {
            XCTAssertEqual($0 as? Templates.Failure, .nothingNamed)
        }
    }

    func testTheDeviceLeaf() throws {
        let signer = try F.signer()
        let cert = try signer.issueDevice(name: " My iPad! ", publicKey: .init(P256.Signing.PrivateKey().publicKey), now: F.now)
        XCTAssertEqual(cert.commonName, "Example MacBook Pro, SLL device (My iPad)")
        XCTAssertEqual(cert.issuer, signer.certificate.subject)
        XCTAssertEqual(Array(try XCTUnwrap(try cert.extensions.extendedKeyUsage)), [.clientAuth])
        XCTAssertNil(try cert.extensions.subjectAlternativeNames, "no SANs: no name constraint ever applies")
        XCTAssertEqual(cert.notValidAfter.timeIntervalSince(F.now), 825 * 86400)
        XCTAssertThrowsError(try signer.issueDevice(name: "É", publicKey: .init(P256.Signing.PrivateKey().publicKey)))
    }

    // MARK: Loading a stored CA

    func testAStoredCALoadsWithItsKeyAndRecord() throws {
        let key = P256.Signing.PrivateKey()
        let ca = try F.ca(2, [F.subnetC], key: key)
        let loaded = try ServerCA(record: ca.record, certificatePEM: try ca.certificate.pem(), key: SoftwareSigningKey(key), now: F.now)
        XCTAssertEqual(loaded.fingerprint, ca.fingerprint)
        XCTAssertEqual(loaded.hostLabel, "Example MacBook Pro")
        XCTAssertEqual(loaded.number, 2)
        let pem = try ca.certificate.pem()
        XCTAssertThrowsError(try ServerCA(record: ca.record, certificatePEM: pem, key: SoftwareSigningKey(), now: F.now)) {
            XCTAssertEqual($0 as? CAError, .keyMismatch)
        }
        XCTAssertThrowsError(try ServerCA(
            record: CARecord(number: 2, ranges: [F.subnetA]), certificatePEM: pem, key: SoftwareSigningKey(key), now: F.now),
            "another record's ranges") { XCTAssertTrue("\($0)".contains("name constraints"), "\($0)") }
        XCTAssertThrowsError(try ServerCA(
            record: CARecord(number: 3, ranges: [F.subnetC]), certificatePEM: pem, key: SoftwareSigningKey(key), now: F.now),
            "another number") { XCTAssertTrue("\($0)".contains("SLL CA 3"), "\($0)") }
        XCTAssertThrowsError(try ServerCA(
            record: ca.record, certificatePEM: pem, key: SoftwareSigningKey(key), now: F.now.addingTimeInterval(3651 * 86400))
        ) { XCTAssertEqual($0 as? CAError, .expired) }
        XCTAssertThrowsError(try ServerCA(record: ca.record, certificatePEM: "junk", key: SoftwareSigningKey(key)))
        // The device signer's certificate is no server CA, even with its own key.
        let signerKey = P256.Signing.PrivateKey()
        let signer = try F.signer(key: signerKey)
        XCTAssertThrowsError(try ServerCA(
            record: ca.record, certificatePEM: try signer.certificate.pem(), key: SoftwareSigningKey(signerKey), now: F.now))
    }

    /// A server CA is loaded only with its EKU lock: serverAuth, and nothing else.
    func testAStoredCALoadsOnlyWithItsEKU() throws {
        let key = P256.Signing.PrivateKey()
        let record = CARecord(number: 1, ranges: [F.subnetA])
        func ca(_ eku: [ExtendedKeyUsage.Usage]?) throws -> String {
            let name = try DistinguishedName {
                CommonName(Templates.caCommonName(hostLabel: F.hostLabel, number: 1))
                OrganizationName(Templates.organization)
            }
            return try Certificate(
                version: .v3, serialNumber: Templates.randomSerial(), publicKey: .init(key.publicKey),
                notValidBefore: F.now, notValidAfter: F.now.addingTimeInterval(86400), issuer: name, subject: name,
                signatureAlgorithm: .ecdsaWithSHA256,
                extensions: try Certificate.Extensions {
                    Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
                    Critical(KeyUsage(keyCertSign: true, cRLSign: true))
                    if let eku { try ExtendedKeyUsage(eku) }
                    Critical(NameConstraints(
                        permittedDNSDomains: [Templates.permittedDNSDomain], permittedIPRanges: [Templates.ipRange(F.subnetA)],
                        excludedIPRanges: [Templates.allIPv6], permittedEmailAddresses: [Templates.permittedDNSDomain],
                        permittedURIDomains: [Templates.permittedDNSDomain]))
                },
                issuerPrivateKey: .init(key)
            ).pem()
        }
        XCTAssertNoThrow(try ServerCA(record: record, certificatePEM: try ca([.serverAuth]), key: SoftwareSigningKey(key), now: F.now),
                         "the template's extensions, rebuilt: the control")
        for eku: [ExtendedKeyUsage.Usage]? in [nil, [.clientAuth], [.serverAuth, .clientAuth], [.any]] {
            XCTAssertThrowsError(try ServerCA(record: record, certificatePEM: try ca(eku), key: SoftwareSigningKey(key), now: F.now),
                                 "\(String(describing: eku))") {
                XCTAssertEqual($0 as? CAError, .notOurs("its EKU isn't serverAuth alone"))
            }
        }
    }

    func testAStoredDeviceSignerLoadsOnlyWithItsLocks() throws {
        let key = P256.Signing.PrivateKey()
        let signer = try F.signer(key: key)
        let loaded = try DeviceSigner(certificatePEM: try signer.certificate.pem(), key: SoftwareSigningKey(key), now: F.now)
        XCTAssertEqual(loaded.fingerprint, signer.fingerprint)
        // A server CA made with the same key isn't the device signer: it has no locks.
        let ca = try F.ca(1, [F.subnetA], key: key)
        XCTAssertThrowsError(try DeviceSigner(certificatePEM: try ca.certificate.pem(), key: SoftwareSigningKey(key), now: F.now))
        // Nor is an issuer without them.
        let name = try DistinguishedName { CommonName("Example MacBook Pro, SLL device signing") }
        let plain = try Certificate(
            version: .v3, serialNumber: Templates.randomSerial(), publicKey: .init(key.publicKey),
            notValidBefore: F.now, notValidAfter: F.now.addingTimeInterval(86400), issuer: name, subject: name,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
                Critical(KeyUsage(keyCertSign: true))
            },
            issuerPrivateKey: .init(key))
        XCTAssertThrowsError(try DeviceSigner(certificatePEM: try plain.pem(), key: SoftwareSigningKey(key), now: F.now)) {
            XCTAssertEqual($0 as? CAError, .notOurs("its EKU isn't clientAuth alone"))
        }
    }

    // MARK: The set

    func testTheSetFindsTheCACoveringAnAddress() throws {
        let one = try F.ca(1, [F.subnetA, F.subnetB])
        let two = try F.ca(2, [F.subnetC])
        let set = try CASet([two, one])
        XCTAssertEqual(set.cas.map(\.number), [1, 2])
        XCTAssertEqual(set.covering(F.hostA)?.number, 1)
        XCTAssertEqual(set.covering(F.hostB)?.number, 1)
        XCTAssertEqual(set.covering(F.hostC)?.number, 2)
        XCTAssertNil(set.covering(F.ip("192.168.1.20")))
        XCTAssertThrowsError(try CASet([one, try F.ca(3, [F.cidr("10.20.40.0/24")])])) {
            XCTAssertEqual($0 as? CASetError, .overlap(1, 3))
        }
        let old = try ServerCA.create(
            record: CARecord(number: 4, ranges: [F.cidr("10.20.60.0/23")], retired: true), hostLabel: F.hostLabel,
            key: SoftwareSigningKey(), now: F.now)
        XCTAssertThrowsError(try CASet([one, old])) { XCTAssertEqual($0 as? CASetError, .retired(4)) }
    }
}
