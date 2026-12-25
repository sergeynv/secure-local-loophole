// The admin page's certificate dialog, as SLLCerts takes a certificate apart: every field of a server CA, the device
// signer, a server certificate and a device certificate as SLL makes them, the name constraints with their ranges as
// CIDR, the SANs' IPs as addresses, and an unknown and a malformed extension. Ported from smgw's
// SMGCertsTests/CertificateDetailsTests.swift.

import Crypto
import Foundation
@testable import SLLCerts
import SLLCore
import SwiftASN1
import X509
import XCTest

final class CertificateDetailsTests: XCTestCase {
    typealias F = CertFixtures
    let now = CertFixtures.now

    static let ecdsaSHA256 = CertificateDetails.Algorithm(oid: "1.2.840.10045.4.3.2", name: "ECDSA with SHA-256")
    static let ecKey = CertificateDetails.Algorithm(oid: "1.2.840.10045.2.1", name: "EC public key")
    static let p256 = CertificateDetails.Algorithm(oid: "1.2.840.10045.3.1.7", name: "P-256")

    func attribute(_ oid: String, _ short: String?, _ name: String, _ value: String) -> CertificateDetails.Attribute {
        CertificateDetails.Attribute(oid: oid, short: short, name: name, value: value)
    }

    func cn(_ value: String) -> [CertificateDetails.Attribute] { [attribute("2.5.4.3", "CN", "Common name", value)] }
    func o(_ value: String) -> [CertificateDetails.Attribute] { [attribute("2.5.4.10", "O", "Organization", value)] }
    func hex(_ bytes: some Sequence<UInt8>) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

    func ext(_ details: CertificateDetails, _ name: String) throws -> CertificateDetails.Extension {
        try XCTUnwrap(details.extensions.first { $0.name == name }, "no \(name) in \(details.extensions.map(\.name))")
    }

    /// The key's own SPKI and point, as CryptoKit writes them: an independent check of what was read from the DER.
    func assertKey(_ details: CertificateDetails, is key: P256.Signing.PublicKey, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(details.publicKey, CertificateDetails.PublicKey(
            algorithm: Self.ecKey, curve: Self.p256, keySize: 256, spkiSHA256: hex(SHA256.hash(data: key.derRepresentation)),
            bytes: hex(key.x963Representation)), file: file, line: line)
    }

    func assertCommon(_ details: CertificateDetails, _ cert: Certificate, file: StaticString = #filePath, line: UInt = #line) throws {
        let der = try cert.derBytes()
        XCTAssertEqual(details.version, 3, file: file, line: line)
        XCTAssertEqual(details.serial, cert.serialHex, file: file, line: line)
        XCTAssertEqual(details.serial.count, 32, "128-bit serials", file: file, line: line)
        XCTAssertEqual(details.signatureAlgorithm, Self.ecdsaSHA256, file: file, line: line)
        XCTAssertEqual(details.fingerprints.sha256, try cert.sha256().hex, file: file, line: line)
        XCTAssertEqual(details.fingerprints.sha1, hex(Insecure.SHA1.hash(data: der)), file: file, line: line)
        XCTAssertEqual(details.pem, try cert.pem(), file: file, line: line)
        XCTAssertEqual(try PEMDocument(pemString: details.pem).derBytes, der, file: file, line: line)
    }

    func testAServerCATakenApart() throws {
        let key = P256.Signing.PrivateKey()
        let ca = try F.ca(1, [F.subnetA, F.subnetB], key: key)
        let d = try CertificateDetails(der: ca.der, now: now)
        try assertCommon(d, ca.certificate)
        XCTAssertEqual(d.subject, [cn("Example MacBook Pro, SLL CA 1"), o("Secure Localhost Loophole")])
        XCTAssertEqual(d.issuer, d.subject, "self-signed")
        XCTAssertEqual(d.validity, CertificateDetails.Validity(
            notBefore: now.addingTimeInterval(-300), notAfter: now.addingTimeInterval(3650 * 86400), daysLeft: 3650, state: "valid"))
        assertKey(d, is: key.publicKey)
        let ski = hex(Insecure.SHA1.hash(data: key.publicKey.x963Representation))
        XCTAssertEqual(d.extensions, [
            .init(oid: "2.5.29.19", name: "Basic constraints", critical: true, value: .basicConstraints(ca: true, pathLength: 0)),
            .init(oid: "2.5.29.15", name: "Key usage", critical: true, value: .keyUsage(["Certificate Signing", "CRL Signing"])),
            .init(oid: "2.5.29.14", name: "Subject key identifier", critical: false, value: .subjectKeyIdentifier(ski)),
            .init(oid: "2.5.29.37", name: "Extended key usage", critical: false, value: .extendedKeyUsage([
                .init(oid: "1.3.6.1.5.5.7.3.1", name: "TLS server authentication"),
            ])),
            .init(oid: "2.5.29.30", name: "Name constraints", critical: true, value: .nameConstraints(
                permitted: [
                    .init(type: "dns", value: "sll.invalid"),
                    .init(type: "ip-range", value: "10.20.30.0/23"), .init(type: "ip-range", value: "10.20.40.0/23"),
                    .init(type: "email", value: "sll.invalid"), .init(type: "uri", value: "sll.invalid"),
                ],
                excluded: [.init(type: "ip-range", value: "::/0")])),
        ])
    }

    func testTheDeviceSignerTakenApart() throws {
        let signer = try F.signer()
        let d = try CertificateDetails(der: signer.der, now: now)
        try assertCommon(d, signer.certificate)
        XCTAssertEqual(d.commonName, "Example MacBook Pro, SLL device signing")
        XCTAssertEqual(try ext(d, "Extended key usage").value, .extendedKeyUsage([
            .init(oid: "1.3.6.1.5.5.7.3.2", name: "TLS client authentication"),
        ]))
        XCTAssertEqual(try ext(d, "Name constraints").value, .nameConstraints(
            permitted: [.init(type: "dns", value: "sll.invalid"), .init(type: "email", value: "sll.invalid"),
                        .init(type: "uri", value: "sll.invalid")],
            excluded: [.init(type: "ip-range", value: "0.0.0.0/0"), .init(type: "ip-range", value: "::/0")]))
        XCTAssertEqual(try ext(d, "Key usage").value, .keyUsage(["Certificate Signing"]))
    }

    func testAServerCertificateTakenApart() throws {
        let ca = try F.ca(1, [F.subnetA, F.subnetB])
        let server = try ServerCertificates.issue(ca: ca, addresses: [F.hostA, F.hostB], now: now)
        let d = try CertificateDetails(der: try server.certificate.derBytes(), now: now.addingTimeInterval(86400))
        try assertCommon(d, server.certificate)
        XCTAssertEqual(d.subject, [cn("Example MacBook Pro, SLL server"), o("Secure Localhost Loophole")])
        XCTAssertEqual(d.issuer, [cn("Example MacBook Pro, SLL CA 1"), o("Secure Localhost Loophole")])
        XCTAssertEqual(d.validity, CertificateDetails.Validity(
            notBefore: now.addingTimeInterval(-300), notAfter: now.addingTimeInterval(397 * 86400), daysLeft: 396, state: "valid"))
        assertKey(d, is: server.privateKey.publicKey)
        let rootSKI = hex(try XCTUnwrap(try ca.certificate.extensions.subjectKeyIdentifier).keyIdentifier)
        XCTAssertEqual(d.extensions, [
            .init(oid: "2.5.29.19", name: "Basic constraints", critical: true, value: .basicConstraints(ca: false, pathLength: nil)),
            .init(oid: "2.5.29.15", name: "Key usage", critical: true, value: .keyUsage(["Digital Signature"])),
            .init(oid: "2.5.29.37", name: "Extended key usage", critical: false, value: .extendedKeyUsage([
                .init(oid: "1.3.6.1.5.5.7.3.1", name: "TLS server authentication"),
            ])),
            .init(oid: "2.5.29.14", name: "Subject key identifier", critical: false, value: .subjectKeyIdentifier(
                hex(Insecure.SHA1.hash(data: server.privateKey.publicKey.x963Representation)))),
            .init(oid: "2.5.29.35", name: "Authority key identifier", critical: false, value: .authorityKeyIdentifier(
                keyIdentifier: rootSKI, issuer: nil, serial: nil)),
            .init(oid: "2.5.29.17", name: "Subject alternative name", critical: false, value: .subjectAlternativeNames([
                .init(type: "ip", value: "10.20.30.15"), .init(type: "ip", value: "10.20.40.15"),
            ])),
        ])
    }

    func testADeviceCertificateTakenApart() throws {
        let signer = try F.signer()
        let key = P256.Signing.PrivateKey()
        let cert = try signer.issueDevice(name: "My iPad", publicKey: .init(key.publicKey), now: now)
        let d = try CertificateDetails(der: try cert.derBytes(), now: now)
        try assertCommon(d, cert)
        XCTAssertEqual(d.subject, [cn("Example MacBook Pro, SLL device (My iPad)"), o("Secure Localhost Loophole")])
        XCTAssertEqual(d.issuer, [cn("Example MacBook Pro, SLL device signing"), o("Secure Localhost Loophole")])
        XCTAssertEqual(d.validity.daysLeft, 825)
        assertKey(d, is: key.publicKey)
        XCTAssertEqual(d.extensions.map(\.name), [
            "Basic constraints", "Key usage", "Extended key usage", "Subject key identifier", "Authority key identifier",
        ], "no subject alternative name")
        XCTAssertEqual(try ext(d, "Extended key usage").value, .extendedKeyUsage([
            .init(oid: "1.3.6.1.5.5.7.3.2", name: "TLS client authentication"),
        ]))
    }

    func testValidityIsReadAtTheTimeGiven() throws {
        let signer = try F.signer()
        let cert = try signer.issueDevice(name: "My iPad", publicKey: .init(P256.Signing.PrivateKey().publicKey), now: now)
        let der = try cert.derBytes()
        XCTAssertEqual(try CertificateDetails(der: der, now: now.addingTimeInterval(-3600)).validity.state, "not-yet-valid")
        let late = try CertificateDetails(der: der, now: cert.notValidAfter.addingTimeInterval(86400 * 2.5))
        XCTAssertEqual(late.validity.state, "expired")
        XCTAssertEqual(late.validity.daysLeft, -3)
        let lastDay = try CertificateDetails(der: der, now: cert.notValidAfter.addingTimeInterval(-3600))
        XCTAssertEqual(lastDay.validity.state, "valid")
        XCTAssertEqual(lastDay.validity.daysLeft, 0)
    }

    // MARK: What SLL never makes, shown all the same

    func testOtherNamesUnknownAndMalformedExtensions() throws {
        let caKey = P256.Signing.PrivateKey()
        let issuerName = try DistinguishedName {
            CommonName("Another CA")
            OrganizationalUnitName("Lab")
            CountryName("US")
        }
        let v6 = ASN1OctetString(contentBytes: ArraySlice([0xfd, 0x00, 0x0d, 0xb8, 0x20, 0x00] + Array(repeating: 0, count: 9) + [2]))
        let v6Range = ASN1OctetString(contentBytes: ArraySlice(
            [0xfd, 0x00, 0x0d, 0xb8, 0x30, 0x00] + Array(repeating: 0, count: 10) + Array(repeating: 0xff, count: 6)
                + Array(repeating: 0, count: 10)))
        let oddMask = ASN1OctetString(contentBytes: [10, 0, 0, 0, 255, 0, 255, 0])
        let cert = try Certificate(
            version: .v3, serialNumber: .init(bytes: [0x01, 0x02]), publicKey: .init(caKey.publicKey),
            notValidBefore: now, notValidAfter: now.addingTimeInterval(86400), issuer: issuerName, subject: issuerName,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                SubjectAlternativeNames([
                    .ipAddress(v6), .rfc822Name("sam@example.com"), .uniformResourceIdentifier("https://example.com/"),
                    .directoryName(try DistinguishedName { CommonName("Inner") }),
                ])
                Critical(NameConstraints(
                    permittedSubtrees: [.dnsName("example.com"), .ipAddress(v6Range)], excludedSubtrees: [.ipAddress(oddMask)]))
                Certificate.Extension(oid: [1, 2, 3, 4, 5], critical: false, value: [0x04, 0x02, 0xab, 0xcd])
                Certificate.Extension(oid: .X509ExtensionID.keyUsage, critical: true, value: [0xff])
            },
            issuerPrivateKey: .init(caKey))
        let d = try CertificateDetails(der: try cert.derBytes(), now: now)
        XCTAssertEqual(d.serial, "0102")
        XCTAssertEqual(d.subject, [
            cn("Another CA"), [attribute("2.5.4.11", "OU", "Organizational unit", "Lab")],
            [attribute("2.5.4.6", "C", "Country", "US")],
        ])
        XCTAssertEqual(try ext(d, "Subject alternative name").value, .subjectAlternativeNames([
            .init(type: "ip", value: "fd00:db8:2000::2"), .init(type: "email", value: "sam@example.com"),
            .init(type: "uri", value: "https://example.com/"), .init(type: "directory", value: "CN=Inner"),
        ]))
        XCTAssertEqual(try ext(d, "Name constraints").value, .nameConstraints(
            permitted: [.init(type: "dns", value: "example.com"), .init(type: "ip-range", value: "fd00:db8:3000::/48")],
            excluded: [.init(type: "ip-range", value: "10.0.0.0/255.0.255.0")]))
        XCTAssertEqual(try ext(d, "Unknown extension"), .init(
            oid: "1.2.3.4.5", name: "Unknown extension", critical: false, value: .unknown(hex: "0402abcd")))
        let ku = try ext(d, "Key usage")
        XCTAssertTrue(ku.critical)
        guard case .malformed(_, let bytes) = ku.value else { return XCTFail("\(ku.value)") }
        XCTAssertEqual(bytes, "ff")
    }

    func testBytesThatArentACertificateAreRefused() {
        XCTAssertThrowsError(try CertificateDetails(der: [0x30, 0x03, 0x02, 0x01, 0x00]))
        XCTAssertThrowsError(try CertificateDetails(der: []))
    }

    func testTheJSONNamesEachValuesKind() throws {
        let ca = try F.ca(1, [F.subnetA, F.subnetB])
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        encoder.dateEncodingStrategy = .iso8601
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(
            with: encoder.encode(try CertificateDetails(der: ca.der, now: now))) as? [String: Any])
        XCTAssertEqual(Set(json.keys), [
            "version", "serial", "signature_algorithm", "issuer", "subject", "common_name", "validity", "public_key",
            "extensions", "signature", "fingerprints", "pem",
        ])
        let extensions = try XCTUnwrap(json["extensions"] as? [[String: Any]])
        let values = extensions.compactMap { $0["value"] as? [String: Any] }
        XCTAssertEqual(values.map { $0["kind"] as? String },
                       ["basic-constraints", "key-usage", "key-identifier", "extended-key-usage", "name-constraints"])
        XCTAssertEqual(values[0]["path_length"] as? Int, 0)
        XCTAssertEqual(((values[4]["permitted"] as? [[String: String]])?[1])?["value"], "10.20.30.0/23")
        XCTAssertEqual((json["validity"] as? [String: Any])?["days_left"] as? Int, 3650)
    }
}
