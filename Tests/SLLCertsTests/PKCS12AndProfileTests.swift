// PKCS#12, the profiles and enrollment's output, checked by parsing them back: openssl for the PKCS#12, Foundation for
// the property lists, the device list for the entry. Ported from smgw's SMGCertsTests/PKCS12AndProfileTests.swift.

import Crypto
import Darwin
import Foundation
@testable import SLLCerts
import SLLCore
import X509
import XCTest

final class PKCS12AndProfileTests: XCTestCase {
    typealias F = CertFixtures

    /// `openssl pkcs12` on a PKCS#12, with the file on fd 3 and the password on fd 4: no temporary files.
    func openssl(_ p12: Data, password: String, _ args: [String]) throws -> (status: Int32, out: String, err: String) {
        var inputs = [Array(p12), Array((password + "\n").utf8)]
        let r = try SpawnedTool.run("/usr/bin/openssl", ["pkcs12", "-in", "/dev/fd/3", "-passin", "fd:4"] + args, inputs: &inputs)
        return (r.status, String(decoding: r.stdout, as: UTF8.self), String(decoding: r.stderr, as: UTF8.self))
    }

    func plist(_ data: Data) throws -> [String: Any] {
        try XCTUnwrap(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    }

    // MARK: PKCS#12

    func testThePKCS12HoldsOnlyTheDeviceKeyAndCertificateWithLegacyPBE() throws {
        let signer = try F.signer()
        let key = PKCS12Builder.deviceKey()
        let cert = try signer.issueDevice(name: "My iPad", publicKey: .init(key.publicKey), now: F.now)
        let password = PKCS12Password.random()
        let p12 = try PKCS12Builder.export(key: key, certificate: cert, friendlyName: cert.commonName, password: password)

        let info = try openssl(p12, password: password.text, ["-info", "-noout"])
        XCTAssertEqual(info.status, 0, info.err)
        XCTAssertTrue(info.err.contains("MAC verified OK"), info.err)
        XCTAssertTrue(info.err.contains("PKCS7 Encrypted data: pbeWithSHA1And3-KeyTripleDES-CBC"), info.err)
        XCTAssertTrue(info.err.contains("Shrouded Keybag: pbeWithSHA1And3-KeyTripleDES-CBC"), info.err)
        XCTAssertEqual(info.err.components(separatedBy: "Certificate bag").count - 1, 1, "one certificate: the device's")

        let issuers = try openssl(p12, password: password.text, ["-cacerts", "-nokeys"])
        XCTAssertEqual(issuers.status, 0)
        XCTAssertFalse(issuers.out.contains("BEGIN CERTIFICATE"), "never an issuer: Safari never offers such an identity")

        let leaf = try openssl(p12, password: password.text, ["-clcerts", "-nokeys"])
        XCTAssertTrue(leaf.out.contains("friendlyName: Example MacBook Pro, SLL device (My iPad)"), leaf.out)
        let pem = String(leaf.out[leaf.out.range(of: "-----BEGIN CERTIFICATE-----")!.lowerBound...])
        XCTAssertEqual(try Certificate(pemEncoded: pem), cert)

        let keyOut = try openssl(p12, password: password.text, ["-nocerts", "-nodes"])
        let keyPEM = String(keyOut.out[keyOut.out.range(of: "-----BEGIN PRIVATE KEY-----")!.lowerBound...])
        XCTAssertEqual(try P256.Signing.PrivateKey(pemRepresentation: keyPEM).rawRepresentation, key.rawRepresentation)

        XCTAssertNotEqual(try openssl(p12, password: "not the password", ["-info", "-noout"]).status, 0)
    }

    func testAKeyWhoseScalarStartsWithZeroIsNeverExported() throws {
        // LibreSSL would write its ECPrivateKey with a 31-byte OCTET STRING, and Security then finds no identity in
        // the PKCS#12. One key in 256.
        let signer = try F.signer()
        var key = P256.Signing.PrivateKey()
        while key.rawRepresentation.first != 0 { key = P256.Signing.PrivateKey() }
        let cert = try signer.issueDevice(name: "My iPad", publicKey: .init(key.publicKey), now: F.now)
        XCTAssertThrowsError(try PKCS12Builder.export(key: key, certificate: cert, friendlyName: "x", password: .random())) {
            XCTAssertEqual($0 as? PKCS12Error, .unencodableKey)
        }
        for _ in 0..<5000 { XCTAssertNotEqual(PKCS12Builder.deviceKey().rawRepresentation.first, 0) }
    }

    func testThePasswordStaysOutOfDescriptions() {
        let pw = PKCS12Password.random()
        XCTAssertEqual(pw.text.count, 32)
        XCTAssertEqual("\(pw)", "PKCS12Password(redacted)")
        XCTAssertNotEqual(PKCS12Password.random().text, pw.text)
    }

    func testAFriendlyNameCantSmuggleArguments() throws {
        let signer = try F.signer()
        let key = PKCS12Builder.deviceKey()
        let cert = try signer.issueDevice(name: "My iPad", publicKey: .init(key.publicKey), now: F.now)
        for bad in ["", "a\nb", "é", String(repeating: "x", count: 200)] {
            XCTAssertThrowsError(try PKCS12Builder.export(key: key, certificate: cert, friendlyName: bad, password: .random())) {
                XCTAssertEqual($0 as? PKCS12Error, .badFriendlyName)
            }
        }
        // A name starting with "-" is a separate argv element after -name, so openssl takes it as the name.
        XCTAssertFalse(try PKCS12Builder.export(key: key, certificate: cert, friendlyName: "-passout pass:x", password: .random()).isEmpty)
    }

    func testTheSpawnHelperReportsFailuresAndTimeouts() throws {
        var none: [[UInt8]] = []
        XCTAssertNotEqual(try SpawnedTool.run("/usr/bin/false", [], inputs: &none).status, 0)
        XCTAssertThrowsError(try SpawnedTool.run("/nonexistent/tool", [], inputs: &none))
        XCTAssertThrowsError(try SpawnedTool.run("/bin/sleep", ["5"], inputs: &none, timeout: 0.3)) {
            XCTAssertEqual($0 as? SpawnedTool.Failure, .timedOut)
        }
        var secret = [Array("secret".utf8)]
        let echoed = try SpawnedTool.run("/bin/cat", ["/dev/fd/3"], inputs: &secret)
        XCTAssertEqual(String(decoding: echoed.stdout, as: UTF8.self), "secret")
        XCTAssertEqual(secret[0], [0, 0, 0, 0, 0, 0], "the input buffer is wiped once written")
        // The child sees only 0, 1, 2 and its inputs: nothing else of this process leaks into it.
        func childFDs(_ inputs: [[UInt8]]) throws -> Set<Substring> {
            var inputs = inputs
            return Set(String(decoding: try SpawnedTool.run("/bin/ls", ["/dev/fd"], inputs: &inputs).stdout, as: UTF8.self).split(separator: "\n"))
        }
        let baseline = try childFDs([])
        XCTAssertTrue(baseline.isSuperset(of: ["0", "1", "2"]))
        let withTwo = try childFDs([[1], [2]])
        XCTAssertEqual(withTwo.count, baseline.count + 2, "exactly the two inputs more: \(baseline) then \(withTwo)")
    }

    // MARK: Profiles

    func testACAProfileIsThatCAAlone() throws {
        let ca = try F.ca(2, [F.subnetA, F.subnetB])
        let data = try Profiles.caProfile(ca: ca, hostID: F.hostID)
        XCTAssertTrue(String(decoding: data, as: UTF8.self).hasPrefix("<?xml"))
        let p = try plist(data)
        XCTAssertEqual(p["PayloadType"] as? String, "Configuration")
        XCTAssertEqual(p["PayloadIdentifier"] as? String, "local.secure-local-loophole.example-macbook-pro.ca.2")
        XCTAssertEqual(p["PayloadDisplayName"] as? String, "Example MacBook Pro, SLL CA 2")
        XCTAssertEqual(p["PayloadRemovalDisallowed"] as? Bool, false)
        let description = try XCTUnwrap(p["PayloadDescription"] as? String)
        XCTAssertTrue(description.contains("at the addresses 10.20.30.0/23, 10.20.40.0/23, and for no host name"), description)
        XCTAssertTrue(description.contains(ca.fingerprint.grouped), "the fingerprint to compare")
        let content = try XCTUnwrap(p["PayloadContent"] as? [[String: Any]])
        XCTAssertEqual(content.count, 1)
        XCTAssertEqual(content[0]["PayloadType"] as? String, "com.apple.security.root")
        XCTAssertEqual(content[0]["PayloadContent"] as? Data, Data(ca.der))
        XCTAssertNotEqual(p["PayloadUUID"] as? String, content[0]["PayloadUUID"] as? String)
    }

    /// Two CAs' profiles sit side by side on a device (spike B6): their identifiers differ. One CA's is stable.
    func testEachCAHasItsOwnStableProfile() throws {
        let one = try F.ca(1, [F.subnetA])
        let two = try F.ca(2, [F.subnetC])
        XCTAssertEqual(try Profiles.caProfile(ca: one, hostID: F.hostID), try Profiles.caProfile(ca: one, hostID: F.hostID))
        let ids = try [one, two].map { try plist(try Profiles.caProfile(ca: $0, hostID: F.hostID))["PayloadIdentifier"] as? String }
        XCTAssertEqual(Set(ids).count, 2)
        let uuid = { (ca: ServerCA) in try self.plist(try Profiles.caProfile(ca: ca, hostID: F.hostID))["PayloadUUID"] as? String }
        XCTAssertNotEqual(try uuid(one), try uuid(try F.ca(1, [F.subnetA])), "a new CA of the same number is a new profile")
        XCTAssertThrowsError(try Profiles.caProfile(ca: one, hostID: "my.mac")) {
            XCTAssertEqual($0 as? ProfileError, .badHostID("my.mac"))
        }
    }

    func testUUIDv5MatchesRFC9562() {
        // Python: str(uuid.uuid5(uuid.NAMESPACE_URL,
        //   "urn:secure-local-loophole:local.secure-local-loophole.example-macbook-pro.ca.1:00")).upper()
        XCTAssertEqual(Profiles.uuid5("local.secure-local-loophole.example-macbook-pro.ca.1:00"), "6C33616F-09CC-546F-B199-AF1459911DBF")
    }

    // MARK: Enrollment's output

    func testADeviceIdentityIsTheProfileAndAnEntryForTheList() throws {
        let signer = try F.signer()
        let identity = try signer.issueDeviceIdentity(name: " My iPad ", hostID: F.hostID, now: F.now)
        XCTAssertEqual(identity.name, "My iPad")
        XCTAssertEqual(identity.certificate.issuer, signer.certificate.subject)
        XCTAssertFalse("\(identity)".contains("Password"))
        XCTAssertTrue("\(identity.profile)".hasSuffix("redacted)"))

        let p = try plist(identity.profile.data)
        XCTAssertEqual(p["PayloadIdentifier"] as? String, "local.secure-local-loophole.example-macbook-pro.device.\(identity.deviceID)")
        XCTAssertEqual(p["PayloadDisplayName"] as? String, "Example MacBook Pro, SLL device (My iPad)")
        let payload = try XCTUnwrap((p["PayloadContent"] as? [[String: Any]])?.first)
        XCTAssertEqual(payload["PayloadType"] as? String, "com.apple.security.pkcs12")
        let password = try XCTUnwrap(payload["Password"] as? String)
        let p12 = try XCTUnwrap(payload["PayloadContent"] as? Data)
        let leaf = try openssl(p12, password: password, ["-clcerts", "-nokeys"])
        XCTAssertEqual(leaf.status, 0, "the embedded Password opens the embedded PKCS#12")
        XCTAssertEqual(try openssl(p12, password: password, ["-cacerts", "-nokeys"]).out.contains("BEGIN CERTIFICATE"), false)

        // Its entry puts the certificate on the list, and nothing else does.
        let entry = identity.entry(model: "iPad", enrolled: F.now.addingTimeInterval(30))
        XCTAssertEqual(entry.sha256, try identity.certificate.sha256())
        XCTAssertEqual(entry.serial, identity.certificate.serialHex)
        XCTAssertEqual(entry.notAfter, identity.certificate.notValidAfter)
        var list = DeviceList()
        try list.add(entry)
        XCTAssertEqual(list.lookup(identity.fingerprint, at: F.now.addingTimeInterval(60)), .allowed(entry))
        XCTAssertThrowsError(try signer.issueDeviceIdentity(name: "!!", hostID: F.hostID))
    }
}
