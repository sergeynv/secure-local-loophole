// What the Mac's trust evaluation (`security verify-cert`, the engine iOS shares) says about the product's
// certificates on the design's sample subnets: `sll-spike verify`'s 19 cases, run on the templates SLLCerts makes (the
// server CAs with their EKU lock, which mustn't change what they vouch for), and one for that lock. Each
// root is passed with -r for that one evaluation, with no keychain search list and no network; only public certificates
// are written, to a temporary folder removed afterwards. BoringSSL can't evaluate iPAddress constraints at all (see
// CANameListTests), so this is where the CA's ranges are checked.

import Crypto
import Foundation
@testable import SLLCerts
import SLLCore
import SwiftASN1
import X509
import XCTest

final class VerifyMatrixTests: XCTestCase {
    typealias F = CertFixtures

    struct Case {
        var name: String
        var anchor: String
        var leaf: String
        var client: Bool
        var host: String?
        var shouldPass: Bool
        var why: String
    }

    var folder: URL!

    override func setUpWithError() throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/security") else {
            throw XCTSkip("/usr/bin/security isn't available")
        }
        folder = F.folder()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }

    override func tearDownWithError() throws {
        if let folder { try? FileManager.default.removeItem(at: folder) }
    }

    /// The device-signing issuer without its locks: the control that shows the locks are what refuses a server leaf.
    func plainIssuer(_ key: P256.Signing.PrivateKey) throws -> Certificate {
        let name = try DistinguishedName {
            CommonName("Example MacBook Pro, SLL device signing (no locks)")
            OrganizationName(Templates.organization)
        }
        return try Certificate(
            version: .v3, serialNumber: Templates.randomSerial(), publicKey: .init(key.publicKey),
            notValidBefore: Date().addingTimeInterval(-300), notValidAfter: Date().addingTimeInterval(30 * 86400),
            issuer: name, subject: name, signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
                Critical(KeyUsage(keyCertSign: true))
                SubjectKeyIdentifier(hash: .init(key.publicKey))
            },
            issuerPrivateKey: .init(key))
    }

    func prepare() throws -> [Case] {
        func put(_ name: String, _ cert: Certificate) throws {
            try Data(try cert.pem().utf8).write(to: folder.appendingPathComponent(name), options: .atomic)
        }
        let now = Date()
        // A: Wi-Fi's subnet, B: Ethernet's, trusted in one step; C: trusted later, its own CA.
        let ab = try F.ca(1, [F.subnetA, F.subnetB], now: now)
        let c = try F.ca(2, [F.subnetC], now: now)
        let signer = try F.signer(now: now)
        let plainKey = P256.Signing.PrivateKey()
        let plain = Templates.Issuer(certificate: try plainIssuer(plainKey), privateKey: .init(plainKey))
        let leafKey = Certificate.PublicKey(P256.Signing.PrivateKey().publicKey)
        func server(_ issuer: Templates.Issuer, ipv4: [IPv4Address] = [], ipv6: [[UInt8]] = [], dns: [String] = []) throws -> Certificate {
            try Templates.serverLeaf(hostLabel: F.hostLabel, publicKey: leafKey, ipv4: ipv4, ipv6: ipv6, dns: dns, issuer: issuer, now: now)
        }
        let outside = F.ip("192.0.2.10")
        // 2001:db8::15, a documentation address.
        let ipv6: [UInt8] = [0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [0x15]
        let local = "\(F.hostID).local"
        try put("ca-ab.pem", ab.certificate)
        try put("ca-c.pem", c.certificate)
        try put("device-signing.pem", signer.certificate)
        try put("device-signing-plain.pem", plain.certificate)
        try put("ab-a.pem", try server(ab.issuer, ipv4: [F.hostA]))
        try put("ab-b.pem", try server(ab.issuer, ipv4: [F.hostB]))
        try put("ab-both.pem", try ServerCertificates.issue(ca: ab, addresses: [F.hostA, F.hostB], now: now).certificate)
        try put("ab-outside.pem", try server(ab.issuer, ipv4: [outside]))
        try put("ab-c.pem", try server(ab.issuer, ipv4: [F.hostC]))
        try put("ab-public.pem", try server(ab.issuer, dns: ["www.example.com"]))
        try put("ab-local.pem", try server(ab.issuer, dns: [local]))
        try put("ab-ipv6.pem", try server(ab.issuer, ipv6: [ipv6]))
        try put("ab-invalid.pem", try server(ab.issuer, dns: ["mac.sll.invalid"]))
        try put("ab-both-public.pem", try server(ab.issuer, ipv4: [F.hostA, F.hostB], dns: ["www.example.com"]))
        try put("ab-both-local.pem", try server(ab.issuer, ipv4: [F.hostA, F.hostB], dns: [local]))
        try put("ab-both-outside.pem", try server(ab.issuer, ipv4: [F.hostA, F.hostB, outside]))
        try put("c-c.pem", try server(c.issuer, ipv4: [F.hostC]))
        try put("c-a.pem", try server(c.issuer, ipv4: [F.hostA]))
        try put("signed-server.pem", try server(signer.issuer, ipv4: [F.hostA]))
        try put("plain-signed-server.pem", try server(plain, ipv4: [F.hostA]))
        let deviceKey = Certificate.PublicKey(P256.Signing.PrivateKey().publicKey)
        try put("device.pem", try signer.issueDevice(name: "My iPad", publicKey: deviceKey, now: now))
        try put("plain-device.pem", try Templates.deviceLeaf(
            hostLabel: F.hostLabel, deviceName: "My iPad", publicKey: deviceKey, issuer: plain, now: now))
        try put("ab-client.pem", try Templates.deviceLeaf(
            hostLabel: F.hostLabel, deviceName: "My iPad", publicKey: deviceKey, issuer: ab.issuer, now: now))

        let A = "\(F.subnetA)", B = "\(F.subnetB)", C = "\(F.subnetC)"
        func server(_ name: String, _ anchor: String, _ leaf: String, _ host: String, _ pass: Bool, _ why: String) -> Case {
            Case(name: name, anchor: anchor, leaf: leaf, client: false, host: host, shouldPass: pass, why: why)
        }
        return [
            server("A+B: the Mac's Wi-Fi address", "ca-ab.pem", "ab-a.pem", "\(F.hostA)", true, "in the first range, \(A)"),
            server("A+B: the Mac's Ethernet address", "ca-ab.pem", "ab-b.pem", "\(F.hostB)", true, "in the second range, \(B)"),
            server("A+B: one leaf naming both, as each listener presents it", "ca-ab.pem", "ab-both.pem", "\(F.hostB)", true, "the design's one server certificate"),
            server("A+B: an address outside both ranges", "ca-ab.pem", "ab-outside.pem", "\(outside)", false, "addresses: only \(A) and \(B)"),
            server("A+B: a private address in neither range", "ca-ab.pem", "ab-c.pem", "\(F.hostC)", false, "\(C) is another CA's business"),
            server("A+B: a public host name", "ca-ab.pem", "ab-public.pem", "www.example.com", false, "DNS names: only sll.invalid"),
            server("A+B: a .local name", "ca-ab.pem", "ab-local.pem", local, false, "DNS names: only sll.invalid"),
            server("A+B: an IPv6 address", "ca-ab.pem", "ab-ipv6.pem", "2001:db8::15", false, "all IPv6 excluded"),
            server("A+B: a name under sll.invalid", "ca-ab.pem", "ab-invalid.pem", "mac.sll.invalid", true, "control: the one permitted DNS name"),
            server("A+B: both addresses plus a public name", "ca-ab.pem", "ab-both-public.pem", "\(F.hostA)", false, "every name must fit"),
            server("A+B: both addresses plus a .local name", "ca-ab.pem", "ab-both-local.pem", "\(F.hostA)", false, "every name must fit"),
            server("A+B: both addresses plus an outside one", "ca-ab.pem", "ab-both-outside.pem", "\(F.hostA)", false, "every name must fit"),
            server("C, trusted later: its own address", "ca-c.pem", "c-c.pem", "\(F.hostC)", true, "a subnet outside every CA gets a CA of its own"),
            server("C: an address in A", "ca-c.pem", "c-a.pem", "\(F.hostA)", false, "the later CA can't vouch for the first CA's subnets"),
            server("device-signing key: a server leaf, its issuer trusted", "device-signing.pem", "signed-server.pem", "\(F.hostA)", false, "its EKU and name constraints, even if someone trusts it"),
            server("the same from an issuer without those locks", "device-signing-plain.pem", "plain-signed-server.pem", "\(F.hostA)", true, "control: the locks are what refuses the line above"),
            server("a device certificate as a server's", "device-signing.pem", "device.pem", "\(F.hostA)", false, "EKU clientAuth, no names"),
            Case(name: "a device certificate as a client's", anchor: "device-signing.pem", leaf: "device.pem", client: true, host: nil, shouldPass: true, why: "what it's for, locks and all"),
            Case(name: "the same from the issuer without locks", anchor: "device-signing-plain.pem", leaf: "plain-device.pem", client: true, host: nil, shouldPass: true, why: "control"),
            // The server CA's EKU lock doesn't hold here: the Mac's trust evaluation doesn't check an anchor's EKU, for
            // either policy (the device signer's clientAuth neither: its name constraints are what refuse a server leaf
            // above). It holds where a verifier checks EKUs along the chain: CANameListTests shows BoringSSL's.
            Case(name: "a server CA's key: a client certificate, its CA trusted", anchor: "ca-ab.pem", leaf: "ab-client.pem", client: true, host: nil, shouldPass: true, why: "macOS doesn't check an anchor's EKU: no SLL port trusts a server CA for clients"),
        ]
    }

    /// Whether `security verify-cert` trusts the case's leaf under its anchor alone, and what it said.
    func verify(_ c: Case) throws -> (Bool, String) {
        var arguments = ["verify-cert", "-L", "-N", "-p", "ssl", "-c", folder.appendingPathComponent(c.leaf).path,
                         "-r", folder.appendingPathComponent(c.anchor).path]
        if c.client { arguments.append("-C") }
        if let host = c.host { arguments += ["-n", host] }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        return (process.terminationStatus == 0, output)
    }

    func testThe20CasesAreAsTheDesignExpects() throws {
        let cases = try prepare()
        XCTAssertEqual(cases.count, 20)
        var asExpected = 0
        for c in cases {
            let (passed, output) = try verify(c)
            XCTAssertEqual(passed, c.shouldPass, "\(c.name) (\(c.why)): \(output)")
            if passed == c.shouldPass { asExpected += 1 }
        }
        XCTAssertEqual(asExpected, 20)
    }
}
