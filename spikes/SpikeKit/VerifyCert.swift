// `sll-spike verify`: what the Mac's trust evaluation (`security verify-cert`, the same engine as iOS's) says about
// the design's certificates, on sample subnets. Mac only, no sockets, no keychain changes: each root is passed with
// -r for that one evaluation. The iPad's side of the same question is `serve`'s ports 47291 to 47293.

import Crypto
import Foundation
import X509

public enum VerifyCert {
    public struct Case {
        public var name: String
        public var anchor: String
        public var leaf: String
        public var client: Bool
        /// The name to verify for (`-n`), nil for none.
        public var host: String?
        public var shouldPass: Bool
        public var why: String
    }

    public struct Outcome {
        public var `case`: Case
        public var passed: Bool
        public var detail: String
        public var asExpected: Bool { passed == `case`.shouldPass }
    }

    public static let subnetA = try! IPv4CIDR("10.20.30.0/23")
    public static let subnetB = try! IPv4CIDR("10.20.40.0/23")
    public static let subnetC = try! IPv4CIDR("10.20.50.0/23")
    static let hostA = try! IPv4Address("10.20.30.15")
    static let hostB = try! IPv4Address("10.20.40.15")
    static let hostC = try! IPv4Address("10.20.50.15")
    static let outside = try! IPv4Address("192.0.2.10")
    /// 2001:db8::15, a documentation address.
    static let ipv6: [UInt8] = [0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [0x15]

    /// Writes the sample certificates into `folder` and returns the cases over them:
    ///   - the CA made by trusting Wi-Fi (A) and Ethernet (B) in one step, naming both subnets;
    ///   - the CA a subnet trusted later (C) gets, naming only its own;
    ///   - the device-signing issuer, with and without the locks that keep it useless for servers.
    public static func prepare(in folder: URL, localHostName: String) throws -> [Case] {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        func put(_ name: String, _ cert: Certificate) throws {
            try Data(try cert.pem().utf8).write(to: folder.appendingPathComponent(name), options: .atomic)
        }
        let label = SpikeMaterial.label
        let keyAB = P256.Signing.PrivateKey(), keyC = P256.Signing.PrivateKey()
        let caAB = try Templates.serverCA(subnets: [subnetA, subnetB], commonName: "\(label) CA A+B", organization: label, key: .init(keyAB))
        let caC = try Templates.serverCA(subnets: [subnetC], commonName: "\(label) CA C", organization: label, key: .init(keyC))
        let ab = Templates.Issuer(certificate: caAB, privateKey: .init(keyAB))
        let c = Templates.Issuer(certificate: caC, privateKey: .init(keyC))
        let signingKey = P256.Signing.PrivateKey(), plainKey = P256.Signing.PrivateKey()
        let signing = try Templates.deviceSigning(label: label, key: .init(signingKey), plain: false)
        let plain = try Templates.deviceSigning(label: label + " plain", key: .init(plainKey), plain: true)
        let s = Templates.Issuer(certificate: signing, privateKey: .init(signingKey))
        let p = Templates.Issuer(certificate: plain, privateKey: .init(plainKey))
        let leafKey = P256.Signing.PrivateKey().publicKey
        func server(_ issuer: Templates.Issuer, ipv4: [IPv4Address] = [], ipv6: [[UInt8]] = [], dns: [String] = []) throws -> Certificate {
            try Templates.serverLeaf(label: label, publicKey: .init(leafKey), ipv4: ipv4, ipv6: ipv6, dns: dns, issuer: issuer)
        }
        let local = "\(localHostName).local"
        try put("ca-ab.pem", caAB)
        try put("ca-c.pem", caC)
        try put("device-signing.pem", signing)
        try put("device-signing-plain.pem", plain)
        try put("ab-a.pem", try server(ab, ipv4: [hostA]))
        try put("ab-b.pem", try server(ab, ipv4: [hostB]))
        try put("ab-both.pem", try server(ab, ipv4: [hostA, hostB]))
        try put("ab-outside.pem", try server(ab, ipv4: [outside]))
        try put("ab-c.pem", try server(ab, ipv4: [hostC]))
        try put("ab-public.pem", try server(ab, dns: ["www.example.com"]))
        try put("ab-local.pem", try server(ab, dns: [local]))
        try put("ab-ipv6.pem", try server(ab, ipv6: [ipv6]))
        try put("ab-invalid.pem", try server(ab, dns: ["mac.sll.invalid"]))
        try put("ab-both-public.pem", try server(ab, ipv4: [hostA, hostB], dns: ["www.example.com"]))
        try put("ab-both-local.pem", try server(ab, ipv4: [hostA, hostB], dns: [local]))
        try put("ab-both-outside.pem", try server(ab, ipv4: [hostA, hostB, outside]))
        try put("c-c.pem", try server(c, ipv4: [hostC]))
        try put("c-a.pem", try server(c, ipv4: [hostA]))
        try put("signed-server.pem", try server(s, ipv4: [hostA]))
        try put("plain-signed-server.pem", try server(p, ipv4: [hostA]))
        let deviceKey = P256.Signing.PrivateKey()
        try put("device.pem", try Templates.deviceLeaf(label: label, deviceName: "My iPad", publicKey: .init(deviceKey.publicKey), issuer: s))
        try put("plain-device.pem", try Templates.deviceLeaf(label: label, deviceName: "My iPad", publicKey: .init(deviceKey.publicKey), issuer: p))

        let A = "\(subnetA)", B = "\(subnetB)", C = "\(subnetC)"
        func server(_ name: String, _ anchor: String, _ leaf: String, _ host: String, _ pass: Bool, _ why: String) -> Case {
            Case(name: name, anchor: anchor, leaf: leaf, client: false, host: host, shouldPass: pass, why: why)
        }
        return [
            server("A+B: the Mac's Wi-Fi address", "ca-ab.pem", "ab-a.pem", "\(hostA)", true, "in the first range, \(A)"),
            server("A+B: the Mac's Ethernet address", "ca-ab.pem", "ab-b.pem", "\(hostB)", true, "in the second range, \(B)"),
            server("A+B: one leaf naming both, as each listener presents it", "ca-ab.pem", "ab-both.pem", "\(hostB)", true, "the design's one server certificate"),
            server("A+B: an address outside both ranges", "ca-ab.pem", "ab-outside.pem", "\(outside)", false, "addresses: only \(A) and \(B)"),
            server("A+B: a private address in neither range", "ca-ab.pem", "ab-c.pem", "\(hostC)", false, "\(C) is another CA's business"),
            server("A+B: a public host name", "ca-ab.pem", "ab-public.pem", "www.example.com", false, "DNS names: only sll.invalid"),
            server("A+B: a .local name", "ca-ab.pem", "ab-local.pem", local, false, "DNS names: only sll.invalid"),
            server("A+B: an IPv6 address", "ca-ab.pem", "ab-ipv6.pem", "2001:db8::15", false, "all IPv6 excluded"),
            server("A+B: a name under sll.invalid", "ca-ab.pem", "ab-invalid.pem", "mac.sll.invalid", true, "control: the one permitted DNS name, so the constraint is what refuses the two names above"),
            server("A+B: both addresses plus a public name", "ca-ab.pem", "ab-both-public.pem", "\(hostA)", false, "every name must fit: serve's port 47291"),
            server("A+B: both addresses plus a .local name", "ca-ab.pem", "ab-both-local.pem", "\(hostA)", false, "serve's port 47292"),
            server("A+B: both addresses plus an outside one", "ca-ab.pem", "ab-both-outside.pem", "\(hostA)", false, "serve's port 47293"),
            server("C, trusted later: its own address", "ca-c.pem", "c-c.pem", "\(hostC)", true, "a subnet outside every CA gets a CA of its own"),
            server("C: an address in A", "ca-c.pem", "c-a.pem", "\(hostA)", false, "the later CA can't vouch for the first CA's subnets"),
            server("device-signing key: a server leaf, its issuer trusted", "device-signing.pem", "signed-server.pem", "\(hostA)", false, "its EKU and name constraints, even if someone trusts it"),
            server("the same from an issuer without those locks", "device-signing-plain.pem", "plain-signed-server.pem", "\(hostA)", true, "control: the locks are what refuses the line above"),
            server("a device certificate as a server's", "device-signing.pem", "device.pem", "\(hostA)", false, "EKU clientAuth, no names"),
            Case(name: "a device certificate as a client's", anchor: "device-signing.pem", leaf: "device.pem", client: true, host: nil, shouldPass: true, why: "what it's for, locks and all"),
            Case(name: "the same from the issuer without locks", anchor: "device-signing-plain.pem", leaf: "plain-device.pem", client: true, host: nil, shouldPass: true, why: "control"),
        ]
    }

    public static func run(_ cases: [Case], in folder: URL) -> [Outcome] {
        cases.map { c in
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
            do {
                try process.run()
            } catch {
                return Outcome(case: c, passed: false, detail: "couldn't run security: \(error)")
            }
            let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            process.waitUntilExit()
            let detail = output.split(separator: "\n").map(String.init).first { !$0.isEmpty && !$0.contains("successful") } ?? ""
            return Outcome(case: c, passed: process.terminationStatus == 0, detail: detail)
        }
    }
}
