// The spikes' throwaway material, made once by `sll-spike make` and read by `serve`. Everything lives in one folder
// (default /tmp/sll-spikes, mode 0700, files 0600), so `sll-spike clean` or `rm -rf` removes it all. Keys are
// software P-256 keys: no Secure Enclave, no keychain.
//
//   the main CA      names every subnet the Mac is on now, as trusting Wi-Fi and Ethernet in one step would make
//                    it; with only one subnet it also names 198.51.100.0/24 (a documentation range), so a CA with
//                    two ranges is tested even then. Its leaf names all the Mac's addresses; its bad leaves add a
//                    name it must refuse
//   split CAs        one per subnet, only when there are two or more: the case of a subnet trusted later, which gets
//                    a CA of its own, so a device holds two CA profiles
//   device signing   the device certificate's issuer; never installed on a device
//   device identity  one, installable on the iPad and the iPhone alike

import Crypto
import Foundation
import X509

public struct SpikeMaterial: Sendable {
    public static let label = "SLL spike"
    public static let identifierPrefix = "local.sll-spike"
    public static let defaultFolder = URL(fileURLWithPath: "/tmp/sll-spikes")
    /// TEST-NET-2: never routed, so naming it gives a one-subnet Mac a two-range CA at no risk.
    public static let documentationRange = try! IPv4CIDR("198.51.100.0/24")

    /// What a server CA must refuse to vouch for, each added to the main CA's real leaf (same addresses, same key), so
    /// the address in the URL still matches and only the extra name can make the device refuse it.
    public enum BadName: String, CaseIterable, Codable, Sendable {
        case publicName = "public-name"
        case localName = "local-name"
        case outsideAddress = "outside-address"

        /// The port `serve` presents this leaf on.
        public var port: Int {
            switch self {
            case .publicName: return 47291
            case .localName: return 47292
            case .outsideAddress: return 47293
            }
        }

        public func what(localHostName: String) -> String {
            switch self {
            case .publicName: return "also names www.example.com"
            case .localName: return "also names \(localHostName).local"
            case .outsideAddress: return "also names 192.0.2.10, outside every range of the CA"
            }
        }
    }

    public struct Manifest: Codable, Sendable {
        public var created: Date
        public var localHostName: String
        public var deviceName: String
        public var plainIssuer: Bool
        public var interfaces: [MacInterface]
        /// The main CA's ranges: the interfaces' subnets, then the documentation range if there was only one.
        public var mainRanges: [IPv4CIDR]
        /// The split CAs' subnets, one each; empty with one subnet.
        public var splitSubnets: [IPv4CIDR]
    }

    public struct ServerCA: Sendable {
        /// `main`, or `split-<subnet slug>`: its files' and profile's name.
        public var id: String
        public var ranges: [IPv4CIDR]
        public var certificate: Certificate
        public var key: P256.Signing.PrivateKey
        /// Names every address in `manifest.interfaces` that's in `ranges`.
        public var leaf: Certificate
        public var leafKey: P256.Signing.PrivateKey
        /// The main CA's only.
        public var badLeaves: [BadName: Certificate]
        public var profile: Data

        public func covers(_ address: IPv4Address) -> Bool { ranges.contains { $0.contains(address) } }
        public var rangesText: String { ranges.map(\.description).joined(separator: " and ") }
    }

    public var folder: URL
    public var manifest: Manifest
    public var main: ServerCA
    public var split: [ServerCA]
    public var deviceSigning: Certificate
    public var deviceSigningKey: P256.Signing.PrivateKey
    public var device: Certificate
    public var deviceKey: P256.Signing.PrivateKey
    public var identityProfile: Data

    public var cas: [ServerCA] { [main] + split }
    /// The split CA for `address`'s subnet, if there are split CAs.
    public func splitCA(for address: IPv4Address) -> ServerCA? { split.first { $0.covers(address) } }

    // MARK: Making

    public static func make(
        in folder: URL, interfaces: [MacInterface], deviceName: String, plainIssuer: Bool, now: Date = Date()
    ) throws -> SpikeMaterial {
        precondition(!interfaces.isEmpty)
        let localHostName = MacInterfaces.localHostName()
        var subnets: [IPv4CIDR] = []
        for i in interfaces where !subnets.contains(i.subnet) { subnets.append(i.subnet) }
        let mainRanges = subnets.count > 1 || subnets.contains(where: { $0.contains(documentationRange) || documentationRange.contains($0) })
            ? subnets : subnets + [documentationRange]
        let splitSubnets = subnets.count > 1 ? subnets : []

        func makeCA(id: String, ranges: [IPv4CIDR], commonName: String, withBadLeaves: Bool) throws -> ServerCA {
            let key = P256.Signing.PrivateKey()
            let cert = try Templates.serverCA(
                subnets: ranges, commonName: commonName, organization: label, key: .init(key), now: now)
            let issuer = Templates.Issuer(certificate: cert, privateKey: .init(key))
            let addresses = interfaces.filter { i in ranges.contains { $0.contains(i.address) } }.map(\.address)
            let leafKey = P256.Signing.PrivateKey()
            let leaf = try Templates.serverLeaf(
                label: label, publicKey: .init(leafKey.publicKey), ipv4: addresses, issuer: issuer, now: now)
            var bad: [BadName: Certificate] = [:]
            if withBadLeaves {
                for kind in BadName.allCases {
                    var ipv4 = addresses
                    var dns: [String] = []
                    switch kind {
                    case .publicName: dns = ["www.example.com"]
                    case .localName: dns = ["\(localHostName).local"]
                    case .outsideAddress: ipv4.append(try IPv4Address("192.0.2.10"))
                    }
                    bad[kind] = try Templates.serverLeaf(
                        label: label, publicKey: .init(leafKey.publicKey), ipv4: ipv4, dns: dns, issuer: issuer, now: now)
                }
            }
            let profile = try Profiles.caProfile(
                ca: cert, id: id, ranges: ranges, identifierPrefix: identifierPrefix, label: label)
            return ServerCA(
                id: id, ranges: ranges, certificate: cert, key: key, leaf: leaf, leafKey: leafKey, badLeaves: bad,
                profile: profile)
        }

        let main = try makeCA(
            id: "main", ranges: mainRanges, commonName: "\(label) CA for \(mainRanges.count) ranges", withBadLeaves: true)
        let split = try splitSubnets.map {
            try makeCA(id: "split-\($0.slug)", ranges: [$0], commonName: "\(label) CA for \($0) only", withBadLeaves: false)
        }

        let signingKey = P256.Signing.PrivateKey()
        let signing = try Templates.deviceSigning(label: label, key: .init(signingKey), plain: plainIssuer, now: now)
        let deviceKey = PKCS12.deviceKey()
        let device = try Templates.deviceLeaf(
            label: label, deviceName: deviceName, publicKey: .init(deviceKey.publicKey),
            issuer: .init(certificate: signing, privateKey: .init(signingKey)), now: now)
        let password = PKCS12.randomPassword()
        let p12 = try PKCS12.export(key: deviceKey, certificate: device, friendlyName: device.commonName, password: password)
        let identity = try Profiles.identityProfile(
            pkcs12: p12, password: password, deviceName: deviceName, identifierPrefix: identifierPrefix, label: label)

        let material = SpikeMaterial(
            folder: folder,
            manifest: Manifest(
                created: now, localHostName: localHostName, deviceName: deviceName, plainIssuer: plainIssuer,
                interfaces: interfaces, mainRanges: mainRanges, splitSubnets: splitSubnets),
            main: main, split: split, deviceSigning: signing, deviceSigningKey: signingKey, device: device,
            deviceKey: deviceKey, identityProfile: identity)
        try material.write()
        return material
    }

    // MARK: Files

    func write() throws {
        let fm = FileManager.default
        try fm.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
        func put(_ name: String, _ data: Data) throws {
            let url = folder.appendingPathComponent(name)
            try data.write(to: url, options: .atomic)
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
        func put(_ name: String, _ text: String) throws { try put(name, Data(text.utf8)) }
        for ca in cas {
            try put("ca-\(ca.id).pem", try ca.certificate.pem())
            try put("ca-\(ca.id).key.pem", ca.key.pemRepresentation)
            try put("ca-\(ca.id).mobileconfig", ca.profile)
            try put("server-\(ca.id).pem", try ca.leaf.pem())
            try put("server-\(ca.id).key.pem", ca.leafKey.pemRepresentation)
            for (kind, cert) in ca.badLeaves { try put("bad-\(ca.id)-\(kind.rawValue).pem", try cert.pem()) }
        }
        try put("device-signing.pem", try deviceSigning.pem())
        try put("device-signing.key.pem", deviceSigningKey.pemRepresentation)
        try put("device.pem", try device.pem())
        try put("device.key.pem", deviceKey.pemRepresentation)
        try put("device.mobileconfig", identityProfile)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        try put("manifest.json", try encoder.encode(manifest))
    }

    public static func load(from folder: URL) throws -> SpikeMaterial {
        func data(_ name: String) throws -> Data { try Data(contentsOf: folder.appendingPathComponent(name)) }
        func text(_ name: String) throws -> String { String(decoding: try data(name), as: UTF8.self) }
        func cert(_ name: String) throws -> Certificate { try Certificate(pemEncoded: try text(name)) }
        func key(_ name: String) throws -> P256.Signing.PrivateKey { try P256.Signing.PrivateKey(pemRepresentation: try text(name)) }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let manifest = try decoder.decode(Manifest.self, from: try data("manifest.json"))
        func ca(_ id: String, _ ranges: [IPv4CIDR], bad: Bool) throws -> ServerCA {
            var leaves: [BadName: Certificate] = [:]
            if bad { for kind in BadName.allCases { leaves[kind] = try cert("bad-\(id)-\(kind.rawValue).pem") } }
            return ServerCA(
                id: id, ranges: ranges, certificate: try cert("ca-\(id).pem"), key: try key("ca-\(id).key.pem"),
                leaf: try cert("server-\(id).pem"), leafKey: try key("server-\(id).key.pem"), badLeaves: leaves,
                profile: try data("ca-\(id).mobileconfig"))
        }
        return SpikeMaterial(
            folder: folder, manifest: manifest, main: try ca("main", manifest.mainRanges, bad: true),
            split: try manifest.splitSubnets.map { try ca("split-\($0.slug)", [$0], bad: false) },
            deviceSigning: try cert("device-signing.pem"), deviceSigningKey: try key("device-signing.key.pem"),
            device: try cert("device.pem"), deviceKey: try key("device.key.pem"),
            identityProfile: try data("device.mobileconfig"))
    }
}
