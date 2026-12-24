// In-memory checks of what the spikes serve, so a device run fails only on the platform, not on the spike. No test
// binds a socket: TLS and HTTP run between EmbeddedChannels, bytes moved by hand (as smgw's SMGTLSTests do).

import Crypto
import Foundation
import NIOCore
import NIOEmbedded
import NIOSSL
import NIOTLS
import SwiftASN1
import X509
import XCTest

@testable import SpikeKit

final class SpikeKitTests: XCTestCase {
    static let wifi = MacInterface(
        bsdName: "en0", label: "Wi-Fi", address: try! IPv4Address("10.20.30.15"), subnet: try! IPv4CIDR("10.20.30.0/23"))
    static let ethernet = MacInterface(
        bsdName: "en8", label: "USB 10/100/1000 LAN", address: try! IPv4Address("10.20.40.15"),
        subnet: try! IPv4CIDR("10.20.40.0/23"))

    var folder: URL!
    var material: SpikeMaterial!

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("sll-spike-tests-\(UUID().uuidString)")
        material = try SpikeMaterial.make(
            in: folder, interfaces: [Self.wifi, Self.ethernet], deviceName: "My iPad", plainIssuer: false)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: folder)
    }

    // MARK: Certificates and profiles

    func testMainCANamesEverySubnetAndSplitCAsOneEach() throws {
        XCTAssertEqual(material.main.ranges, [Self.wifi.subnet, Self.ethernet.subnet])
        XCTAssertEqual(material.split.map(\.ranges), [[Self.wifi.subnet], [Self.ethernet.subnet]])
        for ca in material.cas {
            let ext = ca.certificate.extensions
            XCTAssertEqual(ext[oid: .X509ExtensionID.nameConstraints]?.critical, true)
            let nc = try XCTUnwrap(try ext.nameConstraints)
            XCTAssertEqual(Array(nc.permittedDNSDomains), ["sll.invalid"])
            XCTAssertEqual(Array(nc.permittedIPRanges), ca.ranges.map(Templates.ipRange))
            XCTAssertEqual(Array(nc.permittedEmailAddresses), ["sll.invalid"])
            XCTAssertEqual(Array(nc.permittedURIDomains), ["sll.invalid"])
            XCTAssertEqual(Array(nc.excludedIPRanges).map { $0.bytes.count }, [32])
            // Its leaf names exactly the Mac's addresses in its ranges.
            let names = try XCTUnwrap(try ca.leaf.extensions.subjectAlternativeNames)
            let addresses = [Self.wifi, Self.ethernet].filter { ca.covers($0.address) }.map(\.address)
            XCTAssertEqual(Array(names), addresses.map { .ipAddress(ASN1OctetString(contentBytes: ArraySlice($0.octets))) })
        }
        // Every CA has its own subject: Certificate Trust Settings tells them apart.
        XCTAssertEqual(Set(material.cas.map(\.certificate.subject)).count, 3)
        XCTAssertEqual(material.main.badLeaves.count, 3)
    }

    func testOneSubnetGetsADocumentationRangeAndNoSplitCAs() throws {
        let other = folder.appendingPathComponent("one")
        let one = try SpikeMaterial.make(in: other, interfaces: [Self.wifi], deviceName: "My iPad", plainIssuer: false)
        XCTAssertEqual(one.main.ranges, [Self.wifi.subnet, SpikeMaterial.documentationRange])
        XCTAssertTrue(one.split.isEmpty)
        XCTAssertFalse(ListenerSpec.all(for: [Self.wifi], localHostName: "x", split: false).contains { $0.port == SpikePorts.split })
    }

    func testOnlyDeviceSignedClientLeavesPass() throws {
        let signing = material.deviceSigning
        XCTAssertNil(Templates.clientRefusal(material.device, deviceSigning: signing))
        XCTAssertNotNil(Templates.clientRefusal(material.main.leaf, deviceSigning: signing), "a server leaf")
        // A client leaf signed by a server CA, as if someone tried to enroll with the wrong key.
        let ca = material.main
        let stray = try Templates.deviceLeaf(
            label: "x", deviceName: "x", publicKey: .init(P256.Signing.PrivateKey().publicKey),
            issuer: .init(certificate: ca.certificate, privateKey: .init(ca.key)))
        XCTAssertEqual(Templates.clientRefusal(stray, deviceSigning: signing), "not issued by the device-signing key")
        XCTAssertNil(try material.device.extensions.subjectAlternativeNames, "device certificates carry no names")
    }

    func testProfilesHaveOnePayloadEachAndPerSubnetIdentifiers() throws {
        func plist(_ data: Data) throws -> [String: Any] {
            try XCTUnwrap(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        }
        var identifiers: Set<String> = []
        for ca in material.cas {
            let p = try plist(ca.profile)
            let payloads = try XCTUnwrap(p["PayloadContent"] as? [[String: Any]])
            XCTAssertEqual(payloads.count, 1)
            XCTAssertEqual(payloads[0]["PayloadType"] as? String, "com.apple.security.root")
            XCTAssertEqual(payloads[0]["PayloadContent"] as? Data, Data(try ca.certificate.derBytes()))
            identifiers.insert(try XCTUnwrap(p["PayloadIdentifier"] as? String))
        }
        XCTAssertEqual(identifiers.count, 3, "a second CA's profile must not replace the first on the device")
        let identity = try plist(material.identityProfile)
        let payload = try XCTUnwrap((identity["PayloadContent"] as? [[String: Any]])?.first)
        XCTAssertEqual(payload["PayloadType"] as? String, "com.apple.security.pkcs12")
        XCTAssertNotNil(payload["Password"] as? String)
    }

    func testPKCS12HoldsTheDeviceCertificateAndNoIssuer() throws {
        let identity = try XCTUnwrap(
            try PropertyListSerialization.propertyList(from: material.identityProfile, format: nil) as? [String: Any])
        let payload = try XCTUnwrap((identity["PayloadContent"] as? [[String: Any]])?.first)
        let p12 = try XCTUnwrap(payload["PayloadContent"] as? Data)
        let password = try XCTUnwrap(payload["Password"] as? String)
        let file = folder.appendingPathComponent("test.p12")
        try p12.write(to: file)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        process.arguments = ["pkcs12", "-in", file.path, "-nokeys", "-passin", "pass:\(password)"]
        let out = Pipe()
        process.standardOutput = out
        process.standardError = Pipe()
        try process.run()
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
        XCTAssertEqual(text.components(separatedBy: "BEGIN CERTIFICATE").count - 1, 1)
        XCTAssertTrue(text.contains("SLL spike device (My iPad)"))
    }

    func testMaterialReadsBackAsWritten() throws {
        let loaded = try SpikeMaterial.load(from: folder)
        XCTAssertEqual(loaded.cas.map(\.ranges), material.cas.map(\.ranges))
        XCTAssertEqual(try loaded.main.certificate.derBytes(), try material.main.certificate.derBytes())
        XCTAssertEqual(try loaded.device.derBytes(), try material.device.derBytes())
        XCTAssertEqual(loaded.manifest.interfaces, [Self.wifi, Self.ethernet])
        let mode = try FileManager.default.attributesOfItem(atPath: folder.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o700)
    }

    func testListenersPerInterface() {
        let specs = ListenerSpec.all(for: [Self.wifi, Self.ethernet], localHostName: "example-mac", split: true)
        XCTAssertEqual(specs.filter { $0.port == SpikePorts.split }.count, 2)
        let wildcards = specs.filter(\.wildcard)
        XCTAssertEqual(wildcards.map(\.port), [443, 443])
        XCTAssertEqual(wildcards.map(\.interface.bsdName), ["en0", "en8"])
        XCTAssertEqual(wildcards[0].url, "https://10.20.30.15/")
        XCTAssertEqual(specs.first { $0.port == SpikePorts.tls13 }?.url, "https://10.20.30.15:47282/")
        XCTAssertEqual(specs.filter { !$0.isTLS }.map(\.url), ["http://10.20.30.15:47100/", "http://10.20.40.15:47100/"])
    }

    // MARK: TLS, in memory

    struct Run {
        var server: EmbeddedChannel
        var client: EmbeddedChannel
        var serverFlight: [UInt8] = []
        var serverDone = false
        var clientDone = false
    }

    final class Completion: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = ByteBuffer
        var done = false
        func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
            if case TLSUserEvent.handshakeCompleted = event { done = true }
            context.fireUserInboundEventTriggered(event)
        }
    }

    /// A handshake between the spike's server pipeline for `spec` and a NIOSSL client.
    func handshake(_ spec: ListenerSpec, identity: (Certificate, P256.Signing.PrivateKey)?, maxTLS: TLSVersion) throws
        -> (Run, Completion, Completion)
    {
        let ca = try XCTUnwrap(material.ca(for: spec))
        let context = try XCTUnwrap(try SpikeServer.tlsContext(for: spec, ca: ca, deviceSigning: material.deviceSigning))
        let server = EmbeddedChannel()
        let page = PageFacts(spec: spec, ca: ca, material: material)
        try SpikeServer.configure(server, page: page, context: context, required: spec.requiresCertificate, tag: "test")
        let serverCompletion = Completion()
        try server.pipeline.syncOperations.addHandler(serverCompletion, position: .after(try server.pipeline.syncOperations.handler(type: NIOSSLServerHandler.self)))

        var c = TLSConfiguration.makeClientConfiguration()
        // Never the system's trust: its callback completes off the EmbeddedEventLoop (see smgw's CANameListTests).
        c.trustRoots = .certificates([try NIOSSLCertificate(bytes: try ca.certificate.derBytes(), format: .der)])
        c.certificateVerification = .none
        c.maximumTLSVersion = maxTLS
        if let (cert, key) = identity {
            c.certificateChain = [.certificate(try NIOSSLCertificate(bytes: try cert.derBytes(), format: .der))]
            c.privateKey = .privateKey(try NIOSSLPrivateKey(bytes: Array(key.pemRepresentation.utf8), format: .pem))
        }
        let client = EmbeddedChannel()
        try client.pipeline.syncOperations.addHandler(try NIOSSLClientHandler(context: NIOSSLContext(configuration: c), serverHostname: nil))
        let clientCompletion = Completion()
        try client.pipeline.syncOperations.addHandler(clientCompletion)

        var run = Run(server: server, client: client)
        _ = try? server.connect(to: try SocketAddress(ipAddress: "10.20.30.40", port: 50000)).wait()
        _ = try? client.connect(to: try SocketAddress(ipAddress: spec.interface.address.description, port: spec.port)).wait()
        pump(&run)
        return (run, serverCompletion, clientCompletion)
    }

    func pump(_ run: inout Run) {
        var moved = true
        while moved {
            moved = false
            while let b = try? run.client.readOutbound(as: ByteBuffer.self) {
                moved = true
                _ = try? run.server.writeInbound(b)
            }
            while let b = try? run.server.readOutbound(as: ByteBuffer.self) {
                moved = true
                run.serverFlight += Array(b.readableBytesView)
                _ = try? run.client.writeInbound(b)
            }
            run.client.embeddedEventLoop.run()
            run.server.embeddedEventLoop.run()
        }
    }

    func spec(port: Int, on interface: MacInterface = wifi) throws -> ListenerSpec {
        try XCTUnwrap(ListenerSpec.all(for: [Self.wifi, Self.ethernet], localHostName: "example-mac", split: true)
            .first { $0.port == port && $0.interface == interface })
    }

    func testTLS13WithTheDeviceIdentity() throws {
        let (run, server, client) = try handshake(try spec(port: SpikePorts.tls13), identity: (material.device, material.deviceKey), maxTLS: .tlsv13)
        XCTAssertTrue(server.done)
        XCTAssertTrue(client.done)
        let peer = try XCTUnwrap(try run.server.pipeline.syncOperations.nioSSL_peerCertificate())
        XCTAssertEqual(try Certificate(derEncoded: try peer.toDERBytes()).commonName, "SLL spike device (My iPad)")
        XCTAssertEqual(try run.server.pipeline.syncOperations.nioSSL_tlsVersion(), .tlsv13)
    }

    func testTLS12NamesTheDeviceSigningIssuerInTheCertificateRequest() throws {
        let (run, server, _) = try handshake(try spec(port: SpikePorts.tls12), identity: (material.device, material.deviceKey), maxTLS: .tlsv12)
        XCTAssertTrue(server.done)
        // Under 1.2 the server's first flight is plaintext. The issuer's DN appears in it only as a CA name: the
        // leaf the server presents is the server CA's.
        let dn = try material.deviceSigning.subject.derBytes()
        XCTAssertNotNil(find(dn, in: run.serverFlight), "the CertificateRequest names the device-signing issuer")
        XCTAssertNotEqual(material.deviceSigning.subject, material.main.certificate.subject)
    }

    func testTheSplitListenerPresentsItsSubnetsCA() throws {
        let (run, server, _) = try handshake(try spec(port: SpikePorts.split, on: Self.ethernet), identity: (material.device, material.deviceKey), maxTLS: .tlsv12)
        XCTAssertTrue(server.done)
        let split = try XCTUnwrap(material.splitCA(for: Self.ethernet.address))
        // Under 1.2 the server's certificate is plaintext: the split CA's leaf, not the main CA's.
        XCTAssertNotNil(find(try split.leaf.derBytes(), in: run.serverFlight))
        XCTAssertNil(find(try material.main.leaf.derBytes(), in: run.serverFlight))
    }

    func testNoIdentityIsRefusedWhereRequired() throws {
        let (_, server, _) = try handshake(try spec(port: SpikePorts.both), identity: nil, maxTLS: .tlsv13)
        XCTAssertFalse(server.done)
    }

    func testNoIdentityPassesWhereOnlyAskedFor() throws {
        let (_, server, _) = try handshake(try spec(port: SpikePorts.optional), identity: nil, maxTLS: .tlsv13)
        XCTAssertTrue(server.done)
    }

    func testAnotherIssuersIdentityIsRefused() throws {
        let ca = material.main
        let key = P256.Signing.PrivateKey()
        let stray = try Templates.deviceLeaf(
            label: "x", deviceName: "x", publicKey: .init(key.publicKey),
            issuer: .init(certificate: ca.certificate, privateKey: .init(ca.key)))
        let (_, server, _) = try handshake(try spec(port: SpikePorts.both), identity: (stray, key), maxTLS: .tlsv13)
        XCTAssertFalse(server.done)
    }

    func testInfoOverTLSReportsTheConnection() throws {
        var (run, server, _) = try handshake(try spec(port: SpikePorts.both), identity: (material.device, material.deviceKey), maxTLS: .tlsv13)
        XCTAssertTrue(server.done)
        try run.client.writeOutbound(ByteBuffer(string: "GET /info HTTP/1.1\r\nHost: 10.20.30.15:47280\r\n\r\n"))
        pump(&run)
        var text = ""
        while var b = try run.client.readInbound(as: ByteBuffer.self) { text += b.readString(length: b.readableBytes) ?? "" }
        XCTAssertTrue(text.hasPrefix("HTTP/1.1 200 OK"), text)
        XCTAssertTrue(text.contains("\"certificate\":\"SLL spike device (My iPad)\""), text)
        XCTAssertTrue(text.contains("\"tls\":\"1.3\""), text)
        XCTAssertTrue(text.contains("10.20.30.0\\/23 and 10.20.40.0\\/23") || text.contains("10.20.30.0/23 and 10.20.40.0/23"), text)
    }

    // MARK: The profiles page, plain HTTP

    func get(_ path: String, on channel: EmbeddedChannel) throws -> String {
        try channel.writeInbound(ByteBuffer(string: "GET \(path) HTTP/1.1\r\nHost: 10.20.30.15:47100\r\n\r\n"))
        var text = ""
        while var b = try channel.readOutbound(as: ByteBuffer.self) { text += b.readString(length: b.readableBytes) ?? "" }
        return text
    }

    func testProfilesPageAndDownloads() throws {
        let spec = try XCTUnwrap(ListenerSpec.all(for: [Self.wifi, Self.ethernet], localHostName: "example-mac", split: true).first { !$0.isTLS })
        let channel = EmbeddedChannel()
        let page = PageFacts(spec: spec, ca: material.main, material: material)
        try SpikeServer.configure(channel, page: page, context: nil, required: false, tag: "test")
        let index = try get("/", on: channel)
        XCTAssertTrue(index.hasPrefix("HTTP/1.1 200 OK"))
        XCTAssertTrue(index.contains("Names 10.20.30.0/23 and 10.20.40.0/23"))
        XCTAssertTrue(index.contains("href=\"/ca-split-10-20-40-0-23.mobileconfig\""))
        XCTAssertTrue(index.contains("https://10.20.40.15/"), "the 443 test on Ethernet")
        XCTAssertTrue(index.contains("https://10.20.40.15:47380/"), "the split test on Ethernet")
        let profile = try get("/ca-main.mobileconfig", on: channel)
        XCTAssertTrue(profile.contains("Content-Type: application/x-apple-aspen-config"))
        XCTAssertTrue(profile.contains("com.apple.security.root"))
        XCTAssertTrue(try get("/device.mobileconfig", on: channel).contains("com.apple.security.pkcs12"))
        XCTAssertTrue(try get("/nothing", on: channel).hasPrefix("HTTP/1.1 404"))
    }

    func testWebSocketUpgradeAndEcho() throws {
        // The test page's HTTP and WebSocket handling, without TLS: the upgrade, then one masked text frame.
        let spec = try spec(port: SpikePorts.both)
        let channel = EmbeddedChannel()
        try SpikeServer.configure(channel, page: PageFacts(spec: spec, ca: material.main, material: material), context: nil, required: true, tag: "test")
        _ = try? channel.connect(to: try SocketAddress(ipAddress: "10.20.30.40", port: 50000)).wait()
        try channel.writeInbound(ByteBuffer(string: """
            GET /ws HTTP/1.1\r\nHost: 10.20.30.15:47280\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n
            """))
        channel.embeddedEventLoop.run()  // the upgrade completes through futures
        var text = ""
        while var b = try channel.readOutbound(as: ByteBuffer.self) { text += b.readString(length: b.readableBytes) ?? "" }
        XCTAssertTrue(text.hasPrefix("HTTP/1.1 101 Switching Protocols"), "got: " + text.debugDescription)
        XCTAssertTrue(text.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), text)
        let payload = Array("hello".utf8), mask: [UInt8] = [1, 2, 3, 4]
        let frame: [UInt8] = [0x81, 0x80 | UInt8(payload.count)] + mask + payload.enumerated().map { $1 ^ mask[$0 % 4] }
        try channel.writeInbound(ByteBuffer(bytes: frame))
        channel.embeddedEventLoop.run()
        XCTAssertThrowsError(try channel.pipeline.syncOperations.context(name: PageHandler.name), "the pages leave with the HTTP handlers")
        var reply: [UInt8] = []
        while let b = try channel.readOutbound(as: ByteBuffer.self) { reply += Array(b.readableBytesView) }
        XCTAssertEqual(reply.first, 0x81, "a text frame back")
        let body = String(decoding: reply.dropFirst(reply.count > 127 ? 4 : 2), as: UTF8.self)
        XCTAssertTrue(body.contains("\"echo\":\"hello\""), body)
    }

    func testServerSentEvents() throws {
        let spec = try spec(port: SpikePorts.both)
        let channel = EmbeddedChannel()
        try SpikeServer.configure(channel, page: PageFacts(spec: spec, ca: material.main, material: material), context: nil, required: true, tag: "test")
        _ = try? channel.connect(to: try SocketAddress(ipAddress: "10.20.30.40", port: 50000)).wait()
        try channel.writeInbound(ByteBuffer(string: "GET /events HTTP/1.1\r\nHost: 10.20.30.15:47280\r\n\r\n"))
        channel.embeddedEventLoop.advanceTime(by: .seconds(4))
        var text = ""
        while var b = try channel.readOutbound(as: ByteBuffer.self) { text += b.readString(length: b.readableBytes) ?? "" }
        XCTAssertTrue(text.contains("Content-Type: text/event-stream"), text)
        XCTAssertEqual(text.components(separatedBy: "data: ").count - 1, 3, text)
        XCTAssertTrue(text.hasSuffix("0\r\n\r\n"), "the stream ends, chunked")
    }

    func testTerminalQRCode() throws {
        let qr = try XCTUnwrap(TerminalQR.render("http://10.20.30.15:47100/"))
        let lines = qr.split(separator: "\n")
        // Version 2 at level M is 25 modules, plus 2 of margin each side, two rows per line.
        XCTAssertGreaterThanOrEqual(lines.count, 14)
        XCTAssertTrue(lines.allSatisfy { $0.hasSuffix("\u{1B}[0m") })
    }

    func find(_ needle: [UInt8], in haystack: [UInt8]) -> Int? {
        guard needle.count <= haystack.count else { return nil }
        for i in 0...(haystack.count - needle.count) where haystack[i..<(i + needle.count)].elementsEqual(needle) { return i }
        return nil
    }
}
