// Does a swift-nio-ssl server name the device-signing issuer in its CertificateRequest, while the certificate it
// presents comes from a server CA? Safari offers a device identity only when the request names its issuer, and the
// device signer is deliberately not the CA the device trusts (docs/DESIGN.md 3). Ported from smgw's
// SMGTLSTests/CANameListTests.swift, where one CA did both jobs.
//
// Server and client run on two EmbeddedChannels (no sockets: a sandbox can't listen). The test reads the server's first
// flight under TLS 1.2, where the CertificateRequest is plaintext, and decodes certificate_authorities.
//
// What it shows, with swift-nio-ssl 2.39.1:
// - with `sendCANameList`, the CertificateRequest names exactly the device signer, not the server CA, under
//   `.noHostnameVerification` and `.optionalVerification` alike; without it, the list is empty;
// - BoringSSL accepts a SAN-less device certificate under the locked issuer, refuses one from a server CA, the server
//   certificate itself, and none at all when a certificate is required; TLS 1.3 works too;
// - BoringSSL holds a server CA's EKU lock: trusted for clients by mistake, it still can't vouch for one;
// - BoringSSL enforces a CA's DNS constraints but can't evaluate its IP constraints (the last tests).

import Crypto
import NIOCore
import NIOEmbedded
import NIOSSL
import NIOTLS
@testable import SLLCerts
import SLLCore
import SwiftASN1
import X509
import XCTest

final class CANameListTests: XCTestCase {
    typealias F = CertFixtures

    struct Fixture {
        let ca: ServerCA
        let server: ServerIdentity
        let signer: DeviceSigner
        let deviceKey = P256.Signing.PrivateKey()
        let device: Certificate

        init() throws {
            ca = try F.ca(1, [F.subnetA, F.subnetB], now: Date())
            server = try ServerCertificates.issue(ca: ca, addresses: [F.hostA, F.hostB])
            signer = try F.signer(now: Date())
            device = try signer.issueDevice(name: "My iPad", publicKey: .init(deviceKey.publicKey))
        }

        func nio(_ cert: Certificate) throws -> NIOSSLCertificate {
            try NIOSSLCertificate(bytes: try cert.derBytes(), format: .der)
        }

        func nio(_ key: P256.Signing.PrivateKey) throws -> NIOSSLPrivateKey {
            try NIOSSLPrivateKey(bytes: Array(key.pemRepresentation.utf8), format: .pem)
        }

        /// The design's server side: the server CA's certificate presented, the device signer the only trust root.
        func serverConfiguration(
            verification: CertificateVerification, sendCANames: Bool = true, maxTLS: TLSVersion? = .tlsv12
        ) throws -> TLSConfiguration {
            var c = TLSConfiguration.makeServerConfiguration(
                certificateChain: [.certificate(try nio(server.certificate))], privateKey: .privateKey(try nio(server.privateKey)))
            c.trustRoots = .certificates([try nio(signer.certificate)])
            c.additionalTrustRoots = []
            c.certificateVerification = verification
            c.sendCANameList = sendCANames
            c.minimumTLSVersion = .tlsv12
            c.maximumTLSVersion = maxTLS
            return c
        }

        /// The client trusts exactly the server CA. It must never use the system's default trust: with `.default`
        /// NIOSSL installs a Security.framework verification callback, which BoringSSL calls even under `.none`, and
        /// which completes off the EmbeddedEventLoop's thread, so the pump below would stop before it came back.
        func clientConfiguration(
            identity: (Certificate, P256.Signing.PrivateKey)?, verification: CertificateVerification = .none,
            trusting trusted: Certificate? = nil, maxTLS: TLSVersion = .tlsv12
        ) throws -> TLSConfiguration {
            var c = TLSConfiguration.makeClientConfiguration()
            c.trustRoots = .certificates([try nio(trusted ?? ca.certificate)])
            c.certificateVerification = verification
            c.maximumTLSVersion = maxTLS
            if let (cert, key) = identity {
                c.certificateChain = [.certificate(try nio(cert))]
                c.privateKey = .privateKey(try nio(key))
            }
            return c
        }
    }

    /// The pump went idle and the server never reported `handshakeCompleted`, yet neither side failed.
    struct HandshakeIncomplete: Error {}

    /// A configuration would verify through Security.framework, asynchronously, which EmbeddedChannel can't host.
    struct ImplicitSystemTrust: Error {}

    /// Records NIOSSL's handshake-completed event, and the first error, on one side of the connection.
    final class HandshakeWatcher: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = ByteBuffer
        var completed = false
        var error: Error?

        func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
            if case TLSUserEvent.handshakeCompleted = event { completed = true }
            context.fireUserInboundEventTriggered(event)
        }

        func errorCaught(context: ChannelHandlerContext, error: Error) {
            if self.error == nil { self.error = error }
            context.fireErrorCaught(error)
        }
    }

    struct Outcome {
        /// Every byte the server wrote, in order: under TLS 1.2 its first flight is plaintext.
        var serverFlight: [UInt8] = []
        var serverPeer: NIOSSLCertificate?
        /// The first error from either side, or `HandshakeIncomplete`.
        var error: Error?
        var serverError: Error?
        var clientError: Error?
        var handshakeDone = false
        var clientHandshakeDone = false
    }

    /// Runs a handshake between two EmbeddedChannels, recording what the server sent. Everything happens on this
    /// thread: each side's loop runs after every delivery, and bytes move until neither side has anything to send.
    func handshake(server serverConfig: TLSConfiguration, client clientConfig: TLSConfiguration) throws -> Outcome {
        for config in [serverConfig, clientConfig] {
            switch config.trustRoots {
            case .some(.certificates), .some(.file): break
            case .some(.default), .none: throw ImplicitSystemTrust()
            }
        }
        let serverHandler = NIOSSLServerHandler(context: try NIOSSLContext(configuration: serverConfig))
        let clientHandler = try NIOSSLClientHandler(context: try NIOSSLContext(configuration: clientConfig), serverHostname: nil)
        let serverEvents = HandshakeWatcher()
        let clientEvents = HandshakeWatcher()
        let server = EmbeddedChannel()
        let client = EmbeddedChannel()
        try server.pipeline.syncOperations.addHandlers([serverHandler, serverEvents])
        try client.pipeline.syncOperations.addHandlers([clientHandler, clientEvents])

        var outcome = Outcome()
        func deliver(_ bytes: ByteBuffer, to channel: EmbeddedChannel) {
            do { try channel.writeInbound(bytes) } catch {}  // the watcher has the error
            channel.embeddedEventLoop.run()
        }
        func pump(recording: Bool) throws {
            for _ in 0..<64 {
                server.embeddedEventLoop.run()
                client.embeddedEventLoop.run()
                var moved = false
                while let bytes = try client.readOutbound(as: ByteBuffer.self) {
                    deliver(bytes, to: server)
                    moved = true
                }
                while let bytes = try server.readOutbound(as: ByteBuffer.self) {
                    if recording { outcome.serverFlight += bytes.readableBytesView }
                    deliver(bytes, to: client)
                    moved = true
                }
                if !moved { return }
            }
        }

        let address = try SocketAddress(ipAddress: "127.0.0.1", port: 1)
        try server.connect(to: address).wait()
        try client.connect(to: address).wait()  // channelActive: the client writes its ClientHello
        try pump(recording: true)

        outcome.serverError = serverEvents.error
        outcome.clientError = clientEvents.error
        outcome.handshakeDone = serverEvents.completed
        outcome.clientHandshakeDone = clientEvents.completed
        outcome.error = outcome.serverError ?? outcome.clientError
        if outcome.error == nil, !outcome.handshakeDone { outcome.error = HandshakeIncomplete() }
        outcome.serverPeer = serverHandler.peerCertificate

        // Shut down without ever blocking: NIOSSL's close waits for the peer's close_notify, or its shutdown timeout
        // on a clock that moves only when told to; `finish()` would wait on that close.
        server.close(promise: nil)
        try pump(recording: false)
        client.close(promise: nil)
        try pump(recording: false)
        for channel in [server, client] {
            channel.embeddedEventLoop.advanceTime(by: .seconds(60))
            channel.embeddedEventLoop.run()
        }
        XCTAssertFalse(server.isActive, "the server channel must be closed after the test")
        XCTAssertFalse(client.isActive, "the client channel must be closed after the test")
        return outcome
    }

    /// Asserts that a refused handshake was refused by TLS on the server's side, not by a stalled harness.
    func assertRefusedByServer(_ outcome: Outcome, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertFalse(outcome.handshakeDone, "the server must not complete the handshake", file: file, line: line)
        XCTAssertNotNil(outcome.serverError, "the server itself must fail the handshake", file: file, line: line)
        XCTAssertFalse(outcome.error is HandshakeIncomplete, "a stall is not a refusal", file: file, line: line)
    }

    /// The DER names in the CertificateRequest of a TLS 1.2 server flight, or nil if there was no CertificateRequest.
    func requestedCANames(in flight: [UInt8]) -> [[UInt8]]? {
        var handshakes: [UInt8] = []
        var i = 0
        while i + 5 <= flight.count {
            let type = flight[i]
            let length = Int(flight[i + 3]) << 8 | Int(flight[i + 4])
            if type == 20 { break }  // ChangeCipherSpec: the rest is encrypted
            if type == 22, i + 5 + length <= flight.count { handshakes += flight[(i + 5)..<(i + 5 + length)] }
            i += 5 + length
        }
        var j = 0
        while j + 4 <= handshakes.count {
            let type = handshakes[j]
            let length = Int(handshakes[j + 1]) << 16 | Int(handshakes[j + 2]) << 8 | Int(handshakes[j + 3])
            guard j + 4 + length <= handshakes.count else { return nil }
            let body = Array(handshakes[(j + 4)..<(j + 4 + length)])
            if type == 13 {
                var k = 1 + Int(body[0])  // certificate_types
                k += 2 + (Int(body[k]) << 8 | Int(body[k + 1]))  // supported_signature_algorithms
                let total = Int(body[k]) << 8 | Int(body[k + 1])
                k += 2
                let end = k + total
                var names: [[UInt8]] = []
                while k + 2 <= end {
                    let n = Int(body[k]) << 8 | Int(body[k + 1])
                    names.append(Array(body[(k + 2)..<(k + 2 + n)]))
                    k += 2 + n
                }
                return names
            }
            j += 4 + length
        }
        return nil
    }

    // MARK: The names in the CertificateRequest

    func testRequiredAndOptionalPortsNameTheDeviceSignerAlone() throws {
        let f = try Fixture()
        for verification in [CertificateVerification.noHostnameVerification, .optionalVerification] {
            let outcome = try handshake(
                server: try f.serverConfiguration(verification: verification),
                client: try f.clientConfiguration(identity: (f.device, f.deviceKey)))
            XCTAssertNil(outcome.error, "\(verification)")
            XCTAssertTrue(outcome.handshakeDone)
            XCTAssertEqual(requestedCANames(in: outcome.serverFlight), [try f.signer.certificate.subject.derBytes()], "\(verification)")
            XCTAssertNotEqual(f.signer.certificate.subject, f.ca.certificate.subject, "the server CA is never named")
            XCTAssertEqual(outcome.serverPeer, try f.nio(f.device))
        }
    }

    func testAnOptionalPortLetsADeviceWithoutACertificateThrough() throws {
        let f = try Fixture()
        let outcome = try handshake(
            server: try f.serverConfiguration(verification: .optionalVerification),
            client: try f.clientConfiguration(identity: nil))
        XCTAssertNil(outcome.error, "a device without a certificate yet must still get through on the setup listener")
        XCTAssertTrue(outcome.handshakeDone)
        XCTAssertEqual(requestedCANames(in: outcome.serverFlight), [try f.signer.certificate.subject.derBytes()])
        XCTAssertNil(outcome.serverPeer)
    }

    func testWithoutSendCANameListTheListIsEmpty() throws {
        let f = try Fixture()
        let outcome = try handshake(
            server: try f.serverConfiguration(verification: .noHostnameVerification, sendCANames: false),
            client: try f.clientConfiguration(identity: (f.device, f.deviceKey)))
        XCTAssertTrue(outcome.handshakeDone)
        XCTAssertEqual(requestedCANames(in: outcome.serverFlight), [], "the negative control: what Safari ignores")
    }

    // MARK: Who gets through

    func testTLS13WorksOnRequiredAndOptionalPorts() throws {
        // The CertificateRequest is encrypted in TLS 1.3; `loophole selftest --sockets` checks its names on a real socket.
        let f = try Fixture()
        for verification in [CertificateVerification.noHostnameVerification, .optionalVerification] {
            let outcome = try handshake(
                server: try f.serverConfiguration(verification: verification, maxTLS: nil),
                client: try f.clientConfiguration(identity: (f.device, f.deviceKey), maxTLS: .tlsv13))
            XCTAssertNil(outcome.error, "\(verification)")
            XCTAssertTrue(outcome.handshakeDone)
            XCTAssertEqual(outcome.serverPeer, try f.nio(f.device))
        }
    }

    func testARequiredPortRefusesADeviceWithoutACertificate() throws {
        let f = try Fixture()
        let outcome = try handshake(
            server: try f.serverConfiguration(verification: .noHostnameVerification),
            client: try f.clientConfiguration(identity: nil))
        XCTAssertNil(outcome.serverPeer)
        assertRefusedByServer(outcome)
    }

    func testAClientCertificateFromAServerCAIsRefused() throws {
        let f = try Fixture()
        let key = P256.Signing.PrivateKey()
        let stray = try Templates.deviceLeaf(
            hostLabel: F.hostLabel, deviceName: "My iPad", publicKey: .init(key.publicKey), issuer: f.ca.issuer)
        let outcome = try handshake(
            server: try f.serverConfiguration(verification: .noHostnameVerification),
            client: try f.clientConfiguration(identity: (stray, key)))
        assertRefusedByServer(outcome)
    }

    /// The server CA's EKU lock, where a verifier checks EKUs along the chain: even a server that wrongly trusted a
    /// server CA for clients refuses a client certificate it issued. The same CA without the lock is the control.
    func testBoringSSLHoldsAServerCAsEKULockAgainstAClientCertificate() throws {
        let f = try Fixture()
        let plainKey = P256.Signing.PrivateKey()
        let plain = try F.plainServerCA(key: plainKey, [F.subnetA, F.subnetB], now: Date())
        for (issuer, accepted) in [(f.ca.issuer, false), (plain, true)] {
            let key = P256.Signing.PrivateKey()
            let client = try Templates.deviceLeaf(
                hostLabel: F.hostLabel, deviceName: "My iPad", publicKey: .init(key.publicKey), issuer: issuer)
            var server = try f.serverConfiguration(verification: .noHostnameVerification)
            server.trustRoots = .certificates([try f.nio(issuer.certificate)])
            let outcome = try handshake(server: server, client: try f.clientConfiguration(identity: (client, key)))
            if accepted {
                XCTAssertNil(outcome.error, "control: a CA without the lock")
                XCTAssertTrue(outcome.handshakeDone)
            } else {
                assertRefusedByServer(outcome)
            }
        }
    }

    func testTheServerCertificateIsRefusedAsAClientIdentity() throws {
        let f = try Fixture()
        let outcome = try handshake(
            server: try f.serverConfiguration(verification: .noHostnameVerification),
            client: try f.clientConfiguration(identity: (f.server.certificate, f.server.privateKey)))
        assertRefusedByServer(outcome)
    }

    func testADeviceCertificateFromAnotherSignerIsRefused() throws {
        let f = try Fixture()
        let other = try F.signer(now: Date())
        let key = P256.Signing.PrivateKey()
        let stranger = try other.issueDevice(name: "Stranger", publicKey: .init(key.publicKey))
        let outcome = try handshake(
            server: try f.serverConfiguration(verification: .noHostnameVerification),
            client: try f.clientConfiguration(identity: (stranger, key)))
        assertRefusedByServer(outcome)
    }

    // MARK: BoringSSL and a CA's name constraints, as a verifying client

    /// A leaf from the fixture's CA with only the given DNS name.
    func dnsLeaf(_ f: Fixture, _ name: String) throws -> ServerIdentity {
        let key = P256.Signing.PrivateKey()
        let cert = try Templates.serverLeaf(hostLabel: F.hostLabel, publicKey: .init(key.publicKey), ipv4: [], dns: [name], issuer: f.ca.issuer)
        return ServerIdentity(certificate: cert, privateKey: key)
    }

    func testBoringSSLEnforcesTheDNSConstraints() throws {
        let f = try Fixture()
        for (name, accepted) in [("mac.sll.invalid", true), ("\(F.hostID).local", false), ("www.example.com", false)] {
            let leaf = try dnsLeaf(f, name)
            var server = TLSConfiguration.makeServerConfiguration(
                certificateChain: [.certificate(try f.nio(leaf.certificate))], privateKey: .privateKey(try f.nio(leaf.privateKey)))
            server.trustRoots = .certificates([try f.nio(f.signer.certificate)])
            server.maximumTLSVersion = .tlsv12
            let outcome = try handshake(
                server: server, client: try f.clientConfiguration(identity: nil, verification: .noHostnameVerification))
            if accepted {
                XCTAssertNil(outcome.error, name)
                XCTAssertTrue(outcome.clientHandshakeDone, name)
            } else {
                XCTAssertNotNil(outcome.clientError, "\(name) is outside the permitted DNS subtree")
                XCTAssertFalse(outcome.clientHandshakeDone, name)
            }
        }
    }

    func testBoringSSLCantEvaluateIPConstraintsSoRefusesEveryIPSAN() throws {
        // BoringSSL matches DN, DNS, email and URI constraints only: an iPAddress SAN under an iPAddress constraint gives
        // X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE. So a BoringSSL client refuses the real server certificate, in range or
        // not. Harmless: devices verify it with the platform's trust evaluation (VerifyMatrixTests), and SLL's own BoringSSL
        // verifies device certificates, which have no SANs. If this starts failing, NIOSSL has learned IP constraints.
        let f = try Fixture()
        let outcome = try handshake(
            server: try f.serverConfiguration(verification: .optionalVerification),
            client: try f.clientConfiguration(identity: nil, verification: .noHostnameVerification))
        XCTAssertNotNil(outcome.clientError)
        XCTAssertFalse(outcome.clientHandshakeDone)
    }

    func testTheHarnessRefusesSystemTrust() throws {
        let f = try Fixture()
        var client = try f.clientConfiguration(identity: nil)
        client.trustRoots = .default
        XCTAssertThrowsError(
            try handshake(server: try f.serverConfiguration(verification: .optionalVerification), client: client)
        ) { XCTAssertTrue($0 is ImplicitSystemTrust) }
    }
}
