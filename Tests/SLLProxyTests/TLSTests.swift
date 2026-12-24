// TLS: the device signer named on the wire, each listener's own server certificate, the client-certificate checks,
// the device list at the handshake and on every request, removals, and the handshake deadline (docs/DESIGN.md 3, 7,
// 10). Adapted from smgw's Tests/SMGProxyTests/TLSTests.swift, with its CANameListTests' crux: the device signer named
// while the server certificate comes from a server CA.

import Foundation
import NIOCore
import NIOEmbedded
import NIOSSL
import SLLCerts
@testable import SLLProxy
import SwiftASN1
import X509
import XCTest

final class TLSTests: XCTestCase {
    let certs = Certificates.shared

    /// A plain GET that the upstream answers with 200 "ok".
    private func roundTrip(_ h: Harness, upstream index: Int = 0, path: String = "/") -> TestResponse? {
        h.send(h.get(path))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", index)
        return h.responses().first
    }

    // MARK: The device signer named, the server CA's certificate presented

    func testTheCertificateRequestNamesOnlyTheDeviceSignerWhileTheServerCertificateIsAServerCAs() throws {
        let signer = try certs.deviceSigner.subject.derBytes()
        XCTAssertNotEqual(signer, try certs.ca1.subject.derBytes())
        let cases: [(ClientCertificateMode, Identity?)] = [(.required, certs.iPad), (.optional, certs.iPad), (.optional, nil)]
        for (mode, identity) in cases {
            let label = "\(mode), \(identity == nil ? "no certificate" : "a device certificate")"
            let h = try Harness(mode: mode)
            // In TLS 1.3 the CertificateRequest is encrypted (`loophole selftest --sockets` checks it there).
            try h.connectTLS(as: identity, maxTLS: .tlsv12)
            XCTAssertTrue(h.handshakeCompleted, label)
            XCTAssertEqual(TLSWire.requestedCANames(in: h.serverWire), [signer], label)
            XCTAssertEqual(h.presentedCertificate, certs.server.nioCertificate, label)
            XCTAssertEqual(try h.presentedCertificate?.toDERBytes(), certs.server.der, label)
            XCTAssertEqual(certs.server.certificate.issuer, certs.ca1.subject, "the server certificate is CA 1's")
        }
    }

    func testTwoListenersPresentTheirOwnCAsCertificatesWithOneDeviceSigner() throws {
        let signer = try certs.deviceSigner.subject.derBytes()
        // One engine; a listener in each of CA 1's ranges, and one in CA 2's.
        let first = try Harness(local: try SocketAddress(ipAddress: "192.168.1.20", port: 4280))
        let second = try Harness(local: try SocketAddress(ipAddress: "192.168.2.20", port: 4280), sharing: first)
        let third = try Harness(
            tls: certs.tlsIdentity2, local: try SocketAddress(ipAddress: "192.168.3.20", port: 4280), sharing: first)
        let expected = [(first, certs.server), (second, certs.server), (third, certs.server2)]
        for (i, (h, server)) in expected.enumerated() {
            try h.connectTLS(as: certs.iPad, maxTLS: .tlsv12)
            XCTAssertTrue(h.handshakeCompleted, "listener \(i)")
            XCTAssertEqual(h.presentedCertificate, server.nioCertificate, "listener \(i)")
            XCTAssertEqual(TLSWire.requestedCANames(in: h.serverWire), [signer], "listener \(i): the same signer")
            XCTAssertEqual(roundTrip(h, upstream: i)?.status, 200, "listener \(i)")
        }
        XCTAssertEqual(first.registry.count(forDevice: "dev-ipad"), 3, "one engine, one registry")
        XCTAssertEqual(certs.server2.certificate.issuer, certs.ca2.subject)

        // And under TLS 1.3, where the certificate is encrypted on the wire.
        let fourth = try Harness(
            tls: certs.tlsIdentity2, local: try SocketAddress(ipAddress: "192.168.3.20", port: 4280), sharing: first)
        try fourth.connectTLS(as: certs.iPhone, maxTLS: .tlsv13)
        XCTAssertTrue(fourth.handshakeCompleted)
        XCTAssertEqual(fourth.presentedCertificate, certs.server2.nioCertificate)
    }

    func testTLS13AndTLS12BothComplete() throws {
        for version in [TLSVersion.tlsv13, .tlsv12] {
            let h = try Harness().connectTLS(as: certs.iPhone, maxTLS: version)
            XCTAssertTrue(h.handshakeCompleted, "\(version)")
            XCTAssertEqual(h.clientTLS?.tlsVersion, version)
            XCTAssertEqual(try h.server.pipeline.syncOperations.handler(type: NIOSSLServerHandler.self).tlsVersion, version)
            XCTAssertEqual(roundTrip(h)?.status, 200, "\(version)")
        }
        // Nothing below 1.2.
        let old = try Harness()
        try old.connectTLS(as: certs.iPhone, maxTLS: .tlsv11)
        XCTAssertFalse(old.handshakeCompleted)
        XCTAssertFalse(old.server.isActive)
        XCTAssertEqual(old.log.events(.handshakeFailed).count, 1, "refused by the engine")
        XCTAssertTrue(old.connector.ports.isEmpty)
    }

    // MARK: Who gets in

    func testAnEnrolledDeviceGetsThrough() throws {
        let h = try Harness().connectTLS(as: certs.iPad)
        XCTAssertTrue(h.handshakeCompleted)
        let response = try XCTUnwrap(roundTrip(h))
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(response.body, "ok")
        XCTAssertEqual(h.registry.count(forDevice: "dev-ipad"), 1)
        let line = try XCTUnwrap(h.log.events(.request).first?.line)
        XCTAssertTrue(line.contains("dev-ipad (My iPad)"), line)
    }

    func testNoCertificateOnARequiredPortFailsTheHandshake() throws {
        let h = try Harness().connectTLS(as: nil)
        XCTAssertFalse(h.handshakeCompleted)
        XCTAssertFalse(h.server.isActive)
        XCTAssertTrue(h.connector.ports.isEmpty)
        XCTAssertEqual(h.log.events(.handshakeFailed).count, 1, h.log.lines.joined(separator: "\n"))
    }

    func testASignerIssuedCertificateNotOnTheListIsRefused() throws {
        // On a service port and on home alike: required ports refuse it at the handshake.
        let home = Harness.service { $0.name = "home"; $0.listenPort = 8443; $0.target = .local(FakeResponder()) }
        for service in [Harness.service(), home] {
            let h = try Harness(service: service).connectTLS(as: certs.unenrolled)
            XCTAssertFalse(h.handshakeCompleted, service.name)
            XCTAssertEqual(h.log.events(.handshakeFailed).first?.reason, "device not enrolled", service.name)
            XCTAssertTrue(h.connector.ports.isEmpty)
        }
    }

    func testARemovedDeviceFailsTheHandshake() throws {
        let h = try Harness()
        h.authorizer.remove(certs.iPad)
        try h.connectTLS(as: certs.iPad)
        XCTAssertFalse(h.handshakeCompleted)
        XCTAssertEqual(h.log.events(.handshakeFailed).first?.reason, ClientCertificateRejection.notEnrolled.rawValue)
    }

    func testAnExpiredDeviceOnTheListFailsTheHandshake() throws {
        let h = try Harness()
        h.authorizer.expire(certs.iPad)
        try h.connectTLS(as: certs.iPad)
        XCTAssertFalse(h.handshakeCompleted)
        XCTAssertEqual(h.log.events(.handshakeFailed).first?.reason, "device expired")
    }

    func testAnExpiredCertificateFails() throws {
        let h = try Harness()
        h.authorizer.enroll(certs.expired, id: "dev-old", name: "Old iPad")
        try h.connectTLS(as: certs.expired)
        XCTAssertFalse(h.handshakeCompleted)
        XCTAssertEqual(h.log.events(.handshakeFailed).first?.reason, ClientCertificateRejection.expired.rawValue)
    }

    func testACertificateFromAServerCAIsRefusedAsAClients() throws {
        // A device-shaped clientAuth leaf, and the server's own certificate: both from server CA 1, both refused for
        // their issuer, even when the list names the first.
        for identity in [certs.fromServerCA, certs.server] {
            let h = try Harness()
            h.authorizer.enroll(identity, id: "dev-x", name: "X")
            try h.connectTLS(as: identity)
            XCTAssertFalse(h.handshakeCompleted)
            XCTAssertEqual(
                h.log.events(.handshakeFailed).first?.reason, ClientCertificateRejection.notIssuedByDeviceSigner.rawValue)
            XCTAssertEqual(h.log.events(.handshakeFailed).first?.reason, "not issued by the device signer")
        }
    }

    func testTheDeviceSignersOwnCertificateIsRefused() throws {
        // BoringSSL won't even let a client present it: an EC certificate without digitalSignature (the signer has
        // keyCertSign only) can't be a TLS identity. So the check runs on what the verification callback would get.
        let h = try Harness()
        h.authorizer.enroll(certs.signerIdentity, id: "dev-x", name: "X")
        XCTAssertThrowsError(try h.connectTLS(as: certs.signerIdentity))
        for required in [true, false] {
            XCTAssertEqual(
                h.listener.policy.evaluate(
                    peerChain: [certs.signerIdentity.nioCertificate], now: Date(), authorizer: h.authorizer,
                    requireAuthorized: required),
                .failure(.isTheDeviceSigner))
        }
    }

    func testACertificateFromAnotherDeviceSignerFailsInTheCallback() throws {
        let h = try Harness().connectTLS(as: certs.stranger)
        XCTAssertFalse(h.handshakeCompleted)
        XCTAssertEqual(
            h.log.events(.handshakeFailed).first?.reason, ClientCertificateRejection.notIssuedByDeviceSigner.rawValue)
    }

    func testAForgedIssuerFailsOnTheSignature() throws {
        let h = try Harness()
        h.authorizer.enroll(certs.forged, id: "dev-x", name: "X")
        try h.connectTLS(as: certs.forged)
        XCTAssertFalse(h.handshakeCompleted)
        XCTAssertEqual(h.log.events(.handshakeFailed).first?.reason, ClientCertificateRejection.badSignature.rawValue)
    }

    // MARK: The setup port (optional)

    func testNoCertificateOnTheSetupPortIsAnonymous() throws {
        let responder = FakeResponder()
        let h = try Harness(service: Harness.service { $0.target = .local(responder) }, mode: .optional)
        try h.connectTLS(as: nil)
        XCTAssertTrue(h.handshakeCompleted)
        h.send(h.get("/setup/probe"))
        XCTAssertEqual(h.responses().first?.status, 200)
        XCTAssertEqual(responder.requests.first?.client, .anonymous)
        XCTAssertNil(responder.requests.first?.device)
    }

    func testAnEnrolledDeviceOnTheSetupPortIsKnown() throws {
        let responder = FakeResponder()
        let h = try Harness(service: Harness.service { $0.target = .local(responder) }, mode: .optional)
        try h.connectTLS(as: certs.iPad)
        h.send(h.get("/enroll/"))
        XCTAssertEqual(responder.requests.first?.device, DeviceIdentity(id: "dev-ipad", name: "My iPad"))
        XCTAssertEqual(responder.requests.first?.client, .certificate(certs.iPad.fingerprint))
    }

    func testAnUnknownButSignerIssuedCertificateOnTheSetupPortIsLetThroughUnauthorized() throws {
        // A device re-enrolling may still have its old identity installed: the setup listener mustn't fail its handshake.
        for identity in [certs.unenrolled, certs.iPad] {
            let responder = FakeResponder()
            let h = try Harness(service: Harness.service { $0.target = .local(responder) }, mode: .optional)
            h.authorizer.expire(certs.iPad)
            try h.connectTLS(as: identity)
            h.send(h.get("/enroll/"))
            XCTAssertEqual(responder.requests.first?.client, .certificate(identity.fingerprint))
            XCTAssertNil(responder.requests.first?.device)
        }
    }

    func testAForeignCertificateOnTheSetupPortStillFails() throws {
        for identity in [certs.stranger, certs.fromServerCA, certs.forged, certs.expired] {
            let h = try Harness(service: Harness.service { $0.target = .local(FakeResponder()) }, mode: .optional)
            try h.connectTLS(as: identity)
            XCTAssertFalse(h.handshakeCompleted)
        }
    }

    // MARK: The list before every request, and removals mid-connection

    func testRemovedMidConnectionTheNextRequestGets403AndTheConnectionCloses() throws {
        // A connection that slipped through (nobody called reauthorize yet) gets the generic 403 on its next request.
        let h = try Harness().connectTLS(as: certs.iPad)
        XCTAssertEqual(roundTrip(h)?.status, 200)
        XCTAssertTrue(h.server.isActive, "kept alive")

        h.authorizer.remove(certs.iPad)
        h.send(h.get("/next"))
        let response = try XCTUnwrap(h.responses().first)
        XCTAssertEqual(response.status, 403)
        XCTAssertEqual(response.header("connection"), "close")
        XCTAssertTrue(response.body.contains("removed or never enrolled"), response.body)
        XCTAssertEqual(h.connector.channels.count, 1, "the second request never reached the upstream")
        XCTAssertFalse(h.server.isActive)
        XCTAssertEqual(h.log.events(.request).last?.reason, "device not enrolled")
    }

    func testExpiredMidConnectionTheNextRequestGets403() throws {
        let h = try Harness().connectTLS(as: certs.iPad)
        XCTAssertEqual(roundTrip(h)?.status, 200)
        h.authorizer.expire(certs.iPad)
        h.send(h.get("/next"))
        XCTAssertEqual(h.responses().first?.status, 403)
        XCTAssertFalse(h.server.isActive)
        XCTAssertEqual(h.log.events(.request).last?.reason, "device expired")
    }

    func testARemovalClosesAnIdleKeepAliveConnection() throws {
        let h = try Harness().connectTLS(as: certs.iPad)
        XCTAssertEqual(roundTrip(h)?.status, 200)
        XCTAssertTrue(h.server.isActive, "idle, kept alive")
        h.authorizer.remove(certs.iPad)
        XCTAssertEqual(h.engine.reauthorizeConnections(), 1)
        h.pump()
        XCTAssertFalse(h.server.isActive, "closed at once, with no request to notice it")
        XCTAssertEqual(h.registry.count, 0)
    }

    func testARemovalDropsAnOpenStream() throws {
        let h = try Harness().connectTLS(as: certs.iPad)
        h.send(h.get("/api/stream", headers: ["Accept: text/event-stream"]))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n")
        XCTAssertTrue(h.receivedText().contains("data: 1"))
        h.authorizer.remove(certs.iPad)
        XCTAssertEqual(h.engine.reauthorizeConnections(), 1)
        h.pump()
        XCTAssertFalse(h.server.isActive)
        XCTAssertFalse(h.upstream()?.isActive ?? true, "the upstream side closes with it")
    }

    func testReauthorizingClosesOnlyTheRemovedDevicesConnections() throws {
        let iPad = try Harness().connectTLS(as: certs.iPad)
        let iPadAgain = try Harness(sharing: iPad).connectTLS(as: certs.iPad)
        let iPhone = try Harness(sharing: iPad).connectTLS(as: certs.iPhone)
        XCTAssertEqual(iPad.registry.count, 3)
        iPad.authorizer.remove(certs.iPad)
        XCTAssertEqual(iPad.engine.reauthorizeConnections(), 2)
        iPad.pump()
        iPadAgain.pump()
        iPhone.pump()
        XCTAssertFalse(iPad.server.isActive)
        XCTAssertFalse(iPadAgain.server.isActive)
        XCTAssertTrue(iPhone.server.isActive)
        XCTAssertEqual(iPad.registry.count, 1)
        XCTAssertEqual(iPad.engine.reauthorizeConnections(), 0, "nothing more to close")
    }

    func testAReauthorizationLeavesTheSetupPortsUnknownCertificatesAlone() throws {
        let iPad = try Harness().connectTLS(as: certs.iPad)
        func setup() throws -> Harness {
            try Harness(service: Harness.service { $0.target = .local(FakeResponder()) }, mode: .optional, sharing: iPad)
        }
        let reEnrolling = try setup().connectTLS(as: certs.unenrolled)
        let enrolledOnSetup = try setup().connectTLS(as: certs.iPad)
        let anonymous = try setup().connectTLS(as: nil)
        XCTAssertTrue(reEnrolling.handshakeCompleted)
        XCTAssertEqual(iPad.registry.count, 4)
        iPad.authorizer.remove(certs.iPad)
        XCTAssertEqual(iPad.engine.reauthorizeConnections(), 2, "the removed device's, on both ports")
        for h in [iPad, reEnrolling, enrolledOnSetup, anonymous] { h.pump() }
        XCTAssertFalse(iPad.server.isActive)
        XCTAssertFalse(enrolledOnSetup.server.isActive)
        XCTAssertTrue(reEnrolling.server.isActive, "a device re-enrolling with an old identity keeps its setup connection")
        XCTAssertTrue(anonymous.server.isActive)
    }

    // MARK: The handshake deadline

    func testTheHandshakeTimesOutAt120Seconds() throws {
        // The device starts a handshake and then stalls (Safari's certificate sheet is up).
        let h = try Harness()
        try h.connectTLS(as: certs.iPad, pump: false)
        h.loop.run()
        let hello = try XCTUnwrap(h.client.readOutbound(as: ByteBuffer.self))
        try h.server.writeInbound(hello)
        h.loop.run()
        h.loop.advanceTime(by: .seconds(119))
        XCTAssertTrue(h.server.isActive, "still waiting at 119 s")
        h.loop.advanceTime(by: .seconds(1))
        XCTAssertFalse(h.server.isActive, "closed at 120 s")
        XCTAssertEqual(h.log.events(.handshakeTimedOut).count, 1)
    }

    func testAConnectionThatSendsNothingTimesOutAt120Seconds() throws {
        let h = try Harness()
        h.loop.advanceTime(by: .seconds(119))
        XCTAssertTrue(h.server.isActive)
        h.loop.advanceTime(by: .seconds(1))
        XCTAssertFalse(h.server.isActive)
    }

    func testACompletedHandshakeCancelsTheDeadline() throws {
        let h = try Harness().connectTLS()
        h.loop.advanceTime(by: .seconds(100))
        XCTAssertTrue(h.server.isActive)
        h.send(h.get("/"))  // a request at 100 s restarts the idle clock
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        h.advance(.seconds(100))
        XCTAssertTrue(h.server.isActive, "200 s after accept, 100 s idle")
        h.advance(.seconds(20))  // pumped, so the TLS close (close_notify both ways) completes
        XCTAssertFalse(h.server.isActive, "closed after 120 s idle")
    }

    // MARK: The policy on its own

    func testThePolicy() throws {
        let policy = try ClientCertificatePolicy(deviceSigner: certs.deviceSigner)
        let authorizer = FakeAuthorizer()
        authorizer.enroll(certs.iPad, id: "a", name: "My iPad")
        authorizer.enroll(certs.iPhone, id: "b", name: "My iPhone")
        authorizer.expire(certs.iPhone)
        func check(_ identity: Identity, strict: Bool = true, now: Date = Date())
            -> Result<CertificateFingerprint, ClientCertificateRejection>
        {
            policy.evaluate(leafDER: identity.der, now: now, authorizer: authorizer, requireAuthorized: strict)
        }
        func check(der: [UInt8]) -> Result<CertificateFingerprint, ClientCertificateRejection> {
            policy.evaluate(leafDER: der, now: Date(), authorizer: authorizer, requireAuthorized: false)
        }
        XCTAssertEqual(try check(certs.iPad).get(), certs.iPad.fingerprint)
        XCTAssertEqual(check(certs.iPhone), .failure(.deviceExpired))
        XCTAssertEqual(try check(certs.iPhone, strict: false).get(), certs.iPhone.fingerprint)
        XCTAssertEqual(check(certs.unenrolled), .failure(.notEnrolled))
        XCTAssertEqual(try check(certs.unenrolled, strict: false).get(), certs.unenrolled.fingerprint)
        XCTAssertEqual(check(certs.stranger, strict: false), .failure(.notIssuedByDeviceSigner))
        XCTAssertEqual(check(certs.forged, strict: false), .failure(.badSignature))
        XCTAssertEqual(check(certs.expired, strict: false), .failure(.expired))
        XCTAssertEqual(check(certs.fromServerCA, strict: false), .failure(.notIssuedByDeviceSigner))
        XCTAssertEqual(check(certs.server, strict: false), .failure(.notIssuedByDeviceSigner))
        XCTAssertEqual(check(der: try certs.ca1.derBytes()), .failure(.notIssuedByDeviceSigner))
        XCTAssertEqual(check(der: try certs.deviceSigner.derBytes()), .failure(.isTheDeviceSigner))
        XCTAssertEqual(check(der: [0x30, 0x03, 0x02, 0x01, 0x00]), .failure(.unparsable))
        XCTAssertEqual(check(certs.iPad, now: Date().addingTimeInterval(-86400)), .failure(.notYetValid))

        XCTAssertEqual(
            policy.evaluate(peerChain: [], now: Date(), authorizer: authorizer, requireAuthorized: false),
            .failure(.noCertificate))
        XCTAssertEqual(
            try policy.evaluate(
                peerChain: [certs.iPad.nioCertificate, certs.stranger.nioCertificate], now: Date(),
                authorizer: authorizer, requireAuthorized: true
            ).get(),
            certs.iPad.fingerprint, "only the leaf counts")

        let withSAN = try certs.handmadeClient("SAN") {
            Critical(BasicConstraints.notCertificateAuthority)
            try ExtendedKeyUsage([.clientAuth])
            SubjectAlternativeNames([.dnsName("ipad.sll.invalid")])
        }
        XCTAssertEqual(check(withSAN, strict: false), .failure(.hasNames))
        let noBasicConstraints = try certs.handmadeClient("No BC") { try ExtendedKeyUsage([.clientAuth]) }
        XCTAssertEqual(check(noBasicConstraints, strict: false), .failure(.isACertificateAuthority))
        let aCA = try certs.handmadeClient("CA") {
            Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
            try ExtendedKeyUsage([.clientAuth])
        }
        XCTAssertEqual(check(aCA, strict: false), .failure(.isACertificateAuthority))
        let serverOnly = try certs.handmadeClient("Server") {
            Critical(BasicConstraints.notCertificateAuthority)
            try ExtendedKeyUsage([.serverAuth])
        }
        XCTAssertEqual(check(serverOnly, strict: false), .failure(.noClientAuth))
        let noEKU = try certs.handmadeClient("No EKU") { Critical(BasicConstraints.notCertificateAuthority) }
        XCTAssertEqual(check(noEKU, strict: false), .failure(.noClientAuth))
        let keyAgreementOnly = try certs.handmadeClient("KA") {
            Critical(BasicConstraints.notCertificateAuthority)
            Critical(KeyUsage(keyAgreement: true))
            try ExtendedKeyUsage([.clientAuth])
        }
        XCTAssertEqual(check(keyAgreementOnly, strict: false), .failure(.noDigitalSignature))
        let unknownCritical = try certs.handmadeClient("Odd") {
            Critical(BasicConstraints.notCertificateAuthority)
            try ExtendedKeyUsage([.clientAuth])
            Certificate.Extension(oid: [1, 2, 3, 4], critical: true, value: [0x05, 0x00])
        }
        XCTAssertEqual(check(unknownCritical, strict: false), .failure(.unknownCriticalExtension))
    }
}

/// Reads TLS 1.2 records off the wire.
enum TLSWire {
    /// The DER names in the server's CertificateRequest (handshake type 13), or nil if there's none in the plaintext
    /// part of the flight.
    static func requestedCANames(in flight: [UInt8]) -> [[UInt8]]? {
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
}
