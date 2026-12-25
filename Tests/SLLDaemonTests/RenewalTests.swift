// A server certificate due by the clock alone (docs/DESIGN.md 3): 300 of its 397 days, expired, or not valid yet. On a
// network that doesn't change no event comes, so the daemon's tick recomputes, and the certificate is reissued: aged,
// with the sockets left open; expired or not valid yet, with its CA's listeners and their connections reopened.

import Foundation
import NIOSSL
import SLLCerts
@testable import SLLCore
@testable import SLLDaemon
import SLLNet
import X509
import XCTest

final class CertificateRenewalTests: XCTestCase {
    let wifi = Net.wifi()
    var notes: Binding { binding(.service("notes"), wifi, port: 4280, ca: 1) }

    /// A daemon on Wi-Fi with CA 1's first certificate, and that certificate.
    func started() async throws -> (TestDaemon, Gateway, Certificate) {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi])
        let first = try XCTUnwrap(try t.serverCertificate(ca: 1))
        let open = await g.open()
        XCTAssertTrue(open.contains(notes))
        return (t, g, first)
    }

    /// The certificate the listener at `notes` presents now.
    func presented(_ g: Gateway) throws -> Certificate {
        let listener = try XCTUnwrap(g.directory.listener(for: notes))
        let der = try XCTUnwrap(listener.configuration.tls.certificateChain.first).toDERBytes()
        return try Certificate(derEncoded: der)
    }

    func testAnAgedCertificateIsRenewedOnANetworkThatDoesntChange() async throws {
        let (t, g, first) = try await started()
        // 299 days of ticks, the network the same: nothing to do.
        for _ in 0..<299 {
            t.clock.advance(86400)
            await g.tick()
        }
        XCTAssertEqual(try t.serverCertificate(ca: 1), first)
        XCTAssertTrue(t.lines("server certificate issued").count == 1, "only the first")

        // Day 300: the tick reissues, without waiting for a network event.
        t.clock.advance(86400)
        await g.tick()
        let renewed = try XCTUnwrap(try t.serverCertificate(ca: 1))
        XCTAssertNotEqual(renewed, first)
        XCTAssertEqual(Templates.ipv4Names(of: renewed), [wifi.ipv4!])
        XCTAssertEqual(renewed.notValidBefore.timeIntervalSince1970,
                       t.clock.now.addingTimeInterval(-Templates.backdating).timeIntervalSince1970, accuracy: 1, "issued now")
        XCTAssertEqual(try presented(g), renewed, "new connections present it")
        XCTAssertTrue(t.lines("server certificate issued").last?.contains("it's 300 days old") ?? false)
        XCTAssertFalse(t.factory.closedBindings.contains(notes), "aged: the sockets stay open")

        // And once is enough: the next ticks leave it alone.
        t.clock.advance(60)
        await g.tick()
        XCTAssertEqual(try t.serverCertificate(ca: 1), renewed)

        // 400 days in all, ticking: what's presented has never expired.
        for _ in 0..<100 {
            t.clock.advance(86400)
            await g.tick()
            XCTAssertLessThan(t.clock.now, try presented(g).notValidAfter)
        }
    }

    func testAnExpiredCertificateIsReplacedAndItsListenersReopen() async throws {
        let (t, g, first) = try await started()
        // The Mac asleep, or the daemon stopped, past the certificate's 397 days: the first tick after replaces it.
        t.clock.advance(398 * 86400)
        await g.tick()
        let replaced = try XCTUnwrap(try t.serverCertificate(ca: 1))
        XCTAssertNotEqual(replaced, first)
        XCTAssertLessThan(t.clock.now, replaced.notValidAfter)
        XCTAssertEqual(try presented(g), replaced)
        let line = t.lines("server certificate issued").last ?? ""
        XCTAssertTrue(line.contains("it has expired"), line)
        XCTAssertTrue(t.factory.closedBindings.contains(notes), "an expired certificate's listeners close, connections included")
        let open = await g.open()
        XCTAssertTrue(open.contains(notes), "and reopen with the new one")
    }

    func testACertificateNotValidYetIsReplaced() async throws {
        let (t, g, first) = try await started()
        // The clock set back a day: the certificate starts tomorrow, and Safari would refuse it.
        t.clock.advance(-86400)
        await g.tick()
        let replaced = try XCTUnwrap(try t.serverCertificate(ca: 1))
        XCTAssertNotEqual(replaced, first)
        XCTAssertLessThanOrEqual(replaced.notValidBefore, t.clock.now)
        XCTAssertEqual(try presented(g), replaced)
        XCTAssertTrue(t.lines("server certificate issued").last?.contains("it isn't valid yet") ?? false)
        XCTAssertTrue(t.factory.closedBindings.contains(notes))
        let open = await g.open()
        XCTAssertTrue(open.contains(notes))
    }

    func testNoAddressPresentNothingToRenew() async throws {
        let (t, g, first) = try await started()
        await g.networkChanged([])
        t.clock.advance(300 * 86400)
        await g.tick()
        XCTAssertEqual(try t.serverCertificate(ca: 1), first, "no listener of the CA's is open: the next one to open reissues")
        await g.networkChanged([wifi])
        XCTAssertNotEqual(try t.serverCertificate(ca: 1), first)
    }
}
