// A CA's server certificate, event by event on a virtual clock (docs/DESIGN.md 3's reissue table): a new address
// reissues at once, an address that goes away doesn't, a reissue drops what wasn't seen for 24 hours, the sightings
// survive a restart, and age, expiry, another issuer or a name outside the ranges reissue.

import Crypto
import Foundation
@testable import SLLCerts
import SLLCore
import X509
import XCTest

final class ServerCertificatesTests: XCTestCase {
    typealias F = CertFixtures

    /// The daemon's side, in memory: one CA, its certificate, its sightings, and a clock.
    final class Mac {
        let ca: ServerCA
        var identity: ServerIdentity?
        var sightings = AddressSightings()
        var clock: Date
        var issued = 0
        var lastReasons: [ReissueReason] = []

        init(ca: ServerCA, at clock: Date) {
            self.ca = ca
            self.clock = clock
        }

        /// The network changed: these addresses are trusted now. Returns whether a certificate was issued.
        @discardableResult
        func look(_ present: [IPv4Address], after hours: Double = 0) throws -> Bool {
            clock = clock.addingTimeInterval(hours * 3600)
            let update = try ServerCertificates.update(current: identity, ca: ca, present: present, sightings: &sightings, now: clock)
            identity = update.identity
            lastReasons = update.reasons
            if update.issued { issued += 1 }
            return update.issued
        }

        var names: [IPv4Address] { identity?.addresses ?? [] }
    }

    let wifi = F.ip("10.20.30.15")
    let ethernet = F.ip("10.20.40.15")
    let newLease = F.ip("10.20.40.77")

    func testTheReissueTableEventByEvent() throws {
        let mac = Mac(ca: try F.ca(1, [F.subnetA, F.subnetB]), at: F.now)

        // Trusted at the office with both connected: one certificate naming both, before the listeners open.
        XCTAssertTrue(try mac.look([wifi, ethernet]))
        XCTAssertEqual(mac.lastReasons, [.none])
        XCTAssertEqual(mac.names, [wifi, ethernet])

        // Ethernet unplugged for half an hour, then back: nothing issued either time.
        XCTAssertFalse(try mac.look([wifi], after: 0.5))
        XCTAssertFalse(try mac.look([wifi, ethernet], after: 0.5))
        XCTAssertEqual(mac.issued, 1)

        // A meeting room: Wi-Fi only, for two days. Still nothing: an address that goes away is no reason.
        XCTAssertFalse(try mac.look([wifi], after: 1))
        XCTAssertFalse(try mac.look([wifi], after: 47))
        XCTAssertEqual(mac.names, [wifi, ethernet], "the old certificate still names it")

        // Back at the desk, a new DHCP lease on Ethernet: reissued at once. The Ethernet address last seen two days
        // ago is dropped; Wi-Fi, present, stays.
        XCTAssertTrue(try mac.look([wifi, newLease], after: 1))
        XCTAssertEqual(mac.lastReasons, [.newAddresses([newLease])])
        XCTAssertEqual(mac.names, [wifi, newLease])
        XCTAssertNil(mac.sightings.lastSeen(ethernet), "forgotten once dropped")

        // The old lease comes back within the day, the new one goes away for an hour: the reissue for the old one keeps
        // the new one, seen an hour ago.
        XCTAssertTrue(try mac.look([wifi, ethernet], after: 1))
        XCTAssertEqual(mac.names, [wifi, ethernet, newLease])
        XCTAssertEqual(mac.issued, 3)
    }

    func testAnAddressOutsideTheCAsRangesIsntItsBusiness() throws {
        let mac = Mac(ca: try F.ca(1, [F.subnetA]), at: F.now)
        XCTAssertTrue(try mac.look([wifi, ethernet]))
        XCTAssertEqual(mac.names, [wifi], "Ethernet's subnet is another CA's, or none's")
        XCTAssertFalse(try mac.look([wifi, ethernet, F.ip("192.168.1.20")], after: 1))
        XCTAssertEqual(mac.sightings.addresses.map(\.address), [wifi])
    }

    func testNothingIsIssuedUntilAnAddressIsPresent() throws {
        let mac = Mac(ca: try F.ca(1, [F.subnetC]), at: F.now)
        XCTAssertFalse(try mac.look([wifi]))
        XCTAssertNil(mac.identity)
        XCTAssertTrue(try mac.look([F.hostC], after: 1))
        // Gone again: the certificate stays, as it is.
        let before = try XCTUnwrap(mac.identity?.certificate)
        XCTAssertFalse(try mac.look([], after: 1))
        XCTAssertEqual(mac.identity?.certificate, before)
    }

    func testTheSightingsSurviveARestart() throws {
        let root = F.folder()
        defer { try? FileManager.default.removeItem(at: root) }
        let store = StateStore(paths: StatePaths(directory: root, logDirectory: root.appendingPathComponent("logs")))
        try store.ensureFolders()
        let ca = try F.ca(1, [F.subnetA, F.subnetB])
        let mac = Mac(ca: ca, at: F.now)
        try mac.look([wifi, ethernet])
        try mac.look([wifi], after: 10)  // Ethernet last seen 10 hours ago
        try store.writeAddresses(mac.sightings, ca: 1)
        try store.writeText(try XCTUnwrap(mac.identity).certificate.pem(), to: store.paths.serverCertificate(1))
        try store.writeText(try XCTUnwrap(mac.identity).privateKeyPEM, to: store.paths.serverKey(1))

        // The daemon restarts: what it reads back decides as before.
        let restarted = Mac(ca: ca, at: mac.clock)
        restarted.sightings = try store.readAddresses(ca: 1)
        restarted.identity = try ServerIdentity(
            certificatePEM: try XCTUnwrap(try store.readText(store.paths.serverCertificate(1))),
            keyPEM: try XCTUnwrap(try store.readText(store.paths.serverKey(1))))
        XCTAssertEqual(restarted.sightings, mac.sightings)
        XCTAssertFalse(try restarted.look([wifi]), "a restart is no reason to reissue")
        XCTAssertTrue(try restarted.look([wifi, newLease], after: 1))
        XCTAssertEqual(restarted.names, [wifi, ethernet, newLease], "Ethernet seen 11 hours ago, before the restart: kept")
    }

    func testAgeExpiryAndValidity() throws {
        let mac = Mac(ca: try F.ca(1, [F.subnetA]), at: F.now)
        try mac.look([wifi])
        XCTAssertFalse(try mac.look([wifi], after: 24 * 299))
        XCTAssertTrue(try mac.look([wifi], after: 24))
        XCTAssertEqual(mac.lastReasons, [.aged])
        let cert = try XCTUnwrap(mac.identity?.certificate)
        let later = cert.notValidAfter
        XCTAssertEqual(
            ServerCertificates.reissueReasons(current: cert, ca: mac.ca, present: [wifi], now: later), [.aged, .expired])
        XCTAssertEqual(
            ServerCertificates.reissueReasons(current: cert, ca: mac.ca, present: [wifi], now: cert.notValidBefore.addingTimeInterval(-1)),
            [.notYetValid])
    }

    func testAnotherIssuersCertificateOrForeignNamesAreReissued() throws {
        let ca = try F.ca(1, [F.subnetA])
        let other = try F.ca(2, [F.subnetA])
        let theirs = try ServerCertificates.issue(ca: other, addresses: [wifi], now: F.now)
        XCTAssertEqual(ServerCertificates.reissueReasons(current: theirs.certificate, ca: ca, present: [wifi], now: F.now), [.otherIssuer])
        // A certificate of this CA's that names an address outside its ranges, or a DNS name: built by hand.
        let key = P256.Signing.PrivateKey()
        for (ipv4, dns) in [([wifi, ethernet], [String]()), ([wifi], ["mac.sll.invalid"])] {
            let odd = try Templates.serverLeaf(
                hostLabel: F.hostLabel, publicKey: .init(key.publicKey), ipv4: ipv4, dns: dns, issuer: ca.issuer, now: F.now)
            XCTAssertEqual(ServerCertificates.reissueReasons(current: odd, ca: ca, present: [wifi], now: F.now), [.outsideRanges])
        }
        // A replaced CA: its successor issues its own, at its first look.
        let mac = Mac(ca: try F.ca(3, [F.subnetA, F.subnetB]), at: F.now)
        mac.identity = theirs
        XCTAssertTrue(try mac.look([wifi]))
        XCTAssertEqual(mac.lastReasons, [.otherIssuer])
    }

    func testAStoredKeyMustBeTheCertificates() throws {
        let ca = try F.ca(1, [F.subnetA])
        let a = try ServerCertificates.issue(ca: ca, addresses: [wifi], now: F.now)
        let b = try ServerCertificates.issue(ca: ca, addresses: [wifi], now: F.now)
        XCTAssertNotEqual(a.privateKeyPEM, b.privateKeyPEM, "a fresh key at each issuance")
        XCTAssertThrowsError(try ServerIdentity(certificatePEM: try a.certificate.pem(), keyPEM: b.privateKeyPEM)) {
            XCTAssertEqual($0 as? CAError, .keyMismatch)
        }
    }
}
