// EnrollmentSetup and SetupContext on their own, without the engine: starting, the context's CAs, the deadlines in
// order, the progress as JSON, and the default offload on a thread of its own.

import Foundation
import NIOCore
import NIOEmbedded
import NIOPosix
import SLLCerts
import SLLCore
@testable import SLLWeb
import XCTest

final class SetupStateTests: XCTestCase {
    let mac = MacFixture.shared

    func setup(_ clock: TestClock, events: RecordingEvents = RecordingEvents(), issuer: FakeIssuer? = nil)
        -> EnrollmentSetup
    {
        EnrollmentSetup(
            issuer: issuer ?? FakeIssuer(mac: mac, authorizer: FakeAuthorizer()), events: events,
            now: { clock.now }, offload: { $0() })
    }

    // MARK: The context

    func testTheContextHoldsEachCAWithItsProfileAndFindsTheCovering() throws {
        let context = try mac.context()
        XCTAssertEqual(context.cas.map(\.number), [1, 2])
        XCTAssertEqual(context.homePort, 8443)
        let ca1 = try XCTUnwrap(context.ca(number: 1))
        XCTAssertEqual(ca1.name, "Example MacBook Pro, SLL CA 1")
        XCTAssertEqual(ca1.ranges.map(\.description), ["10.20.30.0/23", "10.20.40.0/23"])
        XCTAssertEqual(ca1.fingerprint, mac.ca1.fingerprint)
        XCTAssertEqual(ca1.profile, try Profiles.caProfile(ca: mac.ca1, hostID: mac.hostID))
        XCTAssertEqual(context.covering(MacFixture.wifi)?.number, 1)
        XCTAssertEqual(context.covering(MacFixture.ethernet)?.number, 1)
        XCTAssertEqual(context.covering(MacFixture.office)?.number, 2)
        XCTAssertNil(context.covering(MacFixture.uncovered))
        XCTAssertNil(context.ca(number: 3))
        // Given in any order, kept by number.
        XCTAssertEqual(try mac.context(cas: [mac.ca2, mac.ca1]).cas.map(\.number), [1, 2])
    }

    func testTheContextRefusesARetiredCAOverlappingCAsAndABadHostID() throws {
        let overlapping = try ServerCA.create(
            record: CARecord(number: 3, ranges: [MacFixture.cidr("10.20.30.0/24")]), hostLabel: mac.hostLabel,
            key: SoftwareSigningKey())
        XCTAssertThrowsError(try mac.context(cas: [mac.ca1, overlapping])) {
            XCTAssertEqual($0 as? CASetError, .overlap(1, 3))
        }
        let retired = try ServerCA.create(
            record: CARecord(number: 4, ranges: [MacFixture.cidr("10.20.80.0/24")], retired: true),
            hostLabel: mac.hostLabel, key: SoftwareSigningKey())
        XCTAssertThrowsError(try mac.context(cas: [mac.ca1, retired])) { XCTAssertEqual($0 as? CASetError, .retired(4)) }
        XCTAssertThrowsError(try SetupContext(hostLabel: mac.hostLabel, hostID: "not a host id", cas: [mac.ca1]))
    }

    // MARK: Starting

    func testASetupStartsOnlyWhereACACovers() throws {
        let clock = TestClock()
        let events = RecordingEvents()
        let s = setup(clock, events: events)
        XCTAssertNil(s.progress)
        XCTAssertFalse(s.isOpen)
        XCTAssertNil(s.address)
        XCTAssertNil(s.nextDeadline)
        let code = EnrollmentCode.random()
        XCTAssertThrowsError(try s.start(codeSHA256: code.sha256, address: MacFixture.uncovered, context: try mac.context())) {
            XCTAssertEqual($0 as? SetupStartError, .noCACovers(MacFixture.uncovered))
        }
        XCTAssertNil(s.progress, "nothing started")
        XCTAssertThrowsError(try s.start(
            codeSHA256: code.sha256, address: MacFixture.office, context: try mac.context(cas: [mac.ca1])))

        let progress = try s.start(codeSHA256: code.sha256, address: MacFixture.office, context: try mac.context())
        XCTAssertEqual(progress.address, "10.20.60.9")
        XCTAssertEqual(progress.stage, .open)
        XCTAssertEqual(progress.expires, clock.now.addingTimeInterval(600))
        XCTAssertEqual(progress.wrongCodes, 0)
        XCTAssertNil(progress.redeemedBy)
        XCTAssertNil(progress.device)
        XCTAssertFalse(progress.installed)
        XCTAssertNil(progress.closed)
        XCTAssertTrue(progress.id.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil, progress.id)
        XCTAssertTrue(s.isOpen)
        XCTAssertEqual(s.address, MacFixture.office)
        XCTAssertEqual(events.all, [])

        // A failed start leaves the open setup alone.
        XCTAssertThrowsError(try s.start(codeSHA256: code.sha256, address: MacFixture.uncovered, context: try mac.context()))
        XCTAssertEqual(s.progress?.id, progress.id)
        XCTAssertTrue(s.isOpen)
    }

    func testAnExpiredSetupThatIsReplacedSaysExpiredOnce() throws {
        let clock = TestClock()
        let events = RecordingEvents()
        let s = setup(clock, events: events)
        try s.start(codeSHA256: EnrollmentCode.random().sha256, address: MacFixture.wifi, context: try mac.context())
        clock.advance(601)
        try s.start(codeSHA256: EnrollmentCode.random().sha256, address: MacFixture.wifi, context: try mac.context())
        XCTAssertEqual(events.all, [.closed(.expired)])
        XCTAssertTrue(s.isOpen)
    }

    // MARK: Deadlines

    func testTheDeadlinesInOrder() throws {
        let clock = TestClock()
        let events = RecordingEvents()
        let issuer = FakeIssuer(mac: mac, authorizer: FakeAuthorizer())
        let s = setup(clock, events: events, issuer: issuer)
        let code = EnrollmentCode.random()
        try s.start(codeSHA256: code.sha256, address: MacFixture.wifi, context: try mac.context())
        let t0 = clock.now
        XCTAssertEqual(s.nextDeadline, t0.addingTimeInterval(600), "10 minutes unredeemed")

        clock.advance(60)
        let outcome = s.redeem(
            .init(code: code.base64url, name: "My iPad", model: "iPad", from: MacFixture.device, replaces: nil))
        guard case .redeemed(let redeemed) = outcome else { return XCTFail("\(outcome)") }
        XCTAssertEqual(s.nextDeadline, t0.addingTimeInterval(360), "5 minutes to approve")

        clock.advance(40)
        XCTAssertTrue(s.approve())
        XCTAssertEqual(s.nextDeadline, t0.addingTimeInterval(700), "10 minutes from the approval to fetch the profile")

        clock.advance(60)
        guard case .profile = s.takeProfile(ticket: redeemed.ticket, from: MacFixture.device) else { return XCTFail() }
        XCTAssertEqual(s.nextDeadline, t0.addingTimeInterval(760), "10 minutes to sign in")

        clock.advance(10)
        let device = try XCTUnwrap(issuer.contents.enrolled.first)
        s.certificateSeen(device.fingerprint, port: 8443)
        s.certificateSeen(device.fingerprint, port: 4280)
        XCTAssertEqual(s.nextDeadline, t0.addingTimeInterval(200), "30 s of grace")
        XCTAssertEqual(events.all.filter { if case .firstSeen = $0 { return true } else { return false } },
                       [.firstSeen(port: 8443)], "the first sign-in only")

        clock.advance(30)
        XCTAssertNotNil(s.nextDeadline, "nobody checked yet")
        s.checkDeadlines()
        XCTAssertNil(s.nextDeadline)
        XCTAssertEqual(events.all.last, .closed(.enrolled))
        XCTAssertEqual(s.progress?.stage, .closed)
    }

    func testAnUnredeemedSetupClosesWithoutARequest() throws {
        let clock = TestClock()
        let events = RecordingEvents()
        let s = setup(clock, events: events)
        try s.start(codeSHA256: EnrollmentCode.random().sha256, address: MacFixture.wifi, context: try mac.context())
        clock.advance(599)
        s.checkDeadlines()
        XCTAssertTrue(s.isOpen)
        clock.advance(1)
        s.checkDeadlines()
        XCTAssertEqual(events.all, [.closed(.expired)])
        XCTAssertNil(s.nextDeadline)
        XCTAssertNil(s.address)
    }

    func testAnIssuerTooSlowClosesTheSetup() throws {
        let clock = TestClock()
        let events = RecordingEvents()
        let later = LaterJobs()
        let s = EnrollmentSetup(
            issuer: FakeIssuer(mac: mac, authorizer: FakeAuthorizer()), events: events, now: { clock.now },
            offload: { later.append($0) })
        let code = EnrollmentCode.random()
        try s.start(codeSHA256: code.sha256, address: MacFixture.wifi, context: try mac.context())
        guard case .redeemed(let redeemed) = s.redeem(
            .init(code: code.base64url, name: "My iPad", model: "iPad", from: MacFixture.device, replaces: nil))
        else { return XCTFail("redeemed") }
        XCTAssertTrue(s.approve())
        XCTAssertEqual(s.nextDeadline, clock.now.addingTimeInterval(120), "120 s to issue")
        clock.advance(120)
        s.checkDeadlines()
        XCTAssertEqual(events.all.last, .closed(.enrollmentFailed))
        later.drain()
        XCTAssertEqual(s.takeProfile(ticket: redeemed.ticket, from: MacFixture.device), .closed, "no profile")
        XCTAssertNil(s.progress?.device)
    }

    // MARK: The progress

    func testTheProgressAsJSON() throws {
        let clock = TestClock(Date(timeIntervalSince1970: 1_798_099_200))
        let s = setup(clock)
        let code = EnrollmentCode.random()
        try s.start(codeSHA256: code.sha256, address: MacFixture.wifi, context: try mac.context())
        _ = s.redeem(.init(code: "wrong", name: "x", model: "iPad", from: MacFixture.device, replaces: nil))
        _ = s.redeem(.init(code: code.base64url, name: "My iPad", model: "iPad", from: MacFixture.device, replaces: nil))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let progress = try XCTUnwrap(s.progress)
        let json = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: try encoder.encode(progress)) as? [String: Any])
        XCTAssertEqual(Set(json.keys), ["id", "address", "expires", "stage", "wrong_codes", "redeemed_by", "installed"],
                       "no device before the approval")
        XCTAssertEqual(json["address"] as? String, "10.20.30.15")
        XCTAssertEqual(json["expires"] as? String, "2026-12-24T08:10:00Z")
        XCTAssertEqual(json["stage"] as? String, "redeemed")
        XCTAssertEqual(json["wrong_codes"] as? Int, 1)
        XCTAssertEqual(json["redeemed_by"] as? [String: String], ["name": "My iPad", "model": "iPad", "from": "10.20.30.40"])
        XCTAssertEqual(json["installed"] as? Bool, false)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        XCTAssertEqual(try decoder.decode(SetupProgress.self, from: try encoder.encode(progress)), progress)

        XCTAssertTrue(s.approve())
        let approved = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: try encoder.encode(s.progress)) as? [String: Any])
        XCTAssertEqual(approved["stage"] as? String, "approved")
        XCTAssertNotNil(approved["device"] as? String)

        s.cancel(.windowClosed)
        let closed = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: try encoder.encode(s.progress)) as? [String: Any])
        XCTAssertEqual(closed["closed"] as? String, "window_closed")
        XCTAssertEqual(closed["stage"] as? String, "closed")
    }

    func testTheCloseReasonsAndStagesSpellings() {
        let reasons: [SetupCloseReason] = [
            .enrolled, .cancelled, .windowClosed, .networkUntrusted, .expired, .profileNotFetched, .noSignIn,
            .tooManyWrongCodes, .enrollmentFailed, .rejected, .notApproved, .replaced, .casChanged,
        ]
        XCTAssertEqual(reasons.map(\.rawValue), [
            "enrolled", "cancelled", "window_closed", "network_untrusted", "expired", "profile_not_fetched", "no_sign_in",
            "too_many_wrong_codes", "enrollment_failed", "rejected", "not_approved", "replaced", "cas_changed",
        ])
        let stages: [SetupStage] = [.open, .caDownloaded, .caTrusted, .redeemed, .approved, .profileFetched, .closed]
        XCTAssertEqual(stages.map(\.rawValue), [
            "open", "ca_downloaded", "ca_trusted", "redeemed", "approved", "profile_fetched", "closed",
        ])
    }

    // MARK: The default offload

    /// Without an `offload`, the issuer runs on a thread of its own, named for it: never on the event loop, never on
    /// GCD's shared pool.
    func testTheIssuerRunsOnAThreadOfItsOwn() throws {
        final class ThreadNoting: EnrollmentIssuer, @unchecked Sendable {
            let inner: FakeIssuer
            var name: String?
            var isMain = true
            init(_ inner: FakeIssuer) { self.inner = inner }
            func enroll(_ request: EnrollmentRequest) throws -> EnrolledDevice {
                name = Thread.current.name
                isMain = Thread.isMainThread
                return try inner.enroll(request)
            }
        }
        let issuer = ThreadNoting(FakeIssuer(mac: mac, authorizer: FakeAuthorizer()))
        let s = EnrollmentSetup(issuer: issuer)
        let code = EnrollmentCode.random()
        try s.start(codeSHA256: code.sha256, address: MacFixture.wifi, context: try mac.context())
        let outcome = s.redeem(
            .init(code: code.base64url, name: "My iPad", model: "iPad", from: MacFixture.device, replaces: nil))
        guard case .redeemed = outcome else { return XCTFail("\(outcome)") }
        XCTAssertTrue(s.approve())
        let deadline = Date().addingTimeInterval(10)
        while s.progress?.device == nil, Date() < deadline { Thread.sleep(forTimeInterval: 0.01) }
        XCTAssertNotNil(s.progress?.device, "issued")
        XCTAssertEqual(issuer.name, "loophole: enrollment")
        XCTAssertFalse(issuer.isMain)
    }

    // MARK: Approval

    func testApprovalComesOnlyAfterRedemptionAndOnce() throws {
        let clock = TestClock()
        let events = RecordingEvents()
        let issuer = FakeIssuer(mac: mac, authorizer: FakeAuthorizer())
        let s = setup(clock, events: events, issuer: issuer)
        XCTAssertFalse(s.approve(), "no setup")
        XCTAssertFalse(s.reject())
        let code = EnrollmentCode.random()
        try s.start(codeSHA256: code.sha256, address: MacFixture.wifi, context: try mac.context())
        XCTAssertFalse(s.approve(), "not redeemed")
        XCTAssertFalse(s.reject(), "not redeemed")
        XCTAssertTrue(s.isOpen)
        guard case .redeemed(let r) = s.redeem(
            .init(code: code.base64url, name: "My iPad", model: "iPad", from: MacFixture.device, replaces: nil))
        else { return XCTFail("redeemed") }
        XCTAssertEqual(r.name, "My iPad")
        XCTAssertEqual(r.profileName, "Example MacBook Pro, SLL device (My iPad)")
        XCTAssertTrue(issuer.contents.requests.isEmpty)
        XCTAssertEqual(s.ticketStatus(r.ticket), .status(.init(approved: false, ready: false, fetched: false, installed: false)))
        XCTAssertEqual(s.ticketStatus(Token.random()), .unknown)
        XCTAssertEqual(s.takeProfile(ticket: r.ticket, from: MacFixture.device), .notReady)
        XCTAssertTrue(s.approve())
        XCTAssertFalse(s.approve())
        XCTAssertFalse(s.reject())
        XCTAssertEqual(issuer.contents.requests.count, 1)
        XCTAssertEqual(s.ticketStatus(r.ticket), .status(.init(approved: true, ready: true, fetched: false, installed: false)))
        XCTAssertEqual(events.all, [.redeemed(name: "My iPad", model: "iPad", from: MacFixture.device, caFrom: [])])
    }

    func testRejectAndNoAnswerCloseWithNothingIssued() throws {
        for reject in [true, false] {
            let clock = TestClock()
            let events = RecordingEvents()
            let issuer = FakeIssuer(mac: mac, authorizer: FakeAuthorizer())
            let s = setup(clock, events: events, issuer: issuer)
            let code = EnrollmentCode.random()
            try s.start(codeSHA256: code.sha256, address: MacFixture.wifi, context: try mac.context())
            guard case .redeemed(let r) = s.redeem(
                .init(code: code.base64url, name: "My iPad", model: "iPad", from: MacFixture.device, replaces: nil))
            else { return XCTFail("redeemed") }
            let why: SetupCloseReason
            if reject {
                XCTAssertTrue(s.reject())
                why = .rejected
            } else {
                clock.advance(299)
                s.checkDeadlines()
                XCTAssertTrue(s.isOpen)
                clock.advance(1)
                s.checkDeadlines()
                why = .notApproved
            }
            XCTAssertFalse(s.isOpen)
            XCTAssertEqual(s.progress?.closed, why)
            XCTAssertEqual(events.all.last, .closed(why))
            XCTAssertFalse(s.approve(), "\(why): too late")
            XCTAssertTrue(issuer.contents.requests.isEmpty, "\(why)")
            XCTAssertEqual(s.ticketStatus(r.ticket), .ended(why))
            XCTAssertEqual(s.takeProfile(ticket: r.ticket, from: MacFixture.device), .closed)
        }
    }
}
