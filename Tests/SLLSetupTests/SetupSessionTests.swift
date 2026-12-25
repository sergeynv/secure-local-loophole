// The setup app's session and runner: the code made after Touch ID and shown only in the QR's payload, the steps, the
// address picker, the app's own timeouts, and `closed` emitted exactly once whatever closes the session.

import Foundation
import SLLCore
@testable import SLLSetup
import Synchronization
import XCTest

/// A gate that answers as told, and records what it was asked.
final class FakeGate: PresenceGate, Sendable {
    let answer: SetupAppError?
    let asked = Recorder<(String, TimeInterval)>()

    init(_ answer: SetupAppError? = nil) { self.answer = answer }

    func confirm(reason: String, timeout: TimeInterval) throws(SetupAppError) {
        asked.add((reason, timeout))
        if let answer { throw answer }
    }
}

final class SetupSessionTests: XCTestCase {
    func begin(_ request: EnrollRequest = F.request(), clock: TestClock = TestClock()) throws -> SetupSession {
        try SetupSession.begin(request, gate: FakeGate(), now: { clock.now })
    }

    func code(_ s: SetupSession) throws -> String {
        try XCTUnwrap(s.qrPayload?.components(separatedBy: "#c=").last)
    }

    /// A runner over a fresh session, recording what it emits and shows.
    func runner(_ request: EnrollRequest = F.request()) throws -> (SetupRunner, TestClock, Recorder<AppEvent>, String) {
        let clock = TestClock()
        let session = try begin(request, clock: clock)
        let emitted = Recorder<AppEvent>()
        let r = SetupRunner(session: session, now: { clock.now }, emit: { emitted.add($0) })
        return (r, clock, emitted, try code(session))
    }

    func line(_ e: DaemonEvent) -> Data { try! SetupWire.encodeLine(e) }

    // MARK: Touch ID, then the code

    func testTouchIDComesFirstThenTheCode() throws {
        let gate = FakeGate()
        let s = try SetupSession.begin(F.request(), gate: gate, now: { F.start })
        XCTAssertEqual(gate.asked.all.map(\.0), ["enroll a new device"])
        XCTAssertEqual(gate.asked.all.map(\.1), [60])
        let code = try EnrollmentCode(base64url: try self.code(s))
        XCTAssertEqual(s.started, Started(codeSHA256: code.sha256, address: F.wifi))
        XCTAssertTrue(code.matches(s.started.codeSHA256))
        XCTAssertEqual(s.secondsLeft(at: F.start), 600)

        for refusal in [SetupAppError(.denied, "authentication failed"), SetupAppError(.cancelled, "the user cancelled")] {
            XCTAssertSetupError(try SetupSession.begin(F.request(), gate: FakeGate(refusal), now: { F.start }), refusal.code)
        }
        // A bad request never reaches the sheet.
        let never = FakeGate()
        XCTAssertSetupError(try SetupSession.begin(F.request(address: F.ipad), gate: never), .badRequest)
        XCTAssertEqual(never.asked.all.count, 0)
    }

    func testTheQRPayloadsForm() throws {
        let s = try begin()
        let payload = try XCTUnwrap(s.qrPayload)
        XCTAssertTrue(payload.hasPrefix("http://10.20.30.15:9171/setup/#c="), payload)
        XCTAssertEqual(try code(s).utf8.count, 22)
        XCTAssertEqual(s.displayURL, "http://10.20.30.15:9171/setup/")
        XCTAssertEqual(payload, s.displayURL + "#c=" + (try code(s)))
        XCTAssertNotEqual(try code(s), try code(try begin()), "a fresh code each time")
        let snap = s.snapshot(at: F.start)
        XCTAssertEqual(snap.qrPayload, payload)
        XCTAssertEqual(snap.choices.map(\.title), [
            "10.20.30.15 · Office Wi-Fi (en0 · Wi-Fi)", "10.20.40.15 · office-ethernet (en8 · USB 10/100/1000 LAN)",
            "10.20.60.9 · Lab Wi-Fi (en0 · Wi-Fi)",
        ])
        XCTAssertEqual(snap.ca.name, "Example MacBook Pro, SLL CA 1")
        XCTAssertEqual(snap.ca.ranges, "10.20.30.0/23, 10.20.40.0/23")
        XCTAssertEqual(snap.ca.sha256.joined(separator: " "), F.ca1.sha256.grouped)
        XCTAssertEqual(snap.ca.sha256.map { $0.split(separator: " ").count }, [8, 8])
        XCTAssertEqual(snap.countdown, "The code is valid for 10:00")
        XCTAssertTrue(snap.canChooseAddress)
        XCTAssertEqual(snap.steps.map(\.title), [
            "CA profile downloaded", "CA trusted on the device", "Code redeemed", "Approved on this Mac",
            "Identity profile downloaded", "Enrolled",
        ])
        XCTAssertNil(snap.approval)
    }

    // MARK: The code appears nowhere but the payload

    func testTheCodeIsOnlyInThePayload() throws {
        let (r, clock, emitted, code) = try runner()
        let shown = Recorder<SetupSnapshot>()
        var snapshots: [SetupSnapshot] = []
        func look() {
            let snap = r.snapshot()
            snapshots.append(snap)
            shown.add(snap)
        }
        look()
        r.userChose(F.ethernet)
        look()
        r.receive(line(.caDownloaded))
        r.receive(line(.caTrusted))
        look()
        clock.advance(30)
        r.tick()
        look()
        r.receive(line(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.lab])))
        look()
        XCTAssertNotNil(snapshots.last?.approval, "the approval box, with its warning, holds no code either")
        XCTAssertNotNil(snapshots.last?.approval?.warning)
        r.userApproved()
        look()
        r.receive(line(.enrolled(port: 8443)))
        r.userCancelled()
        look()
        XCTAssertNotNil(snapshots.first?.qrPayload)
        for snap in snapshots {
            for text in snap.texts { XCTAssertFalse(text.contains(code), text) }
            XCTAssertFalse(snap.description.contains(code))
            XCTAssertFalse(String(reflecting: snap).contains(code))
            var dumped = ""
            dump(snap, to: &dumped)
            XCTAssertFalse(dumped.contains(code), dumped)
        }
        // What's written: `started`, then every event.
        let s = try begin()
        let sCode = try self.code(s)
        let lines = [String(decoding: try AppOutput.started(s.started).line(), as: UTF8.self)]
            + emitted.all.map { String(decoding: try! AppOutput.event($0).line(), as: UTF8.self) }
        for l in lines {
            XCTAssertFalse(l.contains(code))
            XCTAssertFalse(l.contains(sCode))
        }
        XCTAssertEqual(emitted.all, [.address(F.ethernet), .approve, .cancel, .closed(why: "cancelled")])
    }

    func testTheSessionsDescriptionsHideTheCode() throws {
        let s = try begin()
        let code = try self.code(s)
        var dumped = ""
        dump(s, to: &dumped)
        for text in [s.description, s.debugDescription, String(describing: s), String(reflecting: s), dumped, "\(s.started)"] {
            XCTAssertFalse(text.contains(code), text)
        }
        XCTAssertFalse(dumped.contains("secret"), dumped)
        XCTAssertFalse(dumped.contains("EnrollmentCode"), "no code in a mirror: \(dumped)")
        XCTAssertEqual("\(try EnrollmentCode(base64url: code))", "EnrollmentCode(redacted)")
    }

    // MARK: The address picker

    func testAnotherChoiceBeforeRedemptionMovesTheQRAndKeepsTheCode() throws {
        let (r, _, emitted, code) = try runner()
        r.userChose(F.lab)
        var snap = r.snapshot()
        XCTAssertEqual(snap.qrPayload, "http://10.20.60.9:9171/setup/#c=\(code)")
        XCTAssertEqual(snap.address, F.lab)
        XCTAssertEqual(snap.ca.name, "Example MacBook Pro, SLL CA 2", "the covering CA follows the address")
        XCTAssertEqual(snap.ca.ranges, "10.20.60.0/23")
        XCTAssertEqual(emitted.all, [.address(F.lab)])
        // The same address again, or one never offered: nothing.
        r.userChose(F.lab)
        r.userChose(F.ipad)
        XCTAssertEqual(emitted.all, [.address(F.lab)])
        // The daemon corrects it.
        r.receive(line(.address(F.wifi)))
        snap = r.snapshot()
        XCTAssertEqual(snap.qrPayload, "http://10.20.30.15:9171/setup/#c=\(code)")
        XCTAssertEqual(snap.ca.number, 1)
        XCTAssertFalse(r.isFinished)
    }

    func testNoOtherChoiceAfterRedemption() throws {
        let (r, _, emitted, _) = try runner()
        r.receive(line(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad])))
        r.userChose(F.ethernet)
        XCTAssertEqual(emitted.all, [])
        let snap = r.snapshot()
        XCTAssertEqual(snap.address, F.wifi)
        XCTAssertFalse(snap.canChooseAddress)
        var s = try begin()
        s.handle(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad]), at: F.start)
        XCTAssertSetupError(try s.choose(F.ethernet), .badRequest, "can't change now")
    }

    func testAnAddressTheWindowWasntOfferedClosesIt() throws {
        let (r, _, emitted, _) = try runner()
        r.receive(line(.address(F.ipad)))
        XCTAssertTrue(r.isFinished)
        XCTAssertNil(r.snapshot().qrPayload)
        XCTAssertEqual(emitted.all, [.closed(why: "loophole moved the setup to 10.20.30.40, which this window wasn't offered")])
    }

    // MARK: Steps and redemption

    func testTheCodeIsDroppedOnceRedeemedAndTheStepsFill() throws {
        let (r, clock, emitted, _) = try runner()
        r.receive(line(.caDownloaded))
        r.receive(line(.caTrusted))
        XCTAssertEqual(r.snapshot().steps.map(\.done), [true, true, false, false, false, false])
        XCTAssertEqual(r.snapshot().steps.map(\.title), [
            "CA profile downloaded", "CA trusted on the device", "Code redeemed", "Approved on this Mac",
            "Identity profile downloaded", "Enrolled",
        ])
        XCTAssertNotNil(r.snapshot().qrPayload)
        clock.advance(100)
        r.receive(line(.redeemed(name: "My\u{202E}iPad\n", model: "iPad", from: F.ipad, caFrom: [F.ipad])))
        var snap = r.snapshot()
        XCTAssertNil(snap.qrPayload, "no QR once redeemed")
        XCTAssertNil(snap.countdown)
        XCTAssertEqual(snap.steps[2].detail, "by “MyiPad” (iPad), from 10.20.30.40", "no format or control characters")
        XCTAssertEqual(snap.approval?.who, "“MyiPad” (iPad) redeemed the code from 10.20.30.40.")
        // A second redemption changes nothing.
        r.receive(line(.redeemed(name: "Other", model: "iPhone", from: F.lab, caFrom: [])))
        XCTAssertEqual(r.snapshot().steps[2].detail, "by “MyiPad” (iPad), from 10.20.30.40")
        // Nothing after redemption counts until the user approves.
        r.receive(line(.profileFetched))
        XCTAssertEqual(r.snapshot().steps.map(\.done), [true, true, true, false, false, false])
        r.userApproved()
        XCTAssertNil(r.snapshot().approval)
        // Past the code's expiry, an approved setup goes on.
        clock.advance(550)
        r.tick()
        XCTAssertFalse(r.isFinished)
        r.receive(line(.profileFetched))
        r.receive(line(.enrolled(port: 8443)))
        snap = r.snapshot()
        XCTAssertEqual(snap.steps.map(\.done), [true, true, true, true, true, true])
        XCTAssertEqual(snap.steps[5].detail, "its first request, on port 8443")
        clock.advance(29)
        r.tick()
        XCTAssertFalse(r.isFinished)
        clock.advance(1)
        r.tick()
        XCTAssertEqual(emitted.all, [.approve, .closed(why: "enrolled")])
        XCTAssertEqual(r.snapshot().closedLine, "Enrolled.")
    }

    func testStepsAfterRedemptionNeedARedemptionAndItsApproval() throws {
        var s = try begin()
        s.handle(.profileFetched, at: F.start)
        s.handle(.enrolled(port: 8443), at: F.start)
        XCTAssertEqual(s.done, [])
        XCTAssertNotNil(s.qrPayload)
        XCTAssertSetupError(try s.approve(at: F.start), .badRequest, "no redemption to approve")
        XCTAssertSetupError(try s.reject(), .badRequest, "no redemption to reject")
        s.handle(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad]), at: F.start)
        s.handle(.profileFetched, at: F.start)
        s.handle(.enrolled(port: 8443), at: F.start)
        XCTAssertEqual(s.done, [.codeRedeemed], "not approved yet")
        XCTAssertTrue(s.awaitsDecision)
    }

    func testTheIdentityProfileMustFollowWithinTenMinutesOfTheApproval() throws {
        let (r, clock, emitted, _) = try runner()
        clock.advance(100)
        r.receive(line(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad])))
        clock.advance(200)
        r.userApproved()
        clock.advance(599)
        r.tick()
        XCTAssertFalse(r.isFinished)
        clock.advance(1)
        r.tick()
        XCTAssertEqual(emitted.all, [.approve, .closed(why: "the identity profile wasn't downloaded within 10 minutes")])
    }

    // MARK: Approve or Reject

    func testTheWindowAsksOnlyAfterRedemptionAndTakesOneAnswer() throws {
        let (r, _, emitted, _) = try runner()
        XCTAssertNil(r.snapshot().approval)
        r.userApproved()
        r.userRejected()
        XCTAssertEqual(emitted.all, [], "nothing to answer before redemption")

        r.receive(line(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad])))
        let asked = try XCTUnwrap(r.snapshot().approval)
        XCTAssertEqual(asked.who, "“My iPad” (iPad) redeemed the code from 10.20.30.40.")
        XCTAssertEqual(asked.downloads, "The CA profile was downloaded from 10.20.30.40.")
        XCTAssertNil(asked.warning, "the one address that downloaded the CA profile redeemed")
        XCTAssertEqual(asked.countdown, "Approve or reject within 5:00")
        XCTAssertTrue(r.snapshot().texts.contains(SetupSnapshot.approvalTitle))

        r.userApproved()
        r.userApproved()
        r.userRejected()
        XCTAssertEqual(emitted.all, [.approve], "one answer")
        XCTAssertNil(r.snapshot().approval)
        XCTAssertTrue(r.snapshot().steps[3].done)
        XCTAssertFalse(r.isFinished)
    }

    func testRejectEmitsRejectThenClosed() throws {
        let (r, _, emitted, _) = try runner()
        r.receive(line(.redeemed(name: "Not mine", model: "iPhone", from: F.lab, caFrom: [F.ipad])))
        r.userRejected()
        XCTAssertEqual(emitted.all, [.reject, .closed(why: SetupSession.rejectedReason)])
        let snap = r.snapshot()
        XCTAssertNil(snap.approval)
        XCTAssertEqual(snap.closedLine, "This setup has ended: rejected on this Mac.")
        XCTAssertFalse(snap.steps[3].done)
        r.userApproved()
        r.receive(line(.profileFetched))
        XCTAssertEqual(emitted.all.count, 2, "nothing after the end")
    }

    func testNoAnswerWithinFiveMinutesClosesTheSetup() throws {
        let (r, clock, emitted, _) = try runner()
        clock.advance(100)
        r.receive(line(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad])))
        clock.advance(61)
        r.tick()
        XCTAssertEqual(r.snapshot().approval?.countdown, "Approve or reject within 3:59")
        clock.advance(238)
        r.tick()
        XCTAssertFalse(r.isFinished)
        clock.advance(1)
        r.tick()
        XCTAssertEqual(emitted.all, [.closed(why: "nobody approved the device within 5 minutes")])
        r.userApproved()
        XCTAssertEqual(emitted.all.count, 1, "too late")
    }

    func testTheWarningWhenTheRedeemerIsntTheOneAddressThatDownloadedTheCAProfile() throws {
        func redemption(_ caFrom: [IPv4Address]) -> SetupSession.Redemption {
            SetupSession.Redemption(name: "My iPad", model: "iPad", from: F.ipad, caFrom: caFrom, at: F.start)
        }
        XCTAssertNil(redemption([F.ipad]).warning)
        XCTAssertEqual(
            redemption([]).warning,
            "No device downloaded the CA profile during this setup. Approve only if this device already trusts the CA "
                + "because it's enrolling again.")
        XCTAssertEqual(
            redemption([F.lab]).warning,
            "The CA profile was downloaded from 10.20.60.9, not from 10.20.30.40. Reject unless you know why.")
        XCTAssertEqual(
            redemption([F.ipad, F.lab]).warning,
            "The CA profile was downloaded from 2 addresses: 10.20.30.40, 10.20.60.9. Reject unless you know why.")

        // In the window: the box says where the CA profile came from, and warns.
        let (r, _, _, _) = try runner()
        r.receive(line(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [])))
        let asked = try XCTUnwrap(r.snapshot().approval)
        XCTAssertEqual(asked.downloads, "No address downloaded the CA profile during this setup.")
        XCTAssertEqual(asked.warning, redemption([]).warning)
        XCTAssertTrue(r.snapshot().texts.contains(asked.warning!))
    }

    // MARK: The app's own expiry

    func testWithNoRedemptionTheCodeExpires() throws {
        let (r, clock, emitted, _) = try runner(F.request(expiresIn: 120))
        clock.advance(61)
        r.tick()
        XCTAssertEqual(r.snapshot().countdown, "The code is valid for 0:59")
        XCTAssertEqual(r.snapshot().secondsLeft, 59)
        clock.advance(59)
        r.tick()
        let snap = r.snapshot()
        XCTAssertNil(snap.qrPayload, "the QR goes")
        XCTAssertEqual(snap.closed, "the code expired")
        XCTAssertEqual(snap.closedLine, "This setup has ended: the code expired.")
        XCTAssertEqual(emitted.all, [.closed(why: "the code expired")])
        // A redemption arriving late changes nothing.
        r.receive(line(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad])))
        XCTAssertEqual(r.snapshot().steps[2].done, false)
        XCTAssertNil(r.snapshot().approval)
    }

    // MARK: `closed`, exactly once

    func testClosedIsEmittedOnceWhateverClosesIt() throws {
        let closers: [(String, (SetupRunner, TestClock) -> Void, [AppEvent])] = [
            ("cancel", { r, _ in r.userCancelled() }, [.cancel, .closed(why: "cancelled")]),
            ("the daemon", { r, _ in r.receive(self.line(.closed(why: "the network is no longer trusted"))) },
             [.closed(why: "the network is no longer trusted")]),
            ("EOF", { r, _ in r.inputClosed() }, [.closed(why: "loophole ended the setup")]),
            ("expiry", { r, c in c.advance(600); r.tick() }, [.closed(why: "the code expired")]),
            ("a malformed line", { r, _ in r.receive(Data(#"{"type":"event","event":"ca-trusted","x":1}"#.utf8)) },
             [.closed(why: "loophole sent a line this app can't read (x: unknown key x)")]),
            ("reject", { r, _ in
                r.receive(self.line(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad])))
                r.userRejected()
             }, [.reject, .closed(why: "rejected on this Mac")]),
            ("no answer", { r, c in
                r.receive(self.line(.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad])))
                c.advance(300)
                r.tick()
             }, [.closed(why: "nobody approved the device within 5 minutes")]),
        ]
        for (what, close, expected) in closers {
            let (r, clock, emitted, _) = try runner()
            close(r, clock)
            XCTAssertTrue(r.isFinished, what)
            XCTAssertNil(r.snapshot().qrPayload, what)
            // Everything else that could close it, afterwards.
            r.userCancelled()
            r.receive(line(.closed(why: "again")))
            r.inputClosed()
            clock.advance(3600)
            r.tick()
            r.userChose(F.ethernet)
            r.userApproved()
            r.userRejected()
            r.receive(line(.caTrusted))
            XCTAssertEqual(emitted.all, expected, what)
            XCTAssertEqual(r.snapshot().steps[1].done, false, "\(what): nothing changes once closed")
        }
    }

    func testCancelEmitsCancelThenClosedAndDropsTheCode() throws {
        let (r, _, emitted, _) = try runner()
        r.userCancelled()
        XCTAssertEqual(emitted.all, [.cancel, .closed(why: "cancelled")])
        let snap = r.snapshot()
        XCTAssertNil(snap.qrPayload)
        XCTAssertEqual(snap.closedLine, "This setup has ended: cancelled.")
        XCTAssertFalse(snap.canChooseAddress)
    }

    func testTheDaemonsWhyIsCleaned() throws {
        let (r, _, emitted, _) = try runner()
        r.receive(line(.closed(why: "\u{1b}[2J five  wrong\tcodes \u{202E}")))
        XCTAssertEqual(emitted.all, [.closed(why: "[2J five wrong codes")])
        let (r2, _, emitted2, _) = try runner()
        r2.receive(line(.closed(why: " \n")))
        XCTAssertEqual(emitted2.all, [.closed(why: "loophole ended the setup")])
        XCTAssertEqual(DisplayText.clean(String(repeating: "a", count: 50), max: 10), "aaaaaaaaa…")
        XCTAssertEqual(DisplayText.clean("abc", max: 1), "a")
        XCTAssertEqual(DisplayText.clean("abc", max: 0), "")
        XCTAssertEqual(DisplayText.clean("  My  iPad  ", max: 40), "My iPad")
    }

    func testTheRunnerShowsEveryChange() throws {
        let clock = TestClock()
        let shown = Recorder<SetupSnapshot>()
        let r = SetupRunner(session: try begin(clock: clock), now: { clock.now }, emit: { _ in }, show: { shown.add($0) })
        r.tick()
        r.receive(line(.caDownloaded))
        r.userCancelled()
        XCTAssertEqual(shown.all.count, 3)
        XCTAssertEqual(shown.all.last?.closed, "cancelled")
        XCTAssertEqual(shown.all[1].steps[0].done, true)
    }

    /// Lines, ticks and the window's actions from three threads at once: one `closed`, last.
    func testClosedIsLastUnderConcurrency() throws {
        for _ in 0..<20 {
            let (r, _, emitted, _) = try runner()
            let trusted = line(.caTrusted)
            let done = line(.closed(why: "done"))
            let group = DispatchGroup()
            for i in 0..<3 {
                group.enter()
                DedicatedThread.start("test \(i)") {
                    for _ in 0..<50 {
                        switch i {
                        case 0: r.tick()
                        case 1: r.receive(trusted)
                        default: r.userChose(F.ethernet)
                        }
                    }
                    if i == 0 { r.userCancelled() }
                    if i == 1 { r.receive(done) }
                    group.leave()
                }
            }
            XCTAssertEqual(group.wait(timeout: .now() + 10), .success)
            let all = emitted.all
            XCTAssertEqual(all.filter { if case .closed = $0 { true } else { false } }.count, 1)
            if case .closed = all.last {} else { XCTFail("\(all)") }
        }
    }
}
