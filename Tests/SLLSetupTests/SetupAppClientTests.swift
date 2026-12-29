// The daemon's client of the setup app: spawning, JSON lines over pipes, the start, events both ways, the end,
// timeouts and signals. A shell stands in for the app, as in smgw's ApproverClientTests.

import Darwin
import Foundation
import SLLCore
@testable import SLLSetup
import XCTest

final class SetupAppClientTests: XCTestCase {
    let started = Started(codeSHA256: SHA256Fingerprint(of: Data("the code".utf8)), address: F.wifi)
    var startedLine: String { F.line(started) }

    func shell(_ script: String) -> SetupAppLauncher {
        SetupAppLauncher(executable: "/bin/sh", leadingArguments: ["-c", script, "sh"])
    }

    func temporaryFile() -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("sll-setup-\(UUID().uuidString)")
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    /// Starts `script`, recording events and ends.
    func run(_ script: String, request: EnrollRequest = F.request()) throws -> (SetupAppSession, Recorder<AppEvent>, Recorder<SetupAppError?>) {
        let events = Recorder<AppEvent>()
        let ends = Recorder<SetupAppError?>()
        let session = try shell(script).start(request, onEvent: { events.add($0) }, onEnd: { ends.add($0) })
        return (session, events, ends)
    }

    func testTheAppGetsTheRequestAsOneLineOnStdinAndOnlySetupWindowInArgv() throws {
        let copy = temporaryFile()
        // The command arrives as $1, alone; the environment is only the launcher's.
        let script = """
            [ "$1" = setup-window ] && [ $# -eq 1 ] && [ -z "$HOME" ] && [ "$PATH" = /usr/bin:/bin ] || exit 9
            IFS= read -r l; printf '%s\\n' "$l" > '\(copy.path)'; printf '%s' '\(startedLine)'; cat > /dev/null
            """
        let (session, _, ends) = try run(script)
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        XCTAssertEqual(try Data(contentsOf: copy), try SetupWire.encodeLine(F.request()))
        session.close()
        XCTAssertTrue(eventually { session.hasEnded })
        XCTAssertEqual(ends.all.count, 1)
        XCTAssertNil(ends.all.first!, "a clean end")
    }

    func testTheAppsEventsArriveInOrderAndEOFEndsTheSessionOnce() throws {
        let events: [AppEvent] = [.address(F.ethernet), .address(F.wifi), .cancel, .closed(why: "cancelled")]
        let script = "read -r l; printf '%s' '\(startedLine)'; " + events.map { "printf '%s' '\(F.line($0))'; " }.joined()
            + "while read -r l; do :; done"
        let (session, got, ends) = try run(script)
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        XCTAssertTrue(eventually { got.all.count == events.count })
        XCTAssertEqual(got.all, events)
        XCTAssertFalse(session.hasEnded, "the app waits for its stdin's end")
        session.close()
        XCTAssertTrue(eventually { session.hasEnded })
        usleep(300_000)
        XCTAssertEqual(ends.all.count, 1)
        XCTAssertNil(ends.all.first!)
        XCTAssertTrue(eventually { session.hasExited }, "reaped")
    }

    func testTheDaemonsEventsReachTheApp() throws {
        let copy = temporaryFile()
        let closed = F.line(AppEvent.closed(why: "loophole ended the setup"))
        let script = """
            read -r l; printf '%s' '\(startedLine)'
            while IFS= read -r l; do printf '%s\\n' "$l" >> '\(copy.path)'; done
            printf '%s' '\(closed)'
            """
        let (session, got, ends) = try run(script)
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        let sent: [DaemonEvent] = [
            .caDownloaded, .caTrusted, .redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad]),
            .profileFetched, .enrolled(port: 8443), .closed(why: "enrolled"),
        ]
        for e in sent { try session.send(e) }
        session.close()
        XCTAssertTrue(eventually { session.hasEnded })
        XCTAssertEqual(String(decoding: try Data(contentsOf: copy), as: UTF8.self), sent.map(F.line).joined())
        XCTAssertEqual(got.all, [.closed(why: "loophole ended the setup")])
        XCTAssertEqual(ends.all.count, 1)
        XCTAssertSetupError(try session.send(.caTrusted), .internal, "input is closed")
    }

    func testAnErrorLineBeforeStartComesBackAsThatError() throws {
        let failure = F.line(SetupAppError(.denied, "authentication failed"))
        let (session, events, ends) = try run("read -r l; printf '%s' '\(failure)'; exit 1")
        XCTAssertEqual(session.waitForStart(timeout: 10), .failure(SetupAppError(.denied, "authentication failed")))
        XCTAssertTrue(eventually { session.hasEnded })
        XCTAssertEqual(ends.all, [SetupAppError(.denied, "authentication failed")])
        XCTAssertEqual(events.all, [])
        XCTAssertEqual(session.waitForStart(timeout: 1), .failure(SetupAppError(.denied, "authentication failed")), "the same again")
    }

    func testAnAppThatNeverAnswersTimesOutAndIsEnded() throws {
        let (session, _, ends) = try run("exec sleep 30")
        let t0 = Date()
        guard case .failure(let e) = session.waitForStart(timeout: 0.5) else { return XCTFail("started") }
        XCTAssertEqual(e.code, .timedOut)
        XCTAssertLessThan(Date().timeIntervalSince(t0), 2)
        session.terminate()
        XCTAssertTrue(eventually { session.hasEnded && session.hasExited })
        XCTAssertEqual(ends.all.count, 1)
        XCTAssertEqual(ends.all.first??.code, .timedOut, "the start's failure")
    }

    func testAnAppThatIgnoresSIGTERMIsKilledTwoSecondsLaterAndReaped() throws {
        let (session, _, ends) = try run("trap '' TERM; read -r l; printf '%s' '\(startedLine)'; while :; do sleep 0.1; done")
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        let pid = session.pid
        XCTAssertGreaterThan(pid, 0)
        let t0 = Date()
        session.terminate()
        XCTAssertLessThan(Date().timeIntervalSince(t0), 0.1, "terminate never blocks")
        usleep(1_500_000)
        XCTAssertEqual(kill(pid, 0), 0, "still there after SIGTERM")
        XCTAssertFalse(session.hasExited)
        XCTAssertTrue(eventually(5) { session.hasExited })
        let took = Date().timeIntervalSince(t0)
        XCTAssertGreaterThanOrEqual(took, 1.9)
        XCTAssertLessThan(took, 3.5)
        XCTAssertEqual(kill(pid, 0), -1, "reaped: no process, not even a zombie")
        XCTAssertEqual(errno, ESRCH)
        XCTAssertTrue(eventually { session.hasEnded })
        XCTAssertEqual(ends.all.count, 1)
    }

    func testTheAppSeesOnlyDescriptorsZeroToTwo() throws {
        let fd = open("/dev/null", O_RDONLY)  // not close-on-exec
        defer { close(fd) }
        XCTAssertGreaterThan(fd, 2)
        // `ls /dev/fd` lists its own two as well, the folders it opens at the lowest free descriptors (3 and 4 when
        // nothing else was inherited); the shell's own test opens nothing, so it lists exactly what was inherited.
        let script = """
            read -r l; printf '%s' '\(startedLine)'
            listed=$(ls /dev/fd | tr '\\n' ' ')
            others=''; i=3; while [ $i -lt 256 ]; do [ -e /dev/fd/$i ] && others="$others$i "; i=$((i+1)); done
            printf '{"event":"closed","type":"event","why":"ls: %s| inherited: %s"}\\n' "$listed" "$others"
            """
        let (session, events, _) = try run(script)
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        XCTAssertTrue(eventually { session.hasEnded })
        guard case .closed(let why) = events.all.first, events.all.count == 1 else { return XCTFail("\(events.all)") }
        let parts = why.components(separatedBy: "| inherited: ")
        XCTAssertEqual(parts.count, 2, why)
        XCTAssertEqual(parts.last, "", "no descriptor above 2: \(why)")
        let listed = parts[0].dropFirst("ls: ".count).split(separator: " ")
        XCTAssertEqual(Array(listed.prefix(3)), ["0", "1", "2"], why)
        XCTAssertLessThanOrEqual(listed.count, 5, "ls's own two at most: \(why)")
    }

    func testAMalformedLineAfterStartEndsTheSession() throws {
        let (session, events, ends) = try run(
            "read -r l; printf '%s' '\(startedLine)'; echo not-json; printf '%s' '\(F.line(AppEvent.cancel))'; exec sleep 30")
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        XCTAssertTrue(eventually { session.hasEnded })
        XCTAssertEqual(events.all, [], "nothing after the fault")
        XCTAssertEqual(ends.all.first??.code, .internal)
        XCTAssertTrue(ends.all.first??.message.contains("malformed") ?? false)
        XCTAssertTrue(eventually { session.hasExited }, "ended, not left running")
    }

    func testATooLongLineEndsTheSession() throws {
        let (session, _, ends) = try run(
            "read -r l; printf '%s' '\(startedLine)'; head -c 70000 /dev/zero | tr '\\0' a; exec sleep 30")
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        XCTAssertTrue(eventually { session.hasEnded })
        XCTAssertEqual(ends.all.count, 1)
        XCTAssertTrue(ends.all.first??.message.contains("64 KiB") ?? false, "\(ends.all)")
        XCTAssertTrue(eventually { session.hasExited })
    }

    func testAnErrorLineAfterStartEndsTheSession() throws {
        let failure = F.line(SetupAppError(.internal, "the window failed"))
        let (session, _, ends) = try run("read -r l; printf '%s' '\(startedLine)'; printf '%s' '\(failure)'; exec sleep 30")
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        XCTAssertTrue(eventually { session.hasEnded })
        XCTAssertEqual(ends.all, [SetupAppError(.internal, "the window failed")])
        XCTAssertTrue(eventually { session.hasExited })
    }

    func testLinesOutOfTurnEndTheSession() throws {
        // An event before `started`.
        var (session, _, ends) = try run("read -r l; printf '%s' '\(F.line(AppEvent.cancel))'; exec sleep 30")
        guard case .failure(let e) = session.waitForStart(timeout: 10) else { return XCTFail("started") }
        XCTAssertTrue(e.message.contains("before it started"), e.message)
        XCTAssertTrue(eventually { session.hasEnded && session.hasExited })
        // A line after `closed`.
        let closed = F.line(AppEvent.closed(why: "cancelled"))
        (session, _, ends) = try run("read -r l; printf '%s%s%s' '\(startedLine)' '\(closed)' '\(F.line(AppEvent.cancel))'; exec sleep 30")
        XCTAssertTrue(eventually { session.hasEnded })
        XCTAssertTrue(ends.all.first??.message.contains("after closed") ?? false, "\(ends.all)")
    }

    func testADecisionPassesOnlyOnceAndOnlyAfterRedeemed() throws {
        let redeemed = DaemonEvent.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad])
        let closed = F.line(AppEvent.closed(why: "enrolled"))
        // In turn: the app answers `redeemed` with `approve`, once.
        var (session, got, ends) = try run("""
            read -r l; printf '%s' '\(startedLine)'
            read -r l; printf '%s' '\(F.line(AppEvent.approve))'
            read -r l; printf '%s' '\(closed)'
            """)
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        try session.send(redeemed)
        XCTAssertTrue(eventually { got.all == [.approve] })
        try session.send(.profileFetched)
        XCTAssertTrue(eventually { ends.all.count == 1 })
        XCTAssertEqual(got.all, [.approve, .closed(why: "enrolled")])
        XCTAssertNil(ends.all.first ?? nil, "no fault")

        // `reject` too, then `closed`.
        (session, got, ends) = try run("""
            read -r l; printf '%s' '\(startedLine)'
            read -r l; printf '%s%s' '\(F.line(AppEvent.reject))' '\(F.line(AppEvent.closed(why: "rejected on this Mac")))'
            """)
        _ = session.waitForStart(timeout: 10)
        try session.send(redeemed)
        XCTAssertTrue(eventually { ends.all.count == 1 })
        XCTAssertEqual(got.all, [.reject, .closed(why: "rejected on this Mac")])
        XCTAssertNil(ends.all.first ?? nil, "no fault")

        // Before `redeemed`: out of turn, and the session ends with nothing delivered.
        for decision in [AppEvent.approve, .reject] {
            (session, got, ends) = try run("read -r l; printf '%s' '\(startedLine)'; read -r l; printf '%s' '\(F.line(decision))'; exec sleep 30")
            _ = session.waitForStart(timeout: 10)
            try session.send(.caTrusted)
            XCTAssertTrue(eventually { ends.all.count == 1 })
            XCTAssertEqual(got.all, [], "\(decision) isn't delivered")
            XCTAssertTrue(ends.all.first??.message.contains("\(decision.name) out of turn") ?? false, "\(ends.all)")
        }

        // A second decision: out of turn, after the first was delivered.
        (session, got, ends) = try run("""
            read -r l; printf '%s' '\(startedLine)'
            read -r l; printf '%s%s' '\(F.line(AppEvent.approve))' '\(F.line(AppEvent.reject))'; exec sleep 30
            """)
        _ = session.waitForStart(timeout: 10)
        try session.send(redeemed)
        XCTAssertTrue(eventually { ends.all.count == 1 })
        XCTAssertEqual(got.all, [.approve])
        XCTAssertTrue(ends.all.first??.message.contains("reject out of turn") ?? false, "\(ends.all)")
    }

    func testAnAppThatExitsWithoutAnswering() throws {
        let (session, _, ends) = try run("exit 3")
        guard case .failure(let e) = session.waitForStart(timeout: 10) else { return XCTFail("started") }
        XCTAssertEqual(e.code, .internal)
        XCTAssertTrue(e.message.contains("without answering"), e.message)
        XCTAssertTrue(eventually { session.hasEnded })
        XCTAssertEqual(ends.all, [e])
    }

    func testAnAppThatCantStartThrowsAndCallsNothing() {
        let ends = Recorder<SetupAppError?>()
        XCTAssertSetupError(
            try SetupAppLauncher(executable: "/nonexistent/loophole").start(
                F.request(), onEvent: { _ in }, onEnd: { ends.add($0) }), .notInstalled)
        let marker = temporaryFile()
        XCTAssertSetupError(
            try shell("touch '\(marker.path)'").start(F.request(address: F.ipad), onEvent: { _ in }, onEnd: { ends.add($0) }),
            .badRequest, "isn't one of the choices")
        usleep(200_000)
        XCTAssertEqual(ends.all.count, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker.path), "a bad request spawns nothing")
        // The daemon spawns its own installed executable, the app bundle's: the window is the same app.
        XCTAssertEqual(SetupAppLauncher().executable, InstallPaths.daemonExecutable)
        XCTAssertEqual(SetupAppLauncher().leadingArguments, [])
        XCTAssertEqual(SetupAppLauncher().environment, ["PATH": "/usr/bin:/bin"])
    }

    func testASendToAnAppThatDoesntReadIsBoundedAndEndsIt() throws {
        let (session, _, _) = try run("read -r l; printf '%s' '\(startedLine)'; exec sleep 30")
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        let big = DaemonEvent.closed(why: String(repeating: "a", count: 60_000))
        let t0 = Date()
        var failure: SetupAppError?
        for _ in 0..<10 {
            do { try session.send(big) } catch {
                failure = error
                break
            }
        }
        XCTAssertEqual(failure?.code, .timedOut)
        XCTAssertLessThan(Date().timeIntervalSince(t0), 4)
        XCTAssertTrue(eventually { session.hasEnded && session.hasExited }, "a stuck app is ended")
    }

    /// The app's exit is the end, even while something it started holds its output open.
    func testAnAppThatExitsLeavingItsPipeOpenEnds() throws {
        let (session, _, ends) = try run("read -r l; printf '%s' '\(startedLine)'; sleep 3 & exit 0")
        XCTAssertEqual(try session.waitForStart(timeout: 10).get(), started)
        let t0 = Date()
        XCTAssertTrue(eventually(10) { session.hasEnded })
        XCTAssertLessThan(Date().timeIntervalSince(t0), 2.5, "not held until the sleep ends")
        XCTAssertEqual(ends.all.count, 1)
    }

    /// This process's open pipe ends.
    static func openPipes() -> Int {
        let size = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, nil, 0)
        guard size > 0 else { return 0 }
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.stride + 64)
        let bytes = fds.withUnsafeMutableBytes { proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count)) }
        return fds.prefix(Int(bytes) / MemoryLayout<proc_fdinfo>.stride)
            .filter { $0.proc_fdtype == UInt32(PROX_FDTYPE_PIPE) }.count
    }

    /// However a session ends, none of its pipe ends stays open, even when nobody closes it.
    func testNoPipeEndOutlivesASession() throws {
        let before = Self.openPipes()
        for _ in 0..<5 {
            let (a, _, _) = try run("read -r l; printf '%s' '\(startedLine)'; exit 0")
            let (b, _, _) = try run("exit 3")
            let (c, _, _) = try run("exec sleep 30")
            _ = c.waitForStart(timeout: 0.2)
            XCTAssertTrue(eventually { a.hasEnded && b.hasEnded && c.hasEnded })
            _ = try? SetupAppLauncher(executable: "/nonexistent/loophole").start(F.request(), onEvent: { _ in }, onEnd: { _ in })
        }
        XCTAssertTrue(eventually { Self.openPipes() <= before }, "\(Self.openPipes()) pipe ends open, \(before) before")
    }
}
