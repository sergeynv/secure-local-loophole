// `loophole location-request` (docs/DESIGN.md 4): its arguments; that it runs only as the installed bundle's
// executable; how it asks and waits, over a stand-in for Core Location; the report, which never holds the Wi-Fi's
// name; and the daemon's launch of it through LaunchServices, whose command line is checked over a fake runner. And
// the app check-in `serve` makes at start, over a recorder of its steps. Nothing here starts Core Location, reads the
// Wi-Fi, launches an app or touches AppKit.

import Foundation
import NIOConcurrencyHelpers
@testable import SLLDaemon
import SLLNet
import SLLSetup
import XCTest

final class LocationRequestTests: XCTestCase {
    typealias Command = LocationRequestCommand

    /// CoreWLAN's stand-in, with a name on en0 when `named`.
    struct StandInWiFi: WiFiReader {
        var named: Bool
        func reading(of bsdName: String) -> WiFiReading? {
            WiFiReading(ssid: named && bsdName == "en0" ? "Home Wi-Fi" : nil, security: "WPA2_PSK")
        }
        func interfaceNames() -> [String] { ["en0"] }
    }

    func environment(
        _ location: StandInLocation, named: Bool = false, installed: Bool = true,
        written: NIOLockedValueBox<[(Data, String?)]> = NIOLockedValueBox([])
    ) -> Command.Environment {
        Command.Environment(
            location: { location }, wifi: StandInWiFi(named: named),
            checkInstalled: { () throws(SetupAppError) in
                if !installed { throw SetupAppError(.notInstalled, "loophole location-request runs only as …") }
            },
            write: { data, path in written.withLockedValue { $0.append((data, path)) } },
            answerTimeout: 120, firstAnswerTimeout: 10)
    }

    func report(_ data: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    func io() -> (CLIOutput, NIOLockedValueBox<String>) {
        let err = NIOLockedValueBox("")
        return (CLIOutput(out: { _ in }, err: { s in err.withLockedValue { $0 += s } }), err)
    }

    // MARK: Arguments

    func testItsArguments() {
        XCTAssertEqual(try CLI.parse(["location-request"]).get(), .locationRequest(out: nil))
        XCTAssertEqual(try CLI.parse(["location-request", "--out", "/tmp/sll-location.a1b2c3"]).get(),
                       .locationRequest(out: "/tmp/sll-location.a1b2c3"))
        XCTAssertEqual(try CLI.parse(["location-request", "-psn_0_123456", "--out", "/tmp/x"]).get(), .locationRequest(out: "/tmp/x"),
                       "LaunchServices' process serial number is dropped")
        for bad in [["--out"], ["--out", "relative/x"], ["--out", "/tmp/../etc/x"], ["--out", "/tmp/x", "more"], ["--in", "/tmp/x"]] {
            guard case .failure = CLI.parse(["location-request"] + bad) else { return XCTFail("\(bad) taken") }
        }
        XCTAssertTrue(CLI.usage.contains("location-request [--out FILE]"))
        XCTAssertFalse(CLI.isSetupWindow(["location-request"]))
        XCTAssertNotNil(CLI.rootRefusal(.locationRequest(out: nil), uid: 0, euid: 0), "never as root")
    }

    // MARK: Asking and the report

    /// Never answered: it asks, waits up to 120 s for the delegate's answer, reads once, and reports without the name.
    func testUnansweredItAsksWaitsAndReports() async throws {
        let location = StandInLocation(.notDetermined, answer: .authorized)
        let written = NIOLockedValueBox<[(Data, String?)]>([])
        let (out, _) = io()
        let code = await Command.run(out: "/tmp/sll-location.test", io: out, env: environment(location, named: true, written: written))
        XCTAssertEqual(code, .ok)
        XCTAssertEqual(location.requests, 1)
        XCTAssertEqual(location.waits.withLockedValue { $0.map(\.0) }, [.notDetermined])
        XCTAssertEqual(location.waits.withLockedValue { $0.map(\.1) }, [120])
        let (data, path) = try XCTUnwrap(written.withLockedValue { $0.first })
        XCTAssertEqual(path, "/tmp/sll-location.test")
        XCTAssertEqual(String(decoding: data, as: UTF8.self),
                       #"{"asked":true,"format":"sll/location-request/1","ssid_readable":true,"status":"authorized","wifi_interfaces":["en0"]}"# + "\n")
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("Home Wi-Fi"), "never the name itself")
    }

    /// Already answered: nothing to ask, and macOS wouldn't show its prompt. The report says what it is.
    func testAnsweredItDoesntAsk() async throws {
        for (status, named) in [(LocationAuthorization.denied, false), (.off, false), (.restricted, false), (.authorized, true)] {
            let location = StandInLocation(status)
            let written = NIOLockedValueBox<[(Data, String?)]>([])
            let (out, _) = io()
            let code = await Command.run(out: nil, io: out, env: environment(location, named: named, written: written))
            XCTAssertEqual(code, .ok)
            XCTAssertEqual(location.requests, 0, "\(status)")
            let r = try report(try XCTUnwrap(written.withLockedValue { $0.first?.0 }))
            XCTAssertEqual(r["status"] as? String, status.rawValue)
            XCTAssertEqual(r["asked"] as? Bool, false)
            XCTAssertEqual(r["ssid_readable"] as? Bool, named)
        }
    }

    /// Core Location's first answer is waited for; no answer at all is `unknown`, never "not granted".
    func testNoAnswerIsUnknown() async throws {
        let silent = StandInLocation(.unknown)
        let written = NIOLockedValueBox<[(Data, String?)]>([])
        let (out, _) = io()
        _ = await Command.run(out: nil, io: out, env: environment(silent, written: written))
        XCTAssertEqual(silent.waits.withLockedValue { $0.map(\.0) }, [.unknown])
        XCTAssertEqual(silent.waits.withLockedValue { $0.map(\.1) }, [10])
        XCTAssertEqual(try report(try XCTUnwrap(written.withLockedValue { $0.first?.0 }))["status"] as? String, "unknown")
        XCTAssertEqual(silent.requests, 0)
        // A late first answer that's "not determined": then it asks, and a user who never answers leaves it so.
        let late = StandInLocation(.unknown, answer: .notDetermined)
        let lateWritten = NIOLockedValueBox<[(Data, String?)]>([])
        _ = await Command.run(out: nil, io: out, env: environment(late, written: lateWritten))
        XCTAssertEqual(late.requests, 1)
        XCTAssertEqual(late.waits.withLockedValue { $0.map(\.0) }, [.unknown, .notDetermined])
        let r = try report(try XCTUnwrap(lateWritten.withLockedValue { $0.first?.0 }))
        XCTAssertEqual(r["status"] as? String, "not_determined")
        XCTAssertEqual(r["asked"] as? Bool, true)
    }

    /// Only the installed bundle's executable may ask: anything else is refused before Core Location starts.
    func testOnlyTheInstalledExecutableAsks() async throws {
        let location = StandInLocation(.notDetermined)
        let written = NIOLockedValueBox<[(Data, String?)]>([])
        let (out, err) = io()
        let code = await Command.run(out: "/tmp/x", io: out, env: environment(location, installed: false, written: written))
        XCTAssertEqual(code, .failure)
        XCTAssertEqual(location.consulted + location.requests, 0)
        XCTAssertTrue(written.withLockedValue { $0.isEmpty })
        XCTAssertTrue(err.withLockedValue { $0 }.contains("launched through LaunchServices"))
        // The live check is TrustedPath's, by the bundle's executable's path.
        XCTAssertThrowsError(try TrustedPath.checkRunningInstalled(command: Command.name)) { error in
            XCTAssertTrue((error as? SetupAppError)?.message.contains("loophole location-request runs only as") == true)
        }
    }

    /// The report goes to the file as given, 0600, never through a symlink.
    func testTheReportsFile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sll-location-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("report")
        try Command.writeReport(Data("{}\n".utf8), to: file.path)
        XCTAssertEqual(try String(contentsOf: file, encoding: .utf8), "{}\n")
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int), 0o600)
        try Command.writeReport(Data("{\"a\":1}\n".utf8), to: file.path)
        XCTAssertEqual(try String(contentsOf: file, encoding: .utf8), "{\"a\":1}\n", "truncated, then written")
        let link = dir.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        XCTAssertThrowsError(try Command.writeReport(Data("x".utf8), to: link.path))
        XCTAssertEqual(try String(contentsOf: file, encoding: .utf8), "{\"a\":1}\n")
    }

    // MARK: The daemon's launch, through LaunchServices

    final class RecordingRunner: CommandRunning, @unchecked Sendable {
        let calls = NIOLockedValueBox<[(String, [String], TimeInterval)]>([])
        var status: Int32 = 0
        func run(_ path: String, _ arguments: [String], timeout: TimeInterval) throws -> CommandOutput {
            calls.withLockedValue { $0.append((path, arguments, timeout)) }
            return CommandOutput(status: status, stdout: Data(), stderr: Data("LSOpenURLsWithRole() failed\n".utf8))
        }
    }

    func testTheLaunchIsOpenWithTheBundleAndWaitsForItsEnd() async throws {
        let runner = RecordingRunner()
        let launch = LaunchServicesLocationRequest(runner: runner)
        let ends = NIOLockedValueBox<[String?]>([])
        launch.launch { failure in ends.withLockedValue { $0.append(failure) } }
        let ended = await eventually { ends.withLockedValue { $0.count } == 1 }
        XCTAssertTrue(ended)
        let (path, arguments, timeout) = try XCTUnwrap(runner.calls.withLockedValue { $0.first })
        XCTAssertEqual(path, "/usr/bin/open")
        XCTAssertEqual(arguments, ["-W", "-n", "/usr/local/libexec/secure-local-loophole/Secure Localhost Loophole.app", "--args",
                                   "location-request"])
        XCTAssertEqual(arguments[2], InstallPaths.appBundle)
        XCTAssertEqual(timeout, 160, "the prompt's 120 s, the first answer's 10, and some")
        XCTAssertEqual(ends.withLockedValue { $0 }, [nil])

        runner.status = 1
        let failed = NIOLockedValueBox<[String?]>([])
        launch.launch { failure in failed.withLockedValue { $0.append(failure) } }
        let failedEnded = await eventually { failed.withLockedValue { $0.count } == 1 }
        XCTAssertTrue(failedEnded)
        XCTAssertTrue(failed.withLockedValue { $0.first ?? nil }?.contains("/usr/bin/open failed with status 1") == true)
    }
}

/// The check-in `serve` makes at start: its steps, in order, each on the main thread.
final class AppCheckInTests: XCTestCase {
    final class Recorder: AppCheckInSteps, @unchecked Sendable {
        let steps = NIOLockedValueBox<[String]>([])
        func note(_ s: String) { steps.withLockedValue { $0.append(s + (Thread.isMainThread ? " (main)" : " (off main)")) } }
        @MainActor func sharedApplication() { note("NSApplication.shared") }
        @MainActor func accessoryPolicy() { note(".accessory") }
        @MainActor func finishLaunching() { note("finishLaunching") }
        @MainActor func runMainRunLoop(for seconds: TimeInterval) { note("run loop \(seconds) s") }
    }

    func testTheStepsInOrderOnTheMainThread() async {
        let r = Recorder()
        // From a task off the main thread, as serve's is.
        await Task.detached { await AppCheckIn.onMainThread(r) }.value
        XCTAssertEqual(r.steps.withLockedValue { $0 }, [
            "NSApplication.shared (main)", ".accessory (main)", "finishLaunching (main)", "run loop 1.0 s (main)",
        ])
        XCTAssertEqual(AppCheckIn.settle, 1)
    }
}
