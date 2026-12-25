// `loophole status` (docs/DESIGN.md 8) over the web fixtures' states, as the daemon would answer: health first, then
// the networks, home, services, CAs, devices and the setup; not answering, exit 1 with the log's last lines. No socket:
// the daemon's answer is handed in.

import Foundation
import NIOConcurrencyHelpers
@testable import SLLDaemon
import SLLSchemaCheck
import XCTest

final class StatusTests: XCTestCase {
    func run(_ fixture: String?, json: Bool = false, log: URL? = nil) async throws -> (ExitCode, String) {
        let data = try fixture.map { try Data(contentsOf: Contract.fixtures.appendingPathComponent("state/\($0).json")) }
        var command = StatusCommand(paths: nil)
        command.logFile = log
        command.daemonState = { data }
        let out = NIOLockedValueBox("")
        let code = await command.run(json: json, io: CLIOutput(out: { s in out.withLockedValue { $0 += s } }, err: { _ in }))
        return (code, out.withLockedValue { $0 })
    }

    func testADeskWithEverythingOn() async throws {
        let (code, out) = try await run("desk")
        XCTAssertEqual(code, .ok)
        let lines = out.split(separator: "\n").map(String.init)
        XCTAssertEqual(lines.first, "loophole \(DaemonIdentity.version), on 127.0.0.1:9171: ready")
        XCTAssertTrue(lines.contains("  host label: Example MacBook Pro"))
        XCTAssertTrue(lines.contains("  network: Office Wi-Fi (en0 · Wi-Fi) 10.20.30.15: trusted, network office-wifi, on Office Wi-Fi (WPA2_8021X)"), out)
        XCTAssertTrue(lines.contains("  home: https://10.20.30.15:8443/, https://10.20.40.15:8443/"), out)
        XCTAssertTrue(lines.contains("  service Notes (4280): on at 10.20.30.15, 10.20.40.15"), out)
        XCTAssertTrue(lines.contains("  service Build Logs (4290): on at 10.20.30.15, 10.20.40.15, WebSockets allowed"), out)
        XCTAssertTrue(lines.contains("  service Dashboard (5173): off"), out)
        XCTAssertTrue(lines.contains { $0.hasPrefix("  CA 1: 10.20.30.0/23, 10.20.40.0/23, SHA-256 ") }, out)
        XCTAssertTrue(lines.contains("  devices: 2 (My iPad, My iPhone)"), out)
    }

    func testTroublesAreSaid() async throws {
        let (_, out) = try await run("troubles")
        XCTAssertTrue(out.contains("  ! devices.json can't be written"), out)
        XCTAssertTrue(out.contains("listener held: build-logs on 10.20.30.15:4290: another app listens on every address"), out)
        XCTAssertTrue(out.contains("listener failed: notes on 10.20.30.15:4280: the address is in use"), out)
        XCTAssertTrue(out.contains("CA 2: 10.20.60.0/23; can't be used: its key isn't in the keychain (account ca-2)"), out)
        XCTAssertTrue(out.contains("CA 3: 10.20.70.0/23 (retired)"), out)
        XCTAssertTrue(out.contains("nothing opens there: no CA names 10.20.80.15"), out)
        XCTAssertTrue(out.contains("  setup: closed on 10.20.30.15, closed: too_many_wrong_codes"), out)
    }

    func testARefusalAndAFreshInstall() async throws {
        let (code, refused) = try await run("refused")
        XCTAssertEqual(code, .ok, "answering is enough")
        XCTAssertTrue(refused.hasPrefix("loophole \(DaemonIdentity.version), on 127.0.0.1:9171: refused: config.json can't be read"), refused)
        let (_, fresh) = try await run("first-install")
        XCTAssertTrue(fresh.contains("  ! Trust a network to start"), fresh)
        XCTAssertTrue(fresh.contains("  home: waiting: no network is trusted yet"), fresh)
        XCTAssertTrue(fresh.contains("  devices: 0"), fresh)
    }

    func testJSONPassesTheStateThrough() async throws {
        let (code, out) = try await run("desk", json: true)
        XCTAssertEqual(code, .ok)
        let object = try JSONSerialization.jsonObject(with: Data(out.utf8)) as? [String: Any]
        XCTAssertEqual(object?["generation"] as? Int, 42)
    }

    func testNotAnsweringShowsTheLogsLastLines() async throws {
        let log = FileManager.default.temporaryDirectory.appendingPathComponent("sll-status-\(UUID().uuidString).log")
        defer { try? FileManager.default.removeItem(at: log) }
        try Data("one\ntwo\nthe admin page can't listen (address in use): tried again every 30 s\n".utf8).write(to: log)
        let (code, out) = try await run(nil, log: log)
        XCTAssertEqual(code, .failure)
        XCTAssertTrue(out.contains("not answering on 127.0.0.1:9171"))
        XCTAssertTrue(out.contains("  the admin page can't listen (address in use)"), out)
    }
}
