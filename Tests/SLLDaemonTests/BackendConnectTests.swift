// A service's last connect to its app (docs/DESIGN.md 5, 8): the engine's record of what devices' requests found, in
// the state as each service's `backend`, absent before the first attempt since the daemon started; only for the port
// the service has now; forgotten with the service. A newer connect with the same outcome moves the generation only
// once the page has had a socket scan since the time the state gives, so a device in use doesn't refetch the state at
// every poll. Nothing here opens a connection: the records are made as a request's would be.

import Foundation
@testable import SLLAdmin
@testable import SLLCore
@testable import SLLDaemon
import SLLSchemaCheck
import XCTest

final class BackendConnectTests: XCTestCase {
    func started() async throws -> (TestDaemon, Gateway) {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], services: [Net.notes], cas: [["10.20.30.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([Net.wifi()])
        return (t, g)
    }

    func notes(_ s: GatewayState) -> ServiceView? { s.services.first { $0.service.id == "notes" } }

    /// The state's JSON for Notes, as the page gets it.
    func wire(_ s: GatewayState) throws -> [String: Any] {
        let json = try JSONSerialization.jsonObject(with: Wire.encode(StateWire(s, version: "0.1.0"))) as? [String: Any]
        let services = try XCTUnwrap(json?["services"] as? [[String: Any]])
        return try XCTUnwrap(services.first { $0["id"] as? String == "notes" })
    }

    func testAbsentBeforeAnyAttemptThenTheNewestForTheServicesPort() async throws {
        let (t, g) = try await started()
        let first = await g.state()
        XCTAssertNil(notes(first)?.backend, "no attempt since the daemon started")
        XCTAssertNil(try wire(first)["backend"], "absent from the JSON")

        let t0 = t.clock.now
        g.engine.upstreams.record(service: "notes", port: 4280, connected: false, at: t0)
        let failed = await g.state()
        XCTAssertEqual(notes(failed)?.backend, BackendConnect(connected: false, at: t0.wholeSeconds))
        let json = try wire(failed)["backend"] as? [String: Any]
        XCTAssertEqual(json?.keys.sorted(), ["at", "connect"])
        XCTAssertEqual(json?["connect"] as? String, "failed")
        XCTAssertEqual(json?["at"] as? String, ISO8601DateFormatter().string(from: t0.wholeSeconds), "whole seconds")
        XCTAssertEqual(try Contract.schema().check(
            try JSONSerialization.jsonObject(with: Wire.encode(StateWire(failed, version: "0.1.0"))), against: "State"), [])

        g.engine.upstreams.record(service: "notes", port: 4280, connected: true, at: t0.addingTimeInterval(3))
        let ok = await g.state()
        XCTAssertEqual(notes(ok)?.backend, BackendConnect(connected: true, at: t0.addingTimeInterval(3).wholeSeconds), "newest wins")
        XCTAssertEqual((try wire(ok)["backend"] as? [String: Any])?["connect"] as? String, "ok")

        // A record for another port isn't this service's (it was on another one then).
        g.engine.upstreams.record(service: "notes", port: 4281, connected: false, at: t0.addingTimeInterval(5))
        let moved = await g.state()
        XCTAssertNil(notes(moved)?.backend)

        // Removed, then added again: no record from before.
        g.engine.upstreams.record(service: "notes", port: 4280, connected: false, at: t0.addingTimeInterval(7))
        guard case .success = await g.removeService(id: "notes") else { return XCTFail("removed") }
        XCTAssertNil(g.engine.upstreams.outcome(of: "notes"), "forgotten with the service")
        guard case .success = await g.addService(Net.notes) else { return XCTFail("added") }
        let back = await g.state()
        XCTAssertNil(notes(back)?.backend)
    }

    func testANewerConnectMovesTheGenerationOnlyWhenItCanChangeThePagesVerdict() async throws {
        let (t, g) = try await started()
        let t0 = t.clock.now
        let start = await g.state()

        g.engine.upstreams.record(service: "notes", port: 4280, connected: true, at: t0)
        let ok = await g.state()
        XCTAssertEqual(ok.generation, start.generation + 1, "the first attempt is a change")

        g.engine.upstreams.record(service: "notes", port: 4280, connected: true, at: t0.addingTimeInterval(2))
        let polled = await g.state()
        XCTAssertEqual(polled.generation, ok.generation, "the same outcome, later, with no scan since: the ETag stays")
        XCTAssertEqual(polled, ok, "one generation, one body: the earlier time stays")

        g.engine.upstreams.record(service: "notes", port: 4280, connected: false, at: t0.addingTimeInterval(4))
        let failed = await g.state()
        XCTAssertEqual(failed.generation, ok.generation + 1, "the outcome changed")
        XCTAssertEqual(notes(failed)?.backend, BackendConnect(connected: false, at: t0.addingTimeInterval(4).wholeSeconds))

        // The page scans: an app is listening again, it says. A device's request then still can't connect: the page
        // must get that time, newer than its scan, or it would go on believing the scan.
        t.clock.advance(7)
        guard case .success = await g.sockets() else { return XCTFail("scanned") }
        g.engine.upstreams.record(service: "notes", port: 4280, connected: false, at: t0.addingTimeInterval(8))
        let after = await g.state()
        XCTAssertEqual(after.generation, failed.generation + 1, "a newer time across a scan is a change")
        XCTAssertEqual(notes(after)?.backend, BackendConnect(connected: false, at: t0.addingTimeInterval(8).wholeSeconds))

        // Once the time given is after the last scan, the same outcome again changes nothing.
        g.engine.upstreams.record(service: "notes", port: 4280, connected: false, at: t0.addingTimeInterval(9))
        let quiet = await g.state()
        XCTAssertEqual(quiet.generation, after.generation)
        XCTAssertEqual(quiet, after)

        // Something else changes: the state carries the newest time with it.
        guard case .success = await g.changeService(id: "notes", ServiceChange(websocket: true)) else { return XCTFail("changed") }
        let changed = await g.state()
        XCTAssertEqual(changed.generation, after.generation + 1)
        XCTAssertEqual(notes(changed)?.backend, BackendConnect(connected: false, at: t0.addingTimeInterval(9).wholeSeconds))
    }

    func testNothingIsWrittenToDisk() async throws {
        let (t, g) = try await started()
        let before = try FileManager.default.subpathsOfDirectory(atPath: t.paths.directory.path).sorted()
        let config = try Data(contentsOf: t.paths.config)
        g.engine.upstreams.record(service: "notes", port: 4280, connected: false, at: t.clock.now)
        _ = await g.state()
        await g.tick()
        XCTAssertEqual(try FileManager.default.subpathsOfDirectory(atPath: t.paths.directory.path).sorted(), before)
        XCTAssertEqual(try Data(contentsOf: t.paths.config), config)
    }
}
