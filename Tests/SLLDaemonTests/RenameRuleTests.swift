// Renaming a trust rule (docs/DESIGN.md 4, 8): its id is all that changes, in config.json and so everywhere it's
// referred to: the state's rules, the CAs' rules, the interfaces it trusts, the plan's places. No listener opens or
// closes, nothing is scanned again, and no CA, certificate or device changes; the log has one line. Refused: an id
// that can't be one, another rule's, its own, a rule that isn't there, a daemon that isn't ready.

import Foundation
@testable import SLLAdmin
import SLLCerts
@testable import SLLCore
@testable import SLLDaemon
import SLLNet
import SLLSchemaCheck
import XCTest

final class RenameRuleTests: XCTestCase {
    let wifi = Net.wifi()
    let ethernet = Net.ethernet()

    func started() async throws -> (TestDaemon, Gateway) {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule, Net.ethernetRule], services: [Net.notes], cas: [["10.20.30.0/23", "10.20.40.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi, ethernet])
        return (t, g)
    }

    /// The state as the page reads it, as JSON text.
    func wire(_ g: Gateway) async -> String {
        String(decoding: Wire.encode(StateWire(await g.state(), version: DaemonIdentity.version)), as: UTF8.self)
    }

    func testARenameChangesTheIDEverywhereAndNothingElse() async throws {
        let (t, g) = try await started()
        let config = try XCTUnwrap(try t.files.readConfig())
        let open = await g.open()
        XCTAssertEqual(open.count, 2, "notes, on both addresses (home has no device pages here, so it's held)")
        let (opened, closed, scans) = (t.factory.openCount, t.factory.closedBindings.count, t.scanner.count)
        let caPEM = try t.files.readText(t.paths.caCertificate(1)), serverPEM = try t.files.readText(t.paths.serverCertificate(1))
        let before = await g.state()
        let devices = before.devices, keys = [t.keys.has(.ca(1)), t.keys.has(.deviceSigning)]
        let logged = t.log.recent.count

        guard case .success(let renamed) = await g.renameRule(id: "office-wifi", to: "floor-3-wifi") else { return XCTFail("renamed") }
        XCTAssertEqual(renamed.from, "office-wifi")
        XCTAssertEqual(renamed.rule.id, "floor-3-wifi")
        XCTAssertEqual(renamed.ca, 1)
        XCTAssertEqual(renamed.message, "office-wifi is floor-3-wifi now: nothing else changes, and no listener closes.")
        try check(ActionWire(renamed), "Action")

        // config.json: the id, in place; every other field of it and of the file as it was.
        let stored = try XCTUnwrap(try t.files.readConfig())
        var expected = config
        expected.rules[0].id = "floor-3-wifi"
        XCTAssertEqual(stored, expected)
        XCTAssertEqual(stored.rules.map(\.id), ["floor-3-wifi", "ethernet-en8"], "the order kept, so matching is the same")

        // The state: the rule, its CA's list, the interface it trusts; the old id gone from all of it.
        let s = await g.state()
        XCTAssertGreaterThan(s.generation, before.generation, "the page's ETag moves")
        XCTAssertEqual(s.rules.map(\.id), ["floor-3-wifi", "ethernet-en8"])
        XCTAssertEqual(s.cas.map(\.rules), [["floor-3-wifi", "ethernet-en8"]])
        XCTAssertEqual(s.interfaces.map(\.trust.networkID), ["floor-3-wifi", "ethernet-en8"])
        XCTAssertEqual(s.interfaces.map(\.trust.reason), before.interfaces.map(\.trust.reason))
        let plan = await g.plan
        XCTAssertEqual(plan?.places.map(\.network), ["floor-3-wifi", "ethernet-en8"])
        let text = await wire(g)
        XCTAssertFalse(text.contains("office-wifi"), text)
        XCTAssertTrue(text.contains("\"network\":\"floor-3-wifi\""), text)

        // No listener churn, no scan, no new certificate, CA, key or device.
        let after = await g.open()
        XCTAssertEqual(after, open)
        XCTAssertEqual(t.factory.openCount, opened, "nothing opened")
        XCTAssertEqual(t.factory.closedBindings.count, closed, "nothing closed")
        XCTAssertEqual(t.scanner.count, scans, "nothing scanned again")
        XCTAssertEqual(try t.files.readText(t.paths.caCertificate(1)), caPEM)
        XCTAssertEqual(try t.files.readText(t.paths.serverCertificate(1)), serverPEM)
        XCTAssertEqual(s.cas.map(\.server?.fingerprint), before.cas.map(\.server?.fingerprint))
        XCTAssertEqual(s.devices, devices)
        XCTAssertEqual([t.keys.has(.ca(1)), t.keys.has(.deviceSigning)], keys)
        XCTAssertEqual(s.listeners, before.listeners)

        // The log: one line, and no trust change for the interface it trusts.
        let lines = Array(t.log.recent.dropFirst(logged))
        XCTAssertEqual(lines.count, 1, lines.joined(separator: "\n"))
        XCTAssertTrue(lines[0].hasSuffix("rule office-wifi renamed floor-3-wifi"), lines[0])

        // A restart reads it as renamed; and the interface it trusts is under it.
        let again = try TestDaemon(sharing: t)
        let g2 = again.gateway
        await g2.start()
        await g2.networkChanged([wifi, ethernet])
        let s2 = await g2.state()
        XCTAssertEqual(s2.interfaces.map(\.trust.networkID), ["floor-3-wifi", "ethernet-en8"])
        await g2.shutdown()

        // Renamed back, the same way.
        guard case .success = await g.renameRule(id: "floor-3-wifi", to: "office-wifi") else { return XCTFail("renamed back") }
        let back = await g.state()
        XCTAssertEqual(back.rules.map(\.id), ["office-wifi", "ethernet-en8"])
        XCTAssertEqual(t.factory.openCount, opened)
        XCTAssertEqual(t.lines("renamed").count, 2)
        XCTAssertTrue(t.lines("trust changed").allSatisfy { !$0.contains("floor-3-wifi") }, t.lines("trust changed").joined(separator: "\n"))
    }

    func testARenameIsRefusedForAnIDThatCantBeOneAnotherRulesItsOwnOrNoRule() async throws {
        let (t, g) = try await started()
        let config = try XCTUnwrap(try t.files.readConfig())
        let generation = await g.state().generation
        let cases: [(String, String, Int, String)] = [
            ("office-wifi", "Floor 3", 422, "bad-id"),
            ("office-wifi", "floor_3", 422, "bad-id"),
            ("office-wifi", "-wifi", 422, "bad-id"),
            ("office-wifi", "", 422, "bad-id"),
            ("office-wifi", String(repeating: "a", count: 33), 422, "bad-id"),
            ("office-wifi", "ünï", 422, "bad-id"),
            ("office-wifi", "ethernet-en8", 409, "exists"),
            ("office-wifi", "office-wifi", 422, "same-id"),
            ("lab-wifi", "floor-3-wifi", 404, "no-rule"),
        ]
        for (id, newID, status, code) in cases {
            guard case .failure(let refusal) = await g.renameRule(id: id, to: newID) else {
                XCTFail("\(id) → \(newID): refused")
                continue
            }
            XCTAssertEqual([refusal.status, refusal.code] as [AnyHashable], [status, code] as [AnyHashable], "\(id) → \(newID)")
            XCTAssertFalse(refusal.message.isEmpty)
        }
        guard case .failure(let taken) = await g.renameRule(id: "office-wifi", to: "ethernet-en8") else { return XCTFail("taken") }
        XCTAssertEqual(taken.message, "there's a network rule ethernet-en8 already")
        guard case .failure(let bad) = await g.renameRule(id: "office-wifi", to: "Floor 3") else { return XCTFail("bad") }
        XCTAssertEqual(bad.message, "Floor 3 can't be a rule's id: it's lowercase letters, digits and -, at most 32, and starts with a letter or a digit")
        guard case .failure(let same) = await g.renameRule(id: "office-wifi", to: "office-wifi") else { return XCTFail("same") }
        XCTAssertEqual(same.message, "office-wifi is that rule's id already")
        XCTAssertEqual(try XCTUnwrap(try t.files.readConfig()), config, "config.json as it was")
        let unchanged = await g.state().generation
        XCTAssertEqual(unchanged, generation)
        XCTAssertEqual(t.lines("renamed"), [])

        // Not ready: nothing to rename yet.
        let fresh = try TestDaemon()
        guard case .failure(let notReady) = await fresh.gateway.renameRule(id: "office-wifi", to: "floor-3-wifi") else {
            return XCTFail("not ready")
        }
        XCTAssertEqual(notReady.status, 503)
    }

    func testTheRouterRenamesThroughTheRealGateway() async throws {
        let (t, g) = try await started()
        defer { withExtendedLifetime(t) {} }
        let api = AdminAPI(gateway: g, version: DaemonIdentity.version, files: ["index.html": Data("{{csrf}}".utf8)], csrf: "t", user: 501)
        func post(_ path: String, _ body: String) -> AdminRequest {
            AdminRequest(
                method: .POST, uri: path,
                headers: ["Host": "localhost:9171", "Content-Type": "application/json", "X-SLL-CSRF": "t", "Origin": "http://localhost:9171"],
                body: Data(body.utf8)
            ) { PeerIdentity(command: "Safari", executablePath: "/Applications/Safari.app/Contents/MacOS/Safari", uid: 501) }
        }
        let ok = await api.handle(post("/api/v1/networks/office-wifi/rename", #"{"id":"floor-3-wifi"}"#))
        XCTAssertEqual(ok.status.code, 200, ok.text)
        XCTAssertEqual((ok.json["rule"] as? [String: Any])?["id"] as? String, "floor-3-wifi")
        XCTAssertEqual((ok.json["rule"] as? [String: Any])?["ca"] as? Int, 1)
        XCTAssertEqual(try Contract.schema().check(try JSONSerialization.jsonObject(with: ok.body), against: "Action"), [])
        for (body, status, code) in [(#"{"id":"ethernet-en8"}"#, 409, "exists"), (#"{"id":"Floor 3"}"#, 422, "bad-id"),
                                     (#"{"id":"floor-3-wifi"}"#, 422, "same-id")] {
            let r = await api.handle(post("/api/v1/networks/floor-3-wifi/rename", body))
            XCTAssertEqual(r.status.code, UInt(status), r.text)
            XCTAssertEqual(r.json["error"] as? String, code)
        }
        let gone = await api.handle(post("/api/v1/networks/office-wifi/rename", #"{"id":"x"}"#))
        XCTAssertEqual(gone.status.code, 404)
        XCTAssertEqual(gone.json["error"] as? String, "no-rule")
    }

    func check(_ value: some Encodable, _ definition: String, file: StaticString = #filePath, line: UInt = #line) throws {
        let json = try JSONSerialization.jsonObject(with: Wire.encode(value))
        XCTAssertEqual(try Contract.schema().check(json, against: definition), [], definition, file: file, line: line)
    }
}
