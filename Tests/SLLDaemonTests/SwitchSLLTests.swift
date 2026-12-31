// Switching SLL off and on on one interface (docs/DESIGN.md 5): its listeners close and open; the rule still trusts it,
// and no CA or certificate changes. Kept in the rule, so it's still off after the Mac leaves the network and comes
// back, or restarts, until it's switched on; as it's asked for already, nothing is written. Refused: a rule that isn't
// there, an interface that isn't on that rule now, a daemon that isn't ready.

import Foundation
@testable import SLLAdmin
@testable import SLLCore
@testable import SLLDaemon
import SLLNet
import SLLSchemaCheck
import XCTest

final class SwitchSLLTests: XCTestCase {
    let wifi = Net.wifi()
    let ethernet = Net.ethernet()
    var onWiFi: Binding { binding(.service("notes"), wifi, port: 4280, ca: 1) }
    var onEthernet: Binding { binding(.service("notes"), ethernet, port: 4280, ca: 1) }

    func started() async throws -> (TestDaemon, Gateway) {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule, Net.ethernetRule], services: [Net.notes], cas: [["10.20.30.0/23", "10.20.40.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi, ethernet])
        return (t, g)
    }

    func check(_ value: some Encodable, _ definition: String, file: StaticString = #filePath, line: UInt = #line) throws {
        let json = try JSONSerialization.jsonObject(with: Wire.encode(value))
        XCTAssertEqual(try Contract.schema().check(json, against: definition), [], definition, file: file, line: line)
    }

    func testOffClosesItsListenersAndKeepsItTrustedThenOnOpensThemAgain() async throws {
        let (t, g) = try await started()
        let config = try XCTUnwrap(try t.files.readConfig())
        let serverPEM = try t.files.readText(t.paths.serverCertificate(1))
        let start = await g.open()
        XCTAssertEqual(start, [onWiFi, onEthernet])
        let before = await g.state()
        XCTAssertEqual(before.interfaces.map(\.switchedOff), [false, false])

        guard case .success(let off) = await g.switchSLL(network: "ethernet-en8", interface: "en8", on: false) else {
            return XCTFail("switched off")
        }
        XCTAssertEqual(off.rule.switchedOff, ["en8"])
        XCTAssertEqual(off.ca, 1)
        try check(ActionWire(off), "Action")
        let left = await g.open()
        XCTAssertEqual(left, [onWiFi], "closed there alone")
        XCTAssertTrue(t.factory.closedBindings.contains(onEthernet))

        // The rule and its trust as they were: only the switch in config.json, no new certificate.
        let s = await g.state()
        XCTAssertGreaterThan(s.generation, before.generation, "the page's ETag moves")
        XCTAssertEqual(s.interfaces.map(\.trust), before.interfaces.map(\.trust))
        XCTAssertEqual(s.interfaces.map(\.switchedOff), [false, true])
        XCTAssertEqual(s.services.first?.state, .live([wifi.ipv4!]), "still served on the Wi-Fi, at its address alone")
        try check(StateWire(s, version: DaemonIdentity.version), "State")
        var expected = config
        expected.rules[1].switchedOff = ["en8"]
        XCTAssertEqual(try XCTUnwrap(try t.files.readConfig()), expected)
        XCTAssertEqual(try t.files.readText(t.paths.serverCertificate(1)), serverPEM)
        XCTAssertEqual(t.lines("SLL switched off on en8, network ethernet-en8").count, 1)

        guard case .success(let on) = await g.switchSLL(network: "ethernet-en8", interface: "en8", on: true) else {
            return XCTFail("switched on")
        }
        XCTAssertNil(on.rule.switchedOff)
        let again = await g.open()
        XCTAssertEqual(again, [onWiFi, onEthernet])
        XCTAssertEqual(try XCTUnwrap(try t.files.readConfig()), config, "config.json as it was")
        XCTAssertEqual(t.lines("SLL switched on on en8, network ethernet-en8").count, 1)
    }

    func testItStaysOffAfterLeavingAndARestart() async throws {
        let (t, g) = try await started()
        guard case .success = await g.switchSLL(network: "ethernet-en8", interface: "en8", on: false) else {
            return XCTFail("switched off")
        }
        await g.networkChanged([wifi])
        await g.networkChanged([wifi, ethernet])
        let back = await g.open()
        XCTAssertEqual(back, [onWiFi], "back on the network: still off")
        await g.shutdown()

        let again = try TestDaemon(sharing: t)
        let g2 = again.gateway
        await g2.start()
        await g2.networkChanged([wifi, ethernet])
        let restarted = await g2.open()
        XCTAssertEqual(restarted, [onWiFi], "after a restart: still off")
        await g2.shutdown()
    }

    func testOffOnEveryInterfaceTheServicesWait() async throws {
        let (t, g) = try await started()
        defer { withExtendedLifetime(t) {} }
        for (rule, bsd) in [("office-wifi", "en0"), ("ethernet-en8", "en8")] {
            guard case .success = await g.switchSLL(network: rule, interface: bsd, on: false) else { return XCTFail(rule) }
        }
        let open = await g.open()
        XCTAssertEqual(open, [])
        let s = await g.state()
        XCTAssertEqual(s.services.first?.state, .waiting("SLL is switched off on every trusted interface"))
        XCTAssertEqual(s.home, .waiting("SLL is switched off on every trusted interface"))
    }

    func testAlreadyAsAskedAndRefusals() async throws {
        let (t, g) = try await started()
        let config = try XCTUnwrap(try t.files.readConfig())
        let generation = await g.state().generation
        guard case .success(let same) = await g.switchSLL(network: "office-wifi", interface: "en0", on: true) else {
            return XCTFail("on already")
        }
        XCTAssertNil(same.rule.switchedOff)

        let cases: [(String, String, Int, String)] = [
            ("lab-wifi", "en0", 404, "no-rule"),
            ("office-wifi", "en8", 409, "changed"),
            ("office-wifi", "en99", 409, "changed"),
        ]
        for (rule, bsd, status, code) in cases {
            guard case .failure(let refusal) = await g.switchSLL(network: rule, interface: bsd, on: false) else {
                XCTFail("\(bsd) on \(rule): refused")
                continue
            }
            XCTAssertEqual([refusal.status, refusal.code] as [AnyHashable], [status, code] as [AnyHashable], "\(bsd) on \(rule)")
            XCTAssertFalse(refusal.message.isEmpty)
        }
        XCTAssertEqual(try XCTUnwrap(try t.files.readConfig()), config, "config.json as it was")
        let unchanged = await g.state().generation
        XCTAssertEqual(unchanged, generation)
        XCTAssertEqual(t.lines("SLL switched"), [])

        // Not ready: nothing to switch yet.
        let fresh = try TestDaemon()
        guard case .failure(let notReady) = await fresh.gateway.switchSLL(network: "office-wifi", interface: "en0", on: false) else {
            return XCTFail("not ready")
        }
        XCTAssertEqual(notReady.status, 503)
    }
}
