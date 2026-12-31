// The exposure plan: each service on or off, everywhere trusted, at the CA covering each address.

import Foundation
@testable import SLLCore
import XCTest

final class ExposureTests: XCTestCase {
    let both = [Fixtures.en0, Fixtures.en8]

    func addresses(_ plan: ExposurePlan, _ service: ServiceRef) -> [String] {
        plan.bindings.filter { $0.service == service }.map(\.description).sorted()
    }

    func testAServiceThatsOnListensAtEveryTrustedAddress() {
        let plan = Fixtures.config().exposurePlan(interfaces: both)
        XCTAssertEqual(addresses(plan, .service("notes")), [
            "service notes on 192.168.1.20:4280 (en0)", "service notes on 192.168.2.20:4280 (en8)",
        ])
        XCTAssertEqual(plan.state(of: .service("notes")), .live([Fixtures.ip("192.168.1.20"), Fixtures.ip("192.168.2.20")]))
        XCTAssertEqual(plan.state(of: .service("logs")), .off)
        XCTAssertTrue(addresses(plan, .service("logs")).isEmpty)
        XCTAssertEqual(addresses(plan, .home), ["home on 192.168.1.20:8443 (en0)", "home on 192.168.2.20:8443 (en8)"])
        XCTAssertEqual(Set(plan.bindings.map(\.ca)), [1])
        XCTAssertEqual(plan.bindings.first { $0.interface == "en8" }?.interfaceIndex, 22)
        XCTAssertEqual(plan.places.map(\.network), ["home-wifi", "home-ethernet"])
        XCTAssertEqual(plan.bindings.count, 4)
    }

    func testUnpluggingEthernetLeavesWiFi() {
        let plan = Fixtures.config().exposurePlan(interfaces: [Fixtures.en0])
        XCTAssertEqual(addresses(plan, .service("notes")), ["service notes on 192.168.1.20:4280 (en0)"])
        XCTAssertEqual(addresses(plan, .home), ["home on 192.168.1.20:8443 (en0)"])
    }

    func testSwitchingSLLOffOnAnInterfaceClosesItThereAndKeepsItTrusted() {
        var c = Fixtures.config()
        c.rules[1].setSwitchedOff(true, on: "en8")
        let plan = c.exposurePlan(interfaces: both)
        XCTAssertEqual(plan.switchedOff, ["en8"])
        XCTAssertEqual(plan.trust["en8"]?.networkID, "home-ethernet", "the rule still trusts it")
        XCTAssertNil(plan.unusable["en8"])
        XCTAssertEqual(plan.places.map(\.interface), ["en0"])
        XCTAssertEqual(Set(plan.bindings.map(\.interface)), ["en0"], "the home page too")
        XCTAssertEqual(plan.state(of: .service("notes")), .live([Fixtures.ip("192.168.1.20")]))

        // Gone and back: still off, by the config alone.
        XCTAssertEqual(c.exposurePlan(interfaces: [Fixtures.en0]).switchedOff, [])
        XCTAssertEqual(c.exposurePlan(interfaces: both), plan)

        // Another interface the same rule trusts isn't switched off with it.
        let e = Fixtures.en8
        let other = InterfaceObservation(
            bsdName: "en9", index: 23, kind: .ethernet, label: e.label, ipv4: e.ipv4, subnet: e.subnet, viaDHCP: true,
            dhcpDomain: e.dhcpDomain, router: e.router, routerMAC: e.routerMAC, dhcpServer: e.dhcpServer)
        XCTAssertTrue(c.exposurePlan(interfaces: [Fixtures.en8, other]).bindings.allSatisfy { $0.interface == "en9" })
        XCTAssertFalse(c.exposurePlan(interfaces: [Fixtures.en8, other]).bindings.isEmpty)

        // Off everywhere: waiting, and why.
        c.rules[0].setSwitchedOff(true, on: "en0")
        let off = c.exposurePlan(interfaces: both)
        XCTAssertTrue(off.bindings.isEmpty)
        XCTAssertEqual(off.state(of: .home), .waiting("SLL is switched off on every trusted interface"))
        XCTAssertEqual(off.state(of: .service("logs")), .off)
        // On again: as before, and the config has no trace of it.
        c.rules[0].setSwitchedOff(false, on: "en0")
        c.rules[1].setSwitchedOff(false, on: "en8")
        XCTAssertEqual(c, Fixtures.config())
    }

    func testAnUntrustedNetworkOpensNothing() {
        var guest = Fixtures.en0
        guest.ssid = "Guest Wi-Fi"
        let plan = Fixtures.config().exposurePlan(interfaces: [guest])
        XCTAssertTrue(plan.bindings.isEmpty)
        XCTAssertEqual(plan.state(of: .home), .waiting("the Mac isn't on a trusted network now"))
        XCTAssertEqual(plan.state(of: .service("notes")), .waiting("the Mac isn't on a trusted network now"))
        XCTAssertEqual(plan.trust["en0"]?.reason, #"SSID "Guest Wi-Fi" isn't trusted"#)
    }

    func testAFreshInstallOpensNothing() {
        let plan = Config.fresh(hostLabel: "Example MacBook Pro").exposurePlan(interfaces: both)
        XCTAssertTrue(plan.bindings.isEmpty)
        XCTAssertEqual(plan.state(of: .home), .waiting("no network is trusted yet"))
    }

    func testEachAddressGetsTheCACoveringIt() {
        var c = Fixtures.config()
        c.cas = [
            CARecord(number: 1, ranges: [Fixtures.cidr("192.168.1.0/24")]),
            CARecord(number: 2, ranges: [Fixtures.cidr("192.168.2.0/24")]),
        ]
        c.nextCANumber = 3
        let plan = c.exposurePlan(interfaces: both)
        XCTAssertEqual(Set(plan.bindings.filter { $0.interface == "en0" }.map(\.ca)), [1])
        XCTAssertEqual(Set(plan.bindings.filter { $0.interface == "en8" }.map(\.ca)), [2])
    }

    func testATrustedAddressNoCACoversOpensNothingThere() {
        var c = Fixtures.config()
        c.cas[0].ranges = [Fixtures.cidr("192.168.1.0/24")]
        let plan = c.exposurePlan(interfaces: both)
        XCTAssertEqual(plan.places.map(\.interface), ["en0"])
        XCTAssertEqual(plan.unusable["en8"], "no CA names 192.168.2.20: trust its network again, or replace the CAs")
        XCTAssertFalse(plan.bindings.contains { $0.interface == "en8" })
        var retired = c
        retired.cas[0].retired = true
        XCTAssertTrue(retired.exposurePlan(interfaces: both).bindings.isEmpty, "a retired CA's addresses close")
    }

    func testAnInterfaceWithoutAnIndexIsntListenedOn() {
        var gone = Fixtures.en8
        gone.index = nil
        let plan = Fixtures.config().exposurePlan(interfaces: [Fixtures.en0, gone])
        XCTAssertEqual(plan.unusable["en8"], "it has no interface index to pin to")
        XCTAssertFalse(plan.bindings.contains { $0.interface == "en8" })
    }

    func testANewAddressMovesTheListenersWithNoChangeToTheConfig() {
        var moved = Fixtures.en0
        moved.ipv4 = Fixtures.ip("192.168.1.77")
        let plan = Fixtures.config().exposurePlan(interfaces: [moved])
        XCTAssertEqual(addresses(plan, .service("notes")), ["service notes on 192.168.1.77:4280 (en0)"])
    }

    func testTheHomePortFollowsTheConfig() {
        var c = Fixtures.config()
        c.homePort = 9443
        XCTAssertEqual(Set(c.exposurePlan(interfaces: both).bindings.filter { $0.service == .home }.map(\.port)), [9443])
    }
}
