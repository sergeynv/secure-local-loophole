// An interface's label, the daemon's side of the page's rule. The cases are smgw's shared table
// (web/fixtures/v1/labels.json there), without VPNs; the web side (docs/PLAN.md step 8) makes them a fixture both
// sides check.

import Foundation
@testable import SLLCore
import XCTest

final class InterfaceLabelTests: XCTestCase {
    struct Case {
        var facts: InterfaceFacts
        var kind: String
        var text: String
    }

    static func c(
        _ bsd: String, _ kind: String, label: String = "", name: String? = nil, ssid: String? = nil,
        network: String? = nil, address: String? = nil, badge: String, text: String
    ) -> Case {
        Case(
            facts: InterfaceFacts(bsd: bsd, kind: kind, label: label, name: name, ssid: ssid, network: network, address: address),
            kind: badge, text: text)
    }

    static let cases: [Case] = [
        c("en0", "wifi", label: "Wi-Fi", name: "Wi-Fi", ssid: "Home Wi-Fi", network: "home-wifi", address: "192.168.1.20",
          badge: "wifi", text: "Home Wi-Fi (en0 · Wi-Fi)"),
        c("en0", "wifi", label: "Wi-Fi", name: "Wi-Fi", ssid: "Guest Wi-Fi", address: "192.168.1.20", badge: "wifi",
          text: "Guest Wi-Fi (en0 · Wi-Fi)"),
        c("en0", "wifi", label: "Wi-Fi", name: "Wi-Fi", address: "10.0.0.5", badge: "wifi", text: "Wi-Fi (en0)"),
        c("en0", "wifi", label: "WI-FI", name: "WI-FI", address: "10.0.0.5", badge: "wifi", text: "Wi-Fi (en0)"),
        c("en8", "ethernet", label: "USB 10/100/1000 LAN", name: "USB 10/100/1000 LAN", network: "home-ethernet",
          address: "192.168.2.20", badge: "ethernet", text: "Ethernet (en8 · USB 10/100/1000 LAN)"),
        c("en9", "ethernet", label: "Ethernet", name: "Ethernet", network: "home-ethernet", address: "192.168.2.21",
          badge: "ethernet", text: "Ethernet (en9)"),
        c("en8", "ethernet", label: "USB 10/100/1000 LAN", name: "USB 10/100/1000 LAN", address: "192.168.2.20",
          badge: "ethernet", text: "Ethernet (en8 · USB 10/100/1000 LAN)"),
        c("en3", "other", label: "Ethernet Adapter (en3)", name: "Ethernet Adapter", badge: "other",
          text: "no IPv4 address (en3 · Ethernet Adapter)"),
        c("en6", "other", label: "Bluetooth PAN", name: "Bluetooth PAN", address: "10.1.1.2", badge: "other",
          text: "other (en6 · Bluetooth PAN)"),
        c("lo0", "loopback", label: "Loopback", name: "Loopback", address: "127.0.0.1", badge: "loopback", text: "loopback (lo0)"),
        c("en16", "other", address: "169.254.217.160", badge: "device", text: "device link (en16)"),
        c("en9", "other", label: "iPhone USB", name: "iPhone USB", badge: "device", text: "device link (en9 · iPhone USB)"),
        c("en10", "other", label: "iPad USB", name: "iPad USB", address: "172.20.10.2", badge: "device",
          text: "device link (en10 · iPad USB)"),
        c("en11", "other", label: "iPhoneX Dock", name: "iPhoneX Dock", address: "10.1.1.3", badge: "other",
          text: "other (en11 · iPhoneX Dock)"),
        c("anpi0", "other", badge: "device", text: "device link (anpi0)"),
        c("en21", "other", badge: "device", text: "device link (en21)"),
        c("utun4", "other", name: "Tunnel", badge: "tunnel", text: "tunnel (utun4)"),
        c("utun5", "other", label: "Office", name: "Office", address: "192.168.12.3", badge: "tunnel",
          text: "tunnel (utun5 · Office)"),
        c("ipsec0", "other", badge: "tunnel", text: "tunnel (ipsec0)"),
        c("bridge0", "other", label: "Thunderbolt Bridge", name: "Thunderbolt Bridge", badge: "bridge",
          text: "bridge (bridge0 · Thunderbolt Bridge)"),
        c("en1", "other", label: "Thunderbolt 1", name: "Thunderbolt 1", badge: "bridge", text: "bridge (en1 · Thunderbolt 1)"),
        c("en12", "other", label: "Thunderbolt Ethernet Slot 1", name: "Thunderbolt Ethernet Slot 1", address: "10.1.1.4",
          badge: "other", text: "other (en12 · Thunderbolt Ethernet Slot 1)"),
        c("awdl0", "other", name: "AWDL", badge: "awdl", text: "AWDL (awdl0)"),
        c("llw0", "other", name: "Low-latency WLAN", badge: "llw", text: "low-latency WLAN (llw0)"),
        c("17", "other", name: "known only by its index", badge: "other", text: "no IPv4 address (17)"),
    ]

    func testTheSharedCases() {
        for c in Self.cases {
            XCTAssertEqual(InterfaceLabel.kind(of: c.facts), c.kind, c.text)
            XCTAssertEqual(InterfaceLabel.text(c.facts), c.text)
        }
        XCTAssertEqual(InterfaceLabel.absent("en5"), "not present (en5)")
        // Every kind is some case's.
        XCTAssertEqual(Set(Self.cases.map(\.kind) + ["absent"]), Set(InterfaceLabel.words.keys))
    }

    func testFactsFromJSON() throws {
        let json: [String: Any] = ["bsd": "en0", "kind": "wifi", "label": "Wi-Fi", "name": "Wi-Fi", "ssid": "Home Wi-Fi"]
        XCTAssertEqual(InterfaceLabel.text(try XCTUnwrap(InterfaceFacts(json: json))), "Home Wi-Fi (en0 · Wi-Fi)")
        XCTAssertNil(InterfaceFacts(json: ["kind": "wifi"]), "no bsd")
    }

    /// The daemon's facts for an observed interface are the state's fields, so its label is the page's.
    func testAnObservationsFactsAreTheStates() {
        let config = Fixtures.config()
        XCTAssertEqual(InterfaceLabel.text(InterfaceFacts(Fixtures.en0, config.trust(of: Fixtures.en0))), "Home Wi-Fi (en0 · Wi-Fi)")
        XCTAssertEqual(
            InterfaceLabel.text(InterfaceFacts(Fixtures.en8, config.trust(of: Fixtures.en8))), "Ethernet (en8 · USB 10/100/1000 LAN)",
            "trusted: the word, not its rule's id")
        var en3 = InterfaceObservation(bsdName: "en3", index: 9, kind: .other, label: "Ethernet Adapter (en3)", ipv4: nil)
        XCTAssertEqual(InterfaceLabel.text(InterfaceFacts(en3, config.trust(of: en3))), "no IPv4 address (en3 · Ethernet Adapter)")
        en3.label = ""
        XCTAssertEqual(InterfaceLabel.text(InterfaceFacts(en3, config.trust(of: en3))), "device link (en3)")
    }

    /// The log's and `loophole status`'s line for an interface's trust; a place on an interface, as the page writes one.
    func testTheTrustLine() {
        let config = Fixtures.config()
        let v = config.trust(of: Fixtures.en0)
        XCTAssertEqual(
            InterfaceLabel.trustLine(InterfaceFacts(Fixtures.en0, v), trusted: v.isTrusted, reason: v.reason),
            "Home Wi-Fi (en0 · Wi-Fi) 192.168.1.20: trusted, network home-wifi, on Home Wi-Fi (WPA2_PSK)")
        let gone = InterfaceObservation(bsdName: "en3", index: 9, kind: .other, label: "Ethernet Adapter (en3)", ipv4: nil)
        let w = config.trust(of: gone)
        XCTAssertEqual(
            InterfaceLabel.trustLine(InterfaceFacts(gone, w), trusted: w.isTrusted, reason: w.reason),
            "no IPv4 address (en3 · Ethernet Adapter): not trusted, it has no IPv4 address")
        XCTAssertEqual(InterfaceLabel.at("192.168.1.20:8443", "Home Wi-Fi (en0 · Wi-Fi)"), "192.168.1.20:8443 · Home Wi-Fi (en0 · Wi-Fi)")
    }

    func testAPortsKindAndName() {
        XCTAssertEqual(InterfaceLabel.portKind(type: "IEEE80211", label: "Wi-Fi"), "wifi")
        XCTAssertEqual(InterfaceLabel.portKind(type: "Ethernet", label: "USB 10/100/1000 LAN"), "ethernet")
        XCTAssertEqual(InterfaceLabel.portKind(type: "Ethernet", label: "iPhone USB"), "other", "never trusted")
        XCTAssertEqual(InterfaceLabel.portKind(type: "Ethernet", label: "Thunderbolt 1"), "other", "never trusted")
        XCTAssertEqual(InterfaceLabel.portKind(type: "Bridge", label: "Thunderbolt Bridge"), "other")
        XCTAssertEqual(InterfaceLabel.portKind(type: nil, label: "Wi-Fi"), "other", "no type, no kind")
        XCTAssertEqual(InterfaceLabel.portName("Ethernet Adapter (en3)", bsd: "en3"), "Ethernet Adapter")
        XCTAssertEqual(InterfaceLabel.portName("Ethernet Adapter (en4)", bsd: "en3"), "Ethernet Adapter (en4)", "another's stays")
        XCTAssertNil(InterfaceLabel.portName(" (en3) ", bsd: "en3"))
        XCTAssertNil(InterfaceLabel.portName("", bsd: "en3"))
    }
}
