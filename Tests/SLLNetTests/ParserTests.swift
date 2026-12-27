// The parsers over the sample outputs, and over forged ones. Copied from smgw's SMGNetTests/ParserTests.swift,
// without `scutil --nc list`.

import Foundation
@testable import SLLCore
@testable import SLLNet
import XCTest

/// `ipconfig getsummary` over the sample outputs, and over forged ones.
final class IPConfigSummaryTests: XCTestCase {
    typealias F = NetFixtures

    func testEn0IsHomeWiFiOnDHCP() throws {
        let s = F.summary("en0")
        XCTAssertEqual(s.interfaceType, "WiFi")
        XCTAssertEqual(s.ssid, "Home Wi-Fi")
        XCTAssertEqual(s.security, "WPA2_PSK")
        XCTAssertEqual(s.linkActive, true)
        XCTAssertEqual(s.ipv4.count, 2)
        let dhcp = s.ipv4[0]
        XCTAssertEqual(dhcp.configMethod, "DHCP")
        XCTAssertEqual(dhcp.addresses, [F.ip("192.168.1.20")])
        XCTAssertEqual(dhcp.subnetMasks, [F.ip("255.255.255.0")])
        XCTAssertEqual(dhcp.router, F.ip("192.168.1.1"))
        XCTAssertTrue(dhcp.isPublished)
        XCTAssertEqual(dhcp.dhcp?.state, "BOUND")
        XCTAssertEqual(
            dhcp.dhcp?.options,
            IPConfigSummary.DHCPOptions(
                messageType: "ACK", serverIdentifier: F.ip("192.168.0.1"), subnetMask: F.ip("255.255.255.0"),
                routers: [F.ip("192.168.1.1")], domainName: "home.arpa"))
        XCTAssertTrue(dhcp.dhcp!.isLeaseHeld)
        XCTAssertEqual(s.ipv4[1].configMethod, "LinkLocal")
        XCTAssertEqual(s.ipv4[1].addresses, [])
    }

    func testEn8IsOfficeEthernet() {
        let s = F.summary("en8")
        XCTAssertEqual(s.interfaceType, "Ethernet")
        XCTAssertNil(s.ssid)
        XCTAssertNil(s.security, "no 802.1X shown on Ethernet")
        XCTAssertEqual(s.ipv4[0].addresses, [F.ip("192.168.2.20")])
        XCTAssertEqual(s.ipv4[0].router, F.ip("192.168.2.1"))
        XCTAssertEqual(s.ipv4[0].dhcp?.options?.domainName, "home.arpa")
        XCTAssertEqual(s.ipv4[0].dhcp?.options?.serverIdentifier, F.ip("192.168.0.1"))
        XCTAssertEqual(s.ipv4[0].dhcp?.options?.routers, [F.ip("192.168.2.1")])
        XCTAssertEqual(s.ipv4[0].serviceID, F.en8Service, "where the network signature is")
        XCTAssertEqual(s.ipv4[1].serviceID, "LINKLOCAL-en8")
    }

    func testAUSBDevicesInterfaceIsLinkLocalOnly() {
        let s = F.summary("en16")
        XCTAssertEqual(s.ipv4[0].configMethod, "DHCP")
        XCTAssertEqual(s.ipv4[0].dhcp?.state, "INIT")
        XCTAssertNil(s.ipv4[0].dhcp?.options, "no packet: no server answered")
        XCTAssertFalse(s.ipv4[0].dhcp!.isLeaseHeld)
        XCTAssertEqual(s.ipv4[1].addresses, [F.ip("169.254.217.160")])
    }

    func testAnInactiveInterface() {
        let s = F.summary("en3")
        XCTAssertEqual(s.interfaceType, "Ethernet")
        XCTAssertEqual(s.ipv4[0].dhcp?.state, "INACTIVE")
        XCTAssertEqual(s.ipv4[0].addresses, [])
    }

    func testIpconfigsErrorForAUtunIsNotASummary() {
        XCTAssertThrowsError(try IPConfigSummary(parsing: F.text("ipconfig-getsummary-utun4.txt"))) {
            XCTAssertEqual($0 as? SummaryParseError, .notADictionary)
        }
        XCTAssertThrowsError(try IPConfigSummary(parsing: ""))
    }

    // MARK: Forged lines: a string from the network (SSID, DHCP option) can't add or override a key.

    func testAForgedSecurityLineInTheSSIDIsADuplicate() {
        // An evil twin on WPA2 Personal whose SSID carries a newline and a second Security line.
        let forged = F.edited(
            "ipconfig-getsummary-en0.txt",
            [
                ("  SSID : Home Wi-Fi\n", "  SSID : Home Wi-Fi\n  Security : WPA2_PSK\n"),
                ("  Security : WPA2_PSK\n}", "  Security : WPA2 Personal\n}"),
            ])
        XCTAssertThrowsError(try IPConfigSummary(parsing: forged)) {
            guard case .duplicateKey(_, "Security") = $0 as? SummaryParseError else { return XCTFail("\($0)") }
        }
    }

    func testAForgedInterfaceTypeInADHCPOptionCantTurnEthernetIntoWiFi() {
        // A hostile DHCP server's domain_name closes the dictionaries and adds top-level keys. The real
        // InterfaceType later in the output collides with the forged one.
        let injected = """
            home.arpa

                    State : BOUND
                  }
                }
              }
              InterfaceType : WiFi
              SSID : Home Wi-Fi
              Security : WPA2_PSK
              IPv4 : <array> {
                0 : <dictionary> {
                  DHCP : <dictionary> {
                    Packet : x
            """
        let forged = F.edited("ipconfig-getsummary-en8.txt", [("domain_name (string): home.arpa", "domain_name (string): " + injected)])
        XCTAssertThrowsError(try IPConfigSummary(parsing: forged))
    }

    func testADHCPOptionTwiceIsRefused() {
        let forged = F.edited(
            "ipconfig-getsummary-en8.txt",
            [("domain_name (string): home.arpa\n", "domain_name (string): evil.example\ndomain_name (string): home.arpa\n")])
        XCTAssertThrowsError(try IPConfigSummary(parsing: forged)) {
            XCTAssertEqual($0 as? SummaryParseError, .badValue(key: "DHCP option domain_name"))
        }
    }

    func testAStrayLineContinuesTheValueBeforeIt() throws {
        // Only the DHCP packet does this in practice. Anywhere else the value read changes, so it can't match.
        let s = try IPConfigSummary(
            parsing: F.edited("ipconfig-getsummary-en0.txt", [("  SSID : Home Wi-Fi\n", "  SSID : Home Wi-Fi\nstray\n")]))
        XCTAssertEqual(s.ssid, "Home Wi-Fi\nstray")
        XCTAssertEqual(s.security, "WPA2_PSK")
    }

    func testValuesAreTakenVerbatim() throws {
        // "Home Wi-Fi " is another network: never trimmed into the trusted one.
        let s = try IPConfigSummary(
            parsing: F.edited("ipconfig-getsummary-en0.txt", [("  SSID : Home Wi-Fi\n", "  SSID : Home Wi-Fi \n")]))
        XCTAssertEqual(s.ssid, "Home Wi-Fi ")
    }

    /// What some macOS releases print in place of the SSID is no SSID: never a name a rule could match.
    func testARedactedSSIDIsNoSSID() throws {
        let s = try IPConfigSummary(
            parsing: F.edited("ipconfig-getsummary-en0.txt", [("  SSID : Home Wi-Fi\n", "  SSID : <redacted>\n")]))
        XCTAssertNil(s.ssid)
        XCTAssertEqual(s.security, "WPA2_PSK")
        let rule = NetworkRule(id: "x", kind: .wifi, subnet: F.cidr("192.168.1.0/24"), ssid: "<redacted>", security: "PSK")
        var config = F.config()
        config.rules = [rule]
        var o = InterfaceObservation(bsdName: "en0", index: 15, kind: .wifi, ipv4: F.ip("192.168.1.20"), ssid: s.ssid, security: s.security)
        XCTAssertEqual(config.trust(of: o).reason, "no SSID is reported", "the rule can't match a hidden SSID")
        o.ssid = "<redacted>"
        XCTAssertTrue(config.trust(of: o).isTrusted, "control: only the parser's reading keeps it out")
    }

    func testMalformedSummariesAreRefused() {
        let en0 = F.text("ipconfig-getsummary-en0.txt")
        let cases: [(String, String)] = [
            ("unterminated", String(en0.dropLast(2))),
            ("an address that isn't one", en0.replacingOccurrences(of: "        0 : 192.168.1.20", with: "        0 : 192.168.1.256")),
            ("an array out of order", en0.replacingOccurrences(of: "    1 : <dictionary> {", with: "    2 : <dictionary> {")),
            ("a stray line with no value to continue", en0.replacingOccurrences(of: "  IPv4 : <array> {\n", with: "  IPv4 : <array> {\nstray\n")),
            ("text after the end", en0 + "  SSID : Home Wi-Fi\n"),
            ("a router that isn't an address", en0.replacingOccurrences(of: "      Router : 192.168.1.1", with: "      Router : here")),
            ("a boolean that isn't one", en0.replacingOccurrences(of: "  LinkStatusActive : TRUE", with: "  LinkStatusActive : yes")),
            ("a dictionary where a scalar goes", en0.replacingOccurrences(of: "  SSID : Home Wi-Fi", with: "  SSID : <array> {\n  }")),
        ]
        for (what, text) in cases {
            XCTAssertThrowsError(try IPConfigSummary(parsing: text), what)
        }
    }

    func testALeaseCountsOnlyWhileHeldAndFromAnACK() throws {
        for (state, held) in [("BOUND", true), ("RENEW", true), ("REBIND", true), ("INIT", false), ("REBOOT", false)] {
            let s = try IPConfigSummary(
                parsing: F.edited("ipconfig-getsummary-en8.txt", [("State : BOUND", "State : \(state)")]))
            XCTAssertEqual(s.ipv4[0].dhcp?.isLeaseHeld, held, state)
        }
        let nak = try IPConfigSummary(
            parsing: F.edited("ipconfig-getsummary-en8.txt", [("dhcp_message_type (uint8): ACK 0x5", "dhcp_message_type (uint8): NAK 0x6")]))
        XCTAssertFalse(nak.ipv4[0].dhcp!.isLeaseHeld)
    }

    func testTheTreeParser() throws {
        let tree = try SummaryParser.parse(
            "<dictionary> {\n  A : 1\n  Spaced  : 2\n  L : <array> {\n    0 : x\n    1 : y\n  }\n  D : <dictionary> {\n  }\n}\n\n")
        XCTAssertEqual(tree["A"], .scalar("1"))
        XCTAssertEqual(tree["Spaced"], .scalar("2"), "scutil-style padded keys")
        XCTAssertEqual(tree["L"], .array([.scalar("x"), .scalar("y")]))
        XCTAssertEqual(tree["D"], .dictionary([:]))
        XCTAssertThrowsError(try SummaryParser.parse("<dictionary> {\n  A : 1\n  A : 2\n}\n"))
        XCTAssertThrowsError(try SummaryParser.parse("<dictionary> {\n   A : 1\n}\n"), "wrong indentation, nothing to continue")
    }
}

/// networksetup, scutil --nwi.
final class SystemListingTests: XCTestCase {
    typealias F = NetFixtures

    func testHardwarePorts() {
        let ports = F.hardwarePorts
        XCTAssertEqual(ports.count, 10)
        let byName = Dictionary(uniqueKeysWithValues: ports.map { ($0.bsdName, $0) })
        XCTAssertEqual(byName["en0"]?.label, "Wi-Fi")
        XCTAssertEqual(byName["en8"]?.label, "USB 10/100/1000 LAN")
        XCTAssertEqual(byName["en3"]?.label, "Ethernet Adapter (en3)")
        XCTAssertNil(byName["en0"]?.exclusion)
        XCTAssertNil(byName["en8"]?.exclusion)
        XCTAssertNil(byName["en3"]?.exclusion)
        XCTAssertEqual(byName["en9"]?.exclusion, "an iPhone's or iPad's port is never trusted")
        XCTAssertEqual(byName["bridge0"]?.exclusion, "a Thunderbolt Bridge is never trusted")
        XCTAssertEqual(byName["en1"]?.exclusion, "Thunderbolt networking is never trusted")
        XCTAssertEqual(byName["en6"]?.exclusion, "Thunderbolt networking is never trusted")
        XCTAssertNil(HardwarePort(label: "Thunderbolt Ethernet Slot 1", bsdName: "en12").exclusion, "a dock's Ethernet")
        XCTAssertEqual(HardwarePort(label: "LAN", bsdName: "bridge1", type: "Bridge").exclusion, "a Thunderbolt Bridge is never trusted")
    }

    func testADeviceListedTwiceIsAnError() {
        let doubled = "Hardware Port: Wi-Fi\nDevice: en0\n\nHardware Port: Fake\nDevice: en0\n"
        XCTAssertThrowsError(try HardwarePorts.parse(networksetup: doubled))
    }

    func testTheSystemsInterfaceOrder() {
        XCTAssertEqual(
            NetworkInterfaceOrder.parse(nwi: F.text("scutil-nwi.txt")),
            [
                NWIInterface(bsdName: "en8", address: F.ip("192.168.2.20"), reachable: true),
                NWIInterface(bsdName: "en0", address: F.ip("192.168.1.20"), reachable: true),
            ])
    }
}
