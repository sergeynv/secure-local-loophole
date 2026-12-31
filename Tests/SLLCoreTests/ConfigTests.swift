// config.json: round trips, strict decoding, the validation rules, and a fresh install's state.

import Foundation
@testable import SLLCore
import XCTest

final class ConfigTests: XCTestCase {
    func decode(_ json: String) throws -> Config {
        let config = try StrictJSON.decode(Config.self, from: Data(json.utf8), what: "config.json")
        try config.validate()
        return config
    }

    static let sample = """
        {
          "cas" : [ { "number" : 1, "ranges" : [ "192.168.1.0/24", "192.168.2.0/24" ], "retired" : false } ],
          "format" : "sll/config/1",
          "home_port" : 8443,
          "host_label" : "Example MacBook Pro",
          "next_ca_number" : 2,
          "rules" : [
            { "id" : "home-wifi", "kind" : "wifi", "security" : "PSK|SAE", "ssid" : "Home Wi-Fi", "subnet" : "192.168.1.0/24" },
            { "dhcp_domain" : "home.arpa", "id" : "home-ethernet", "kind" : "ethernet", "router_in" : "192.168.2.1/32",
              "router_mac" : "aa:bb:cc:dd:ee:ff", "subnet" : "192.168.2.0/24" }
          ],
          "services" : [
            { "enabled" : true, "id" : "notes", "name" : "Notes", "port" : 4280, "websocket" : false },
            { "enabled" : false, "id" : "logs", "name" : "Logs", "port" : 4290, "websocket" : true }
          ]
        }
        """

    /// A config.json from before router_mac: its Ethernet rule pins the DHCP server and no hardware address.
    static let olderSample = sample.replacingOccurrences(
        of: "\"router_mac\" : \"aa:bb:cc:dd:ee:ff\"", with: "\"server_in\" : \"192.168.0.1/32\"")

    // MARK: Round trips

    func testTheSampleReadsAsTheFixture() throws {
        XCTAssertEqual(try decode(Self.sample), Fixtures.config())
    }

    /// An older config loads and validates as it is: router_mac is optional, server_in still allowed.
    func testAConfigFromBeforeRouterMACStillLoads() throws {
        XCTAssertNotEqual(Self.olderSample, Self.sample)
        var older = Fixtures.config()
        older.rules[1] = Fixtures.olderEthernetRule
        XCTAssertEqual(try decode(Self.olderSample), older)
        XCTAssertEqual(try StrictJSON.decode(Config.self, from: try StrictJSON.encode(older), what: "x"), older)
    }

    /// Where SLL is switched off is written only when it is somewhere, so a config from before it is as it was.
    func testWhereSLLIsSwitchedOffRoundTrips() throws {
        XCTAssertFalse(String(decoding: try StrictJSON.encode(Fixtures.config()), as: UTF8.self).contains("switched_off"))
        var c = Fixtures.config()
        c.rules[0].setSwitchedOff(true, on: "en8")
        c.rules[0].setSwitchedOff(true, on: "en0")
        c.rules[0].setSwitchedOff(true, on: "en0")
        XCTAssertEqual(c.rules[0].switchedOff, ["en0", "en8"], "sorted, each once")
        try c.validate()
        XCTAssertEqual(try StrictJSON.decode(Config.self, from: try StrictJSON.encode(c), what: "x"), c)
        c.rules[0].setSwitchedOff(false, on: "en0")
        c.rules[0].setSwitchedOff(false, on: "en8")
        XCTAssertNil(c.rules[0].switchedOff)
    }

    func testARoundTripIsExact() throws {
        let config = Fixtures.config()
        let data = try StrictJSON.encode(config)
        XCTAssertEqual(try StrictJSON.decode(Config.self, from: data, what: "config.json"), config)
        XCTAssertEqual(try StrictJSON.encode(try StrictJSON.decode(Config.self, from: data, what: "x")), data, "stable bytes")
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertTrue(text.contains("\"192.168.1.0/24\""), "blocks as text, slashes unescaped")
        XCTAssertTrue(text.hasSuffix("}\n"))
        XCTAssertFalse(text.contains("null"), "absent fields are left out, never null")
        XCTAssertTrue(text.contains("\"router_mac\" : \"aa:bb:cc:dd:ee:ff\""), "a hardware address as text")
        XCTAssertFalse(text.contains("server_in"), "absent")
    }

    // MARK: Strict decoding

    func testAnUnknownFieldRefusesTheWholeFile() {
        let cases: [(String, String)] = [
            (Self.sample.replacingOccurrences(of: "\"format\"", with: "\"extra\" : 1, \"format\""), "extra"),
            (Self.sample.replacingOccurrences(of: "\"id\" : \"notes\",", with: "\"id\" : \"notes\", \"read_only\" : true,"),
             "services[0].read_only"),
            (Self.sample.replacingOccurrences(of: "\"retired\" : false", with: "\"retired\" : false, \"pinned\" : \"x\""),
             "cas[0].pinned"),
            (Self.sample.replacingOccurrences(of: "\"ssid\" : \"Home Wi-Fi\",", with: "\"ssid\" : \"Home Wi-Fi\", \"vpn\" : {},"),
             "rules[0].vpn"),
            (Self.sample.replacingOccurrences(of: "\"security\" : \"PSK|SAE\",", with: "\"security\" : \"PSK|SAE\", \"router_in\" : null,"),
             "rules[0].router_in"),
        ]
        for (json, path) in cases {
            XCTAssertThrowsError(try decode(json), path) {
                XCTAssertEqual($0 as? StrictJSONError, .unknownField("config.json", path))
            }
        }
    }

    func testABadValueRefusesTheWholeFile() {
        let cases: [(String, String, String)] = [
            ("\"192.168.2.0/24\" ]", "\"192.168.2.1/24\" ]", "host bits"),
            ("\"port\" : 4280", "\"port\" : \"4280\"", "a string for a number"),
            ("\"kind\" : \"wifi\"", "\"kind\" : \"vpn\"", "a VPN rule"),
            ("\"enabled\" : true", "\"enabled\" : 1", "a number for a Bool"),
            ("\"next_ca_number\" : 2,", "", "a missing field"),
            ("\"router_in\" : \"192.168.2.1/32\"", "\"router_in\" : \"192.168.2.256/32\"", "not an address"),
            ("aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF", "a hardware address in uppercase"),
            ("aa:bb:cc:dd:ee:ff", "aa:bb:c:dd:ee:ff", "a hardware address with a zero left out"),
            ("aa:bb:cc:dd:ee:ff", "aa-bb-cc-dd-ee-ff", "a hardware address with dashes"),
            ("aa:bb:cc:dd:ee:ff", "aabb.ccdd.eeff", "a hardware address with dots"),
            ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee", "five bytes"),
            ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff:00", "seven bytes"),
            ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:fg", "not hex"),
            ("aa:bb:cc:dd:ee:ff", " aa:bb:cc:dd:ee:ff", "a space"),
            ("\"aa:bb:cc:dd:ee:ff\"", "170", "a number for a hardware address"),
        ]
        for (a, b, why) in cases {
            let json = Self.sample.replacingOccurrences(of: a, with: b)
            XCTAssertNotEqual(json, Self.sample, why)
            XCTAssertThrowsError(try decode(json), why) { XCTAssertTrue($0 is StrictJSONError, "\(why): \($0)") }
        }
        XCTAssertThrowsError(try decode("[]"))
        XCTAssertThrowsError(try decode("not json"))
    }

    func testAMalformedFileSaysWhere() {
        let json = Self.sample.replacingOccurrences(of: "\"192.168.2.0/24\" ]", with: "\"192.168.2.1/24\" ]")
        XCTAssertThrowsError(try decode(json)) {
            let text = "\($0)"
            XCTAssertTrue(text.contains("config.json can't be read: cas[0].ranges[1] is invalid"), text)
            XCTAssertTrue(text.contains("host bits set"), text)
        }
        let upper = Self.sample.replacingOccurrences(of: "aa:bb:cc:dd:ee:ff", with: "AA:BB:CC:DD:EE:FF")
        XCTAssertThrowsError(try decode(upper)) {
            let text = "\($0)"
            XCTAssertTrue(text.contains("config.json can't be read: rules[1].router_mac is invalid"), text)
            XCTAssertTrue(text.contains("six pairs of lowercase hex digits"), text)
        }
    }

    // MARK: Hardware addresses

    func testAHardwareAddressIsWrittenOneWay() throws {
        let m = try HardwareAddress("aa:bb:cc:0d:0e:0f")
        XCTAssertEqual(m.octets, [0xaa, 0xbb, 0xcc, 0x0d, 0x0e, 0x0f])
        XCTAssertEqual(m.description, "aa:bb:cc:0d:0e:0f")
        for bad in ["AA:BB:CC:0D:0E:0F", "aa:bb:cc:d:e:f", "aa-bb-cc-0d-0e-0f", "aa:bb:cc:0d:0e", "aa:bb:cc:0d:0e:0f:10", "", "aa:bb:cc:0d:0e:0f\n",
                    "aa:bb:cc:0d:0e:0g", "aa:bb:cc:0d:0e::f", "+a:bb:cc:0d:0e:0f"] {
            XCTAssertThrowsError(try HardwareAddress(bad), bad) {
                XCTAssertEqual($0 as? AddressError, .notHardwareAddress(bad))
            }
        }
    }

    /// What the system prints, normalized: arp drops leading zeros, some tools write uppercase.
    func testAReportedHardwareAddressIsNormalized() {
        XCTAssertEqual(HardwareAddress(reported: "aa:bb:c:d:e:f")?.description, "aa:bb:0c:0d:0e:0f")
        XCTAssertEqual(HardwareAddress(reported: "AA:BB:CC:DD:EE:FF")?.description, "aa:bb:cc:dd:ee:ff")
        XCTAssertEqual(HardwareAddress(reported: "0:0:5e:0:1:1")?.description, "00:00:5e:00:01:01")
        for bad in ["aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "aa:bb:cc:dd:ee:", "aa:bb:cc:dd:ee:fff", "aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:+f",
                    "aa:bb:cc:dd:ee: f", "(incomplete)", ""] {
            XCTAssertNil(HardwareAddress(reported: bad), bad)
        }
        XCTAssertEqual(HardwareAddress(bytes: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])?.description, "aa:bb:cc:dd:ee:ff")
        XCTAssertNil(HardwareAddress(bytes: [0xaa, 0xbb, 0xcc]))
        XCTAssertTrue(Fixtures.mac("aa:bb:cc:dd:ee:ff").isStation)
        XCTAssertFalse(Fixtures.mac("01:00:5e:00:00:01").isStation, "multicast")
        XCTAssertFalse(Fixtures.mac("ff:ff:ff:ff:ff:ff").isStation, "broadcast")
        XCTAssertFalse(Fixtures.mac("00:00:00:00:00:00").isStation, "unresolved")
    }

    // MARK: Validation

    func issues(_ change: (inout Config) -> Void) -> [String] {
        var c = Fixtures.config()
        change(&c)
        return c.validationIssues().map(\.description)
    }

    func testTheSampleIsValid() {
        XCTAssertEqual(issues { _ in }, [])
    }

    func testTheFormatAndHostLabel() {
        XCTAssertEqual(issues { $0.format = "sll/config/2" }, [#"format: is "sll/config/2", this version reads "sll/config/1" only"#])
        XCTAssertEqual(issues { $0.hostLabel = "Example, Mac" }.count, 1)
        XCTAssertEqual(issues { $0.hostLabel = "" }.count, 1)
    }

    func testServicePorts() {
        for port in [80, 443, 1023, 9171, 8443, 47100, 47282, 47400, 65536] {
            XCTAssertEqual(issues { $0.services[0].port = port }.count, 1, "\(port)")
        }
        for port in [1024, 4280 + 1, 47099, 47401, 65535] {
            XCTAssertEqual(issues { $0.services[0].port = port }, [], "\(port)")
        }
        XCTAssertEqual(issues { $0.services[1].port = 4280 }, ["services[logs].port: 4280 is already service notes's"])
        XCTAssertEqual(issues { $0.homePort = 4280 }.count, 1, "the home port can't be a service's")
        XCTAssertEqual(issues { $0.homePort = 443 }.count, 1, "home is unprivileged too")
        XCTAssertEqual(issues { $0.homePort = 9443 }, [], "another home port frees 8443 for a service")
        XCTAssertFalse(Ports.isAllowedServicePort(8443))
        XCTAssertTrue(Ports.isAllowedServicePort(8443, homePort: 9443))
    }

    func testServiceIDsAndNames() {
        XCTAssertEqual(issues { $0.services[1].id = "notes" }, ["services[notes].id: is used twice"])
        XCTAssertEqual(issues { $0.services[0].id = "Notes" }.count, 1)
        XCTAssertEqual(issues { $0.services[0].name = "" }.count, 1)
        XCTAssertEqual(issues { $0.services[0].name = "a\u{7}" }.count, 1)
    }

    func testRules() {
        XCTAssertEqual(issues { $0.rules[1].id = "home-wifi" }, ["rules[home-wifi].id: is used twice"])
        XCTAssertEqual(issues { $0.rules[0].ssid = nil }, ["rules[home-wifi].ssid: is required for a wifi rule"])
        XCTAssertEqual(issues { $0.rules[0].security = "" }, ["rules[home-wifi].security: is required for a wifi rule"])
        XCTAssertEqual(issues { $0.rules[0].routerIn = Fixtures.cidr("192.168.1.1/32") }, [
            "rules[home-wifi].router_in: doesn't apply to a wifi rule",
        ])
        XCTAssertEqual(issues { $0.rules[1].routerIn = nil }, ["rules[home-ethernet].router_in: is required for a ethernet rule"])
        XCTAssertEqual(issues { $0.rules[1].ssid = "x" }, ["rules[home-ethernet].ssid: doesn't apply to a ethernet rule"])
        XCTAssertEqual(issues { $0.rules[1].routerIn = Fixtures.cidr("192.168.0.0/16") }.count, 1, "a router block that adds nothing")
        XCTAssertEqual(issues { $0.rules[0].ssid = "<redacted>" }.count, 1)
        XCTAssertEqual(issues { $0.rules[0].security = "PSK|NONE" }.count, 1, "an open network's security")
        XCTAssertEqual(issues { $0.rules[0].security = "wpa2" }.count, 1, "not as ipconfig writes it")
        XCTAssertEqual(issues { $0.rules[0].ssid = "Home\u{200B}Wi-Fi" }, [
            "rules[home-wifi].ssid: holds U+200B, which the page can't show as it is",
        ])
        XCTAssertEqual(issues { $0.rules[1].dhcpDomain = "home arpa" }.count, 1)
    }

    func testWhereSLLIsSwitchedOff() {
        XCTAssertEqual(issues { $0.rules[0].switchedOff = ["en0", "en16"] }, [])
        XCTAssertEqual(issues { $0.rules[0].switchedOff = [] }, ["rules[home-wifi].switched_off: names no interface: leave it out"])
        XCTAssertEqual(issues { $0.rules[0].switchedOff = ["en0", "en0"] }, ["rules[home-wifi].switched_off: names an interface twice"])
        for bad in ["", "en", "0", "EN0", "en0 ", "en0;rm", "averyverylongname0"] {
            XCTAssertEqual(issues { $0.rules[0].switchedOff = [bad] }.count, 1, bad)
        }
        XCTAssertEqual(issues { $0.rules[0].switchedOff = (0...NetworkRule.maxSwitchedOff).map { "en\($0)" } }.count, 1)
    }

    func testTheRoutersHardwareAddress() {
        XCTAssertEqual(issues { $0.rules[0].routerMAC = Fixtures.mac("aa:bb:cc:dd:ee:ff") }, [
            "rules[home-wifi].router_mac: doesn't apply to a wifi rule",
        ])
        XCTAssertEqual(issues { $0.rules[1].routerMAC = nil }, [], "optional: a rule from before it still loads")
        XCTAssertEqual(issues { $0.rules[1] = Fixtures.olderEthernetRule }, [], "and so does one with the DHCP server")
        XCTAssertEqual(issues { $0.rules[1].routerMAC = Fixtures.mac("01:00:5e:00:00:01") }, [
            "rules[home-ethernet].router_mac: 01:00:5e:00:00:01 can't be a router's: it is a multicast or broadcast address",
        ])
        XCTAssertEqual(issues { $0.rules[1].routerMAC = Fixtures.mac("ff:ff:ff:ff:ff:ff") }.count, 1, "broadcast")
        XCTAssertEqual(issues { $0.rules[1].routerMAC = Fixtures.mac("00:00:00:00:00:00") }, [
            "rules[home-ethernet].router_mac: 00:00:00:00:00:00 can't be a router's: it is all zeros",
        ])
        XCTAssertEqual(issues { $0.rules[1].routerMAC = Fixtures.mac("02:00:00:00:00:01") }, [], "locally administered is fine")
    }

    func testTheCaps() {
        XCTAssertEqual(issues { $0.rules[0].subnet = Fixtures.cidr("10.0.0.0/15") }, ["rules[home-wifi].subnet: 10.0.0.0/15 is wider than a /16"])
        XCTAssertEqual(issues { $0.rules[0].subnet = Fixtures.cidr("10.0.0.0/16") }, [])
        XCTAssertEqual(issues { $0.cas[0].ranges.append(Fixtures.cidr("10.0.0.0/12")) }, ["cas[1].ranges: 10.0.0.0/12 is wider than a /16"])
        let nine = (0..<9).map { Fixtures.cidr("10.\($0).0.0/16") }
        XCTAssertEqual(issues { $0.cas[0].ranges = nine }, ["cas[1].ranges: a CA names at most 8 subnets, not 9"])
        XCTAssertEqual(issues { $0.cas[0].ranges = Array(nine.prefix(8)) }, [])
    }

    func testNoAddressIsCoveredByTwoCAs() {
        XCTAssertEqual(issues {
            $0.cas.append(CARecord(number: 2, ranges: [Fixtures.cidr("192.168.0.0/16")]))
            $0.nextCANumber = 3
        }, [
            "cas[2].ranges: 192.168.0.0/16 overlaps CA 1's 192.168.1.0/24: no address may be covered by two CAs",
        ])
        XCTAssertEqual(issues {
            $0.cas[0].retired = true
            $0.cas.append(CARecord(number: 2, ranges: [Fixtures.cidr("192.168.0.0/16")]))
            $0.nextCANumber = 3
        }, [], "a retired CA's ranges are free")
        XCTAssertEqual(issues { $0.cas[0].ranges.append(Fixtures.cidr("192.168.1.128/25")) }, [
            "cas[1].ranges: 192.168.1.128/25 overlaps 192.168.1.0/24",
        ])
        XCTAssertEqual(issues { $0.cas[0].ranges = [] }, ["cas[1].ranges: a CA names at least one subnet"])
    }

    func testCANumbers() {
        XCTAssertEqual(issues { $0.nextCANumber = 1 }, ["cas[1].number: must be below next_ca_number 1"])
        XCTAssertEqual(issues { $0.cas.append(CARecord(number: 1, ranges: [Fixtures.cidr("10.0.0.0/24")], retired: true)) }, [
            "cas[1].number: is used twice",
        ])
        XCTAssertEqual(issues { $0.cas[0].number = 0 }, ["cas[0].number: must be 1 or more"])
    }

    func testTheCAsLookups() {
        let c = Fixtures.config()
        XCTAssertEqual(c.ca(covering: Fixtures.ip("192.168.2.20"))?.number, 1)
        XCTAssertNil(c.ca(covering: Fixtures.ip("192.168.3.20")))
        var retired = c
        retired.cas[0].retired = true
        XCTAssertNil(retired.ca(covering: Fixtures.ip("192.168.2.20")), "a retired CA covers nothing")
        XCTAssertEqual(retired.ca(number: 1)?.retired, true)
    }

    // MARK: A fresh install

    func testAFreshConfigIsValidAndEmpty() throws {
        let fresh = Config.fresh(hostLabel: "Example MacBook Pro")
        XCTAssertEqual(fresh.validationIssues(), [])
        XCTAssertTrue(fresh.rules.isEmpty)
        XCTAssertTrue(fresh.services.isEmpty)
        XCTAssertTrue(fresh.cas.isEmpty)
        XCTAssertEqual(fresh.nextCANumber, 1)
        XCTAssertEqual(fresh.homePort, 8443)
        XCTAssertEqual(Config.fresh(hostLabel: "  Sam's Mac!  ").hostLabel, "Sams Mac")
        XCTAssertEqual(Config.fresh(hostLabel: "ÉÉÉ").hostLabel, "Mac", "a name that cleans to nothing")
        XCTAssertEqual(try StrictJSON.decode(Config.self, from: try StrictJSON.encode(fresh), what: "x"), fresh)
    }
}
