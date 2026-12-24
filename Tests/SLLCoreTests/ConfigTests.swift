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
              "server_in" : "192.168.0.1/32", "subnet" : "192.168.2.0/24" }
          ],
          "services" : [
            { "enabled" : true, "id" : "notes", "name" : "Notes", "port" : 4280, "websocket" : false },
            { "enabled" : false, "id" : "logs", "name" : "Logs", "port" : 4290, "websocket" : true }
          ]
        }
        """

    // MARK: Round trips

    func testTheSampleReadsAsTheFixture() throws {
        XCTAssertEqual(try decode(Self.sample), Fixtures.config())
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
