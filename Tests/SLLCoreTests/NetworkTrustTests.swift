// Network trust over the sample interfaces (en0 on Home Wi-Fi with WPA2_PSK, en8 on home.arpa's DHCP) and synthetic
// ones. Ported from smgw's SMGCoreTests/NetworkTrustTests.swift, without VPNs.

import Foundation
@testable import SLLCore
import XCTest

final class NetworkTrustTests: XCTestCase {
    let config = Fixtures.config()

    func testTheSampleInterfacesAreTrusted() {
        let wifi = config.trust(of: Fixtures.en0)
        XCTAssertEqual(wifi.networkID, "home-wifi")
        XCTAssertEqual(wifi.reason, "on Home Wi-Fi (WPA2_PSK)")
        let ethernet = config.trust(of: Fixtures.en8)
        XCTAssertEqual(ethernet.networkID, "home-ethernet")
        XCTAssertEqual(ethernet.reason, "on Ethernet (router 192.168.2.1, aa:bb:cc:dd:ee:ff)")
    }

    func testGuestWiFiIsNotTrusted() {
        var o = Fixtures.en0
        o.ssid = "Guest Wi-Fi"
        o.ipv4 = Fixtures.ip("172.16.116.20")
        let v = config.trust(of: o)
        XCTAssertFalse(v.isTrusted)
        XCTAssertEqual(v.reason, #"SSID "Guest Wi-Fi" isn't trusted"#)
    }

    func testAnEvilTwinWithoutThePasswordIsNotTrusted() {
        // A hostile network named Home Wi-Fi, handing out 192.168.1.x, but open: it needn't know the network's
        // password, so its security isn't the rule's.
        var o = Fixtures.en0
        o.security = "NONE"
        let v = config.trust(of: o)
        XCTAssertFalse(v.isTrusted)
        XCTAssertEqual(v.reason, "security NONE on Home Wi-Fi isn't PSK or SAE")
    }

    /// `PSK|SAE`: a router moving between WPA2 and WPA3 Personal stays trusted; an open network never is.
    func testSecurityAlternatives() {
        for reported in ["WPA2_PSK", "WPA3_SAE", "FT_PSK", "FT_SAE", "SHA256_PSK", "WPA_PSK"] {
            var o = Fixtures.en0
            o.security = reported
            XCTAssertEqual(config.trust(of: o).networkID, "home-wifi", reported)
        }
        for reported in ["NONE", "FT_8021X", "UNKNOWN", "UNRECOGNIZED", ""] {
            var o = Fixtures.en0
            o.security = reported
            XCTAssertFalse(config.trust(of: o).isTrusted, reported)
        }
        XCTAssertTrue(
            NetworkRule(id: "x", kind: .wifi, subnet: Fixtures.cidr("10.0.0.0/16"), security: "8021X").securityMatches("FT_8021X"))
    }

    func testTheAddressMustBeInTheSubnet() {
        var elsewhere = Fixtures.en0
        elsewhere.ipv4 = Fixtures.ip("192.168.3.20")
        XCTAssertEqual(config.trust(of: elsewhere).reason, "its address isn't in 192.168.1.0/24")
        var unknownSecurity = Fixtures.en0
        unknownSecurity.security = nil
        XCTAssertFalse(config.trust(of: unknownSecurity).isTrusted)
    }

    func testEthernetNeedsItsRouterAndWhatDHCPGave() {
        var router = Fixtures.en8
        router.router = Fixtures.ip("192.168.2.254")
        XCTAssertEqual(config.trust(of: router).reason, "the router 192.168.2.254 isn't in 192.168.2.1/32")
        var server = Fixtures.en8
        server.dhcpServer = Fixtures.ip("192.168.0.2")
        XCTAssertTrue(config.trust(of: server).isTrusted, "a rule trusting makes now doesn't pin the DHCP server")
        var noDHCP = Fixtures.en8
        noDHCP.viaDHCP = false
        XCTAssertEqual(config.trust(of: noDHCP).reason, "its address isn't from DHCP", "a manual address")
        var otherDomain = Fixtures.en8
        otherDomain.dhcpDomain = "example.com"
        XCTAssertEqual(config.trust(of: otherDomain).reason, "the DHCP domain example.com isn't home.arpa")
        var upperDomain = Fixtures.en8
        upperDomain.dhcpDomain = "Home.ARPA"
        XCTAssertTrue(config.trust(of: upperDomain).isTrusted, "domains compare case-insensitively")
        var noRules = config
        noRules.rules.removeAll { $0.kind == .ethernet }
        XCTAssertEqual(noRules.trust(of: Fixtures.en8).reason, "no rule trusts ethernet interfaces")
    }

    /// An Ethernet rule that pins the router's hardware address: the same one is trusted; another, or none known yet,
    /// isn't, and the reason says which.
    func testTheRoutersHardwareAddress() {
        XCTAssertEqual(config.trust(of: Fixtures.en8).networkID, "home-ethernet", "equal")
        var other = Fixtures.en8
        other.routerMAC = Fixtures.mac("aa:bb:cc:dd:ee:01")
        XCTAssertEqual(config.trust(of: other), TrustVerdict(
            networkID: nil, reason: "the router's hardware address aa:bb:cc:dd:ee:01 isn't aa:bb:cc:dd:ee:ff"))
        var unknown = Fixtures.en8
        unknown.routerMAC = nil
        XCTAssertEqual(config.trust(of: unknown), TrustVerdict(
            networkID: nil, reason: "the router's hardware address isn't known yet"), "fail closed")
        var elsewhere = Fixtures.en8
        elsewhere.router = Fixtures.ip("192.168.2.254")
        XCTAssertEqual(config.trust(of: elsewhere).reason, "the router 192.168.2.254 isn't in 192.168.2.1/32", "the address first")
    }

    /// A rule from before router_mac, with the DHCP server's /32: it matches as it did, whatever the router's hardware
    /// address, and still checks the DHCP server.
    func testAnOlderEthernetRuleMatchesAsBefore() {
        var c = config
        c.rules[1] = Fixtures.olderEthernetRule
        XCTAssertEqual(c.validationIssues(), [])
        let v = c.trust(of: Fixtures.en8)
        XCTAssertEqual(v.networkID, "home-ethernet")
        XCTAssertEqual(v.reason, "on Ethernet (router 192.168.2.1)")
        var unknown = Fixtures.en8
        unknown.routerMAC = nil
        XCTAssertEqual(c.trust(of: unknown).networkID, "home-ethernet", "no hardware address asked for")
        var other = Fixtures.en8
        other.routerMAC = Fixtures.mac("aa:bb:cc:dd:ee:01")
        XCTAssertEqual(c.trust(of: other).networkID, "home-ethernet")
        var server = Fixtures.en8
        server.dhcpServer = Fixtures.ip("192.168.0.2")
        XCTAssertEqual(c.trust(of: server).reason, "the DHCP server 192.168.0.2 isn't in 192.168.0.1/32")
        server.dhcpServer = nil
        XCTAssertEqual(c.trust(of: server).reason, "the DHCP server (none) isn't in 192.168.0.1/32")
    }

    /// The DHCP options are only asked for when the rule has them, so a network whose addresses are set by hand can
    /// be trusted too; an Ethernet rule then needs only its router.
    func testTheDHCPOptionsAreOptional() throws {
        var c = config
        c.rules[1].serverIn = nil
        c.rules[1].dhcpDomain = nil
        var wired = Fixtures.en8
        wired.viaDHCP = false
        wired.dhcpServer = nil
        wired.dhcpDomain = nil
        XCTAssertEqual(c.trust(of: wired).networkID, "home-ethernet")
        wired.router = nil
        XCTAssertEqual(c.trust(of: wired).reason, "the router (none) isn't in 192.168.2.1/32", "the router is what it needs")
        XCTAssertEqual(c.validationIssues(), [])
        var manual = Fixtures.en0
        manual.viaDHCP = false
        XCTAssertEqual(c.trust(of: manual).networkID, "home-wifi", "a Wi-Fi rule asks for no DHCP option")
    }

    func testAFreshConfigTrustsNothing() {
        let fresh = Config.fresh(hostLabel: "Example MacBook Pro")
        XCTAssertEqual(fresh.trust(of: Fixtures.en0).reason, "no rule trusts wifi interfaces")
        XCTAssertEqual(fresh.trust(of: Fixtures.en8).reason, "no rule trusts ethernet interfaces")
    }

    /// Every reason is a clause about the interface that names neither it nor its address.
    func testNeverTrustedInterfaces() {
        var iPhoneUSB = Fixtures.en8
        iPhoneUSB.bsdName = "en9"
        iPhoneUSB.excludedReason = PortExclusion.reason(label: "iPhone USB", type: "Ethernet")
        XCTAssertEqual(config.trust(of: iPhoneUSB).reason, "an iPhone's or iPad's port is never trusted")

        for name in ["awdl0", "llw0", "ap1", "anpi0", "bridge0", "lo0", "utun4"] {
            var o = Fixtures.en8
            o.bsdName = name
            let v = config.trust(of: o)
            XCTAssertFalse(v.isTrusted, name)
            XCTAssertEqual(v.reason, "\(name.dropLast()) interfaces are never trusted", name)
        }

        var linkLocal = Fixtures.en8
        linkLocal.ipv4 = Fixtures.ip("169.254.3.4")
        XCTAssertEqual(config.trust(of: linkLocal).reason, "its address is link-local")

        var down = Fixtures.en0
        down.ipv4 = nil
        XCTAssertEqual(config.trust(of: down).reason, "it has no IPv4 address")

        var unread = Fixtures.en0
        unread.excludedReason = "its network wasn't read"
        XCTAssertEqual(config.trust(of: unread).reason, "its network wasn't read")
    }

    func testThePortsNeverTrusted() {
        XCTAssertEqual(PortExclusion.reason(label: "iPad USB", type: "Ethernet"), "an iPhone's or iPad's port is never trusted")
        XCTAssertEqual(PortExclusion.reason(label: "Thunderbolt Bridge", type: "Bridge"), "a Thunderbolt Bridge is never trusted")
        XCTAssertEqual(PortExclusion.reason(label: "LAN", type: "Bridge"), "a Thunderbolt Bridge is never trusted")
        XCTAssertEqual(PortExclusion.reason(label: "Thunderbolt 2", type: "Ethernet"), "Thunderbolt networking is never trusted")
        XCTAssertNil(PortExclusion.reason(label: "Thunderbolt Ethernet Slot 1", type: "Ethernet"), "a dock's Ethernet")
        XCTAssertNil(PortExclusion.reason(label: "Wi-Fi", type: "IEEE80211"))
    }
}
