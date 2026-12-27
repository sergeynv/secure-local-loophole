// From readings to observations to trust and listeners: the sample fixtures, then synthetic networks: Guest Wi-Fi,
// another home's Wi-Fi, iPhone USB, a utun with an address, a hostile network with the right name and addresses but
// no password, and readings that fail. Adapted from smgw's SMGNetTests/NetworkClassifierTests.swift, without VPNs.

import Foundation
@testable import SLLCore
@testable import SLLNet
import XCTest

final class NetworkClassifierTests: XCTestCase {
    typealias F = NetFixtures

    func testTheSampleConfigIsValid() throws {
        try F.config().validate()
    }

    func testIpconfigRunsOnlyForTheHardwarePortsWithAnAddress() {
        let names = F.interfaces.filter { NetworkClassifier.needsSummary($0, hardwarePorts: F.hardwarePorts) }.map(\.bsdName)
        XCTAssertEqual(names, ["en0", "en8"], "not lo0, not the link-local USB devices, not utun, awdl or bridge0")
    }

    func testTheSampleInterfaces() throws {
        let list = NetworkClassifier.observations(F.snapshot())
        let en0 = try XCTUnwrap(F.observation(list, "en0"))
        XCTAssertEqual(
            en0,
            InterfaceObservation(
                bsdName: "en0", index: 15, kind: .wifi, label: "Wi-Fi", ipv4: F.ip("192.168.1.20"),
                subnet: F.cidr("192.168.1.0/24"), viaDHCP: true, dhcpDomain: "home.arpa", router: F.ip("192.168.1.1"),
                routerMAC: F.wifiRouterMAC, dhcpServer: F.ip("192.168.0.1"), ssid: "Home Wi-Fi", security: "WPA2_PSK"))
        let en8 = try XCTUnwrap(F.observation(list, "en8"))
        XCTAssertEqual(
            en8,
            InterfaceObservation(
                bsdName: "en8", index: 28, kind: .ethernet, label: "USB 10/100/1000 LAN", ipv4: F.ip("192.168.2.20"),
                subnet: F.cidr("192.168.2.0/24"), viaDHCP: true, dhcpDomain: "home.arpa", router: F.ip("192.168.2.1"),
                routerMAC: F.ethernetRouterMAC, dhcpServer: F.ip("192.168.0.1")))

        // Every hardware port is a column, present or not; USB devices' link-local interfaces are excluded.
        XCTAssertEqual(F.observation(list, "en9")?.excludedReason, "an iPhone's or iPad's port is never trusted")
        XCTAssertNil(F.observation(list, "en9")?.ipv4)
        XCTAssertEqual(F.observation(list, "en16")?.excludedReason, "it isn't one of this Mac's hardware ports")
        XCTAssertEqual(F.observation(list, "en16")?.ipv4, F.ip("169.254.217.160"))
        XCTAssertNotNil(F.observation(list, "bridge0"))
        XCTAssertNil(F.observation(list, "lo0"), "loopback is never a column")
        XCTAssertNil(F.observation(list, "utun4"), "no address, no hardware port: not a column")
        XCTAssertEqual(list.map(\.bsdName), list.map(\.bsdName).sorted())
    }

    func testTheSampleTrustAndListeners() {
        var config = F.config()
        let list = NetworkClassifier.observations(F.snapshot())
        let trusted = list.filter { config.trust(of: $0).isTrusted }.map(\.bsdName)
        XCTAssertEqual(trusted, ["en0", "en8"])
        XCTAssertEqual(config.trust(of: F.observation(list, "en0")!).networkID, "home-wifi")
        XCTAssertEqual(config.trust(of: F.observation(list, "en8")!).networkID, "home-ethernet")
        XCTAssertEqual(config.trust(of: F.observation(list, "en9")!).reason, "an iPhone's or iPad's port is never trusted")
        XCTAssertEqual(config.trust(of: F.observation(list, "en16")!).reason, "it isn't one of this Mac's hardware ports")
        XCTAssertEqual(config.trust(of: F.observation(list, "bridge0")!).reason, "bridge interfaces are never trusted")

        config.services.append(Service(id: "wiki", name: "Wiki", port: 7288))
        let plan = config.exposurePlan(interfaces: list)
        let listeners = Set(plan.bindings.map { "\($0.address):\($0.port)@\($0.interfaceIndex)" })
        XCTAssertEqual(
            listeners,
            [
                "192.168.1.20:8443@15", "192.168.2.20:8443@28", "192.168.1.20:4280@15", "192.168.2.20:4280@28",
                "192.168.1.20:7288@15", "192.168.2.20:7288@28",
            ],
            "home and every service that's on, at both trusted addresses; Logs is off")
        XCTAssertEqual(Set(plan.bindings.map(\.ca)), [1])
        let changes = ListenerPlan.changes(open: [], desired: plan.bindings)
        XCTAssertEqual(changes.open.count, 6)
        XCTAssertTrue(changes.refused.isEmpty, "the plan never asks for what the last check refuses")
    }

    func testUntrustedWiFiNetworks() {
        let config = F.config()
        func wifi(_ edits: [(String, String)]) -> InterfaceObservation {
            var s = F.snapshot()
            s.summaries["en0"] = .success(try! IPConfigSummary(parsing: F.edited("ipconfig-getsummary-en0.txt", edits)))
            return F.observation(NetworkClassifier.observations(s), "en0")!
        }
        let guestWiFi = wifi([("SSID : Home Wi-Fi", "SSID : Guest Wi-Fi"), ("Security : WPA2_PSK", "Security : WPA2 Personal")])
        XCTAssertEqual(config.trust(of: guestWiFi).reason, #"SSID "Guest Wi-Fi" isn't trusted"#)

        let home = wifi([("SSID : Home Wi-Fi", "SSID : Next-Door-1234"), ("domain_name (string): home.arpa", "domain_name (string): home")])
        XCTAssertFalse(config.trust(of: home).isTrusted)

        // An evil twin: the addresses, home.arpa and the SSID, but no password.
        let twin = wifi([("Security : WPA2_PSK", "Security : NONE")])
        XCTAssertEqual(config.trust(of: twin).reason, "security NONE on Home Wi-Fi isn't PSK or SAE")

        let noLease = wifi([("State : BOUND", "State : INIT")])
        XCTAssertFalse(noLease.viaDHCP)
        XCTAssertEqual(config.trust(of: noLease).reason, "its address isn't from DHCP")
    }

    func testAnIPhoneOverUSBWithAPersonalHotspotLease() {
        // en9 gets 172.20.10.2 from the phone's hotspot: excluded before ipconfig is even asked.
        var s = F.snapshot()
        s.interfaces = s.interfaces.map { i in
            var i = i
            if i.bsdName == "en9" {
                i.isUp = true
                i.ipv4 = [.init(address: F.ip("172.20.10.2"), mask: F.ip("255.255.255.240"))]
            }
            return i
        }
        XCTAssertFalse(NetworkClassifier.needsSummary(s.interfaces.first { $0.bsdName == "en9" }!, hardwarePorts: s.hardwarePorts))
        let en9 = F.observation(NetworkClassifier.observations(s), "en9")!
        XCTAssertEqual(en9.excludedReason, "an iPhone's or iPad's port is never trusted")
        XCTAssertFalse(F.config().trust(of: en9).isTrusted)
    }

    func testAHostileUSBNetworkHandingOutTrustedLookingLeasesIsExcluded() {
        // A USB gadget acting as a DHCP server with the trusted addresses, router and home.arpa: not a hardware port.
        var s = F.snapshot()
        s.interfaces = s.interfaces.map { i in
            var i = i
            if i.bsdName == "en16" { i.ipv4 = [.init(address: F.ip("192.168.2.30"), mask: F.ip("255.255.255.0"))] }
            return i
        }
        s.summaries["en16"] = .success(F.summary("en8"))
        let en16 = F.observation(NetworkClassifier.observations(s), "en16")!
        XCTAssertEqual(en16.excludedReason, "it isn't one of this Mac's hardware ports")
        XCTAssertFalse(F.config().trust(of: en16).isTrusted)
    }

    /// A tunnel with an address is a column, never read with ipconfig and never trusted, for SLLCore's reason: no
    /// VPN is ever trusted (docs/DESIGN.md 4, "Never").
    func testAUtunWithAnAddressIsNeverTrusted() {
        var s = F.snapshot()
        s.interfaces = s.interfaces.map { i in
            var i = i
            if i.bsdName == "utun9" { i.ipv4 = [.init(address: F.ip("192.168.1.77"), mask: F.ip("255.255.255.255"))] }
            return i
        }
        XCTAssertFalse(NetworkClassifier.needsSummary(s.interfaces.first { $0.bsdName == "utun9" }!, hardwarePorts: s.hardwarePorts))
        let list = NetworkClassifier.observations(s)
        let utun9 = F.observation(list, "utun9")!
        XCTAssertEqual(utun9.kind, .other)
        XCTAssertEqual(utun9.index, 157)
        XCTAssertEqual(utun9.ipv4, F.ip("192.168.1.77"), "inside a trusted subnet and a CA's range")
        XCTAssertNil(utun9.excludedReason)
        XCTAssertEqual(F.config().trust(of: utun9).reason, "utun interfaces are never trusted")
        XCTAssertFalse(F.config().exposurePlan(interfaces: list).bindings.contains { $0.interface == "utun9" })
    }

    /// The families the classifier passes on unread get their reason from SLLCore, so each must be one SLLCore names.
    func testTheNeverTrustedFamiliesAreSLLCores() {
        XCTAssertTrue(Set(NetworkClassifier.neverTrustedFamilies).isSubset(of: neverTrustedInterfaceFamilies))
    }

    func testReadingsThatFailCloseTheInterface() {
        let config = F.config()
        var failed = F.snapshot()
        failed.summaries["en0"] = .failure(ObservationFailure("ipconfig getsummary: /usr/sbin/ipconfig didn't finish in time and was killed"))
        let en0 = F.observation(NetworkClassifier.observations(failed), "en0")!
        XCTAssertFalse(config.trust(of: en0).isTrusted)
        XCTAssertEqual(
            config.trust(of: en0).reason,
            "its network couldn't be read (ipconfig getsummary: /usr/sbin/ipconfig didn't finish in time and was killed)",
            "a failure to read, not a never")

        var missing = F.snapshot()
        missing.summaries["en0"] = nil
        XCTAssertEqual(F.observation(NetworkClassifier.observations(missing), "en0")?.excludedReason, "its network wasn't read")

        var noPorts = F.snapshot()
        noPorts.hardwarePorts = nil
        let all = NetworkClassifier.observations(noPorts)
        XCTAssertTrue(all.allSatisfy { !config.trust(of: $0).isTrusted }, "no hardware ports, no trust")
        XCTAssertTrue(config.exposurePlan(interfaces: all).bindings.isEmpty)

        XCTAssertTrue(NetworkClassifier.observations(NetworkSnapshot(interfaces: [], hardwarePorts: nil)).isEmpty)
    }

    func testTheAddressMustBeOnTheInterface() {
        // ipconfig still reports the old lease, getifaddrs already shows a new address: nothing from DHCP counts.
        var s = F.snapshot()
        s.interfaces = s.interfaces.map { i in
            var i = i
            if i.bsdName == "en8" { i.ipv4 = [.init(address: F.ip("192.168.2.99"), mask: F.ip("255.255.255.0"))] }
            return i
        }
        let en8 = F.observation(NetworkClassifier.observations(s), "en8")!
        XCTAssertEqual(en8.ipv4, F.ip("192.168.2.99"))
        XCTAssertFalse(en8.viaDHCP)
        XCTAssertNil(en8.dhcpDomain)
        XCTAssertEqual(F.config().trust(of: en8).reason, "its address isn't from DHCP", "in the subnet, but not the lease's")
    }

    func testIpconfigAndSystemConfigurationMustAgreeOnTheType() {
        var s = F.snapshot()
        s.hardwarePorts = s.hardwarePorts!.map { p in
            var p = p
            p.type = p.bsdName == "en0" ? "Ethernet" : (p.bsdName == "en8" ? "Ethernet" : nil)
            return p
        }
        let list = NetworkClassifier.observations(s)
        XCTAssertEqual(
            F.observation(list, "en0")?.excludedReason, "ipconfig calls it Wi-Fi, but SystemConfiguration calls it Ethernet")
        XCTAssertNil(F.observation(list, "en8")?.excludedReason)
        XCTAssertEqual(F.observation(list, "en8")?.kind, .ethernet)
    }

    func testADownInterfaceIsUntrusted() {
        var s = F.snapshot()
        s.interfaces = s.interfaces.map { i in
            var i = i
            if i.bsdName == "en0" { i.isUp = false }
            return i
        }
        XCTAssertEqual(F.observation(NetworkClassifier.observations(s), "en0")?.excludedReason, "it is down")
    }
}
