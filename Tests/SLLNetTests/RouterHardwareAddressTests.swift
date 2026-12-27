// The router's hardware address (docs/DESIGN.md 4): the network signature's parser, the dynamic store's entries, the
// routing table's dump, the choice between them, and the classifier filling it in. Sample addresses only.

import Darwin
import Foundation
@testable import SLLCore
@testable import SLLNet
import XCTest

final class RouterHardwareAddressTests: XCTestCase {
    typealias F = NetFixtures

    // MARK: The network signature

    func testTheSignatureNamesTheRouterAndItsHardwareAddress() {
        let want = NetworkSignature(router: F.ip("10.20.40.1"), routerHardwareAddress: F.mac("aa:bb:cc:dd:ee:ff"))
        XCTAssertEqual(NetworkSignature(parsing: "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff"), want)
        XCTAssertEqual(NetworkSignature(parsing: "IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff;IPv4.Router=10.20.40.1"), want, "any order")
        XCTAssertEqual(
            NetworkSignature(parsing: "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=AA:BB:CC:DD:EE:FF;IPv4.Other=x;"), want,
            "normalized; other keys and a final ; ignored")
        XCTAssertEqual(
            NetworkSignature(parsing: "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=a:b:c:d:e:f")?.routerHardwareAddress.description,
            "0a:0b:0c:0d:0e:0f", "zero-padded")
    }

    func testAMissingOrOddSignatureNamesNothing() {
        for odd in [
            "",
            "IPv4.Router=10.20.40.1",
            "IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff",
            "IPv4.Router=10.20.40.256;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff",
            "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee",
            "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=aa-bb-cc-dd-ee-ff",
            "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=",
            "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=00:00:00:00:00:00",
            "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=01:00:5e:00:00:01",
            "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=ff:ff:ff:ff:ff:ff",
            "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff;IPv4.Router=10.20.40.2",
            "IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:01",
            "IPv4.Router=10.20.40.1;garbage;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff",
            "=x;IPv4.Router=10.20.40.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff",
            "IPv4.Router = 10.20.40.1;IPv4.RouterHardwareAddress = aa:bb:cc:dd:ee:ff",
            "IPv4.Subnet=10.20.40.0/23",
        ] {
            XCTAssertNil(NetworkSignature(parsing: odd), odd)
        }
    }

    // MARK: The dynamic store

    func testTheStoresEntries() {
        XCTAssertEqual(
            F.services,
            [
                ServiceIPv4State(
                    serviceID: F.en8Service, interfaceName: "en8", addresses: [F.ip("192.168.2.20")],
                    networkSignature: "IPv4.Router=192.168.2.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff"),
                ServiceIPv4State(
                    serviceID: F.en0Service, interfaceName: "en0", addresses: [F.ip("192.168.1.20")],
                    networkSignature: "IPv4.Router=192.168.1.1;IPv4.RouterHardwareAddress=aa:bb:cc:00:00:01"),
            ])
        let value = F.storeValue("scutil-service-ipv4-en8.txt")
        for key in [
            "State:/Network/Interface/en8/IPv4", "State:/Network/Service//IPv4", "State:/Network/Service/x/IPv6",
            "Setup:/Network/Service/x/IPv4", "State:/Network/Service/x/IPv4/more", "State:/Network/Global/IPv4",
        ] {
            XCTAssertNil(RouterHardwareAddress.serviceState(key: key, value: value), key)
        }
        XCTAssertNil(RouterHardwareAddress.serviceState(key: "State:/Network/Service/x/IPv4", value: "not a dictionary"))
        XCTAssertEqual(
            RouterHardwareAddress.serviceState(
                key: "State:/Network/Service/x/IPv4",
                value: ["InterfaceName": 8, "Addresses": ["192.168.2.20", "nonsense"], "NetworkSignature": ["a"]] as [String: Any]),
            ServiceIPv4State(serviceID: "x", interfaceName: nil, addresses: [F.ip("192.168.2.20")], networkSignature: nil),
            "values of the wrong type count as absent")
    }

    // MARK: The routing table

    /// A NET_RT_FLAGS dump as the kernel writes it: an rt_msghdr, then a sockaddr_in and a sockaddr_dl, each padded
    /// to 4 bytes.
    static func message(
        index: UInt16, address: IPv4Address, mac: [UInt8], name: String = "", dlLength: UInt8? = nil, netmask: Bool = false,
        version: Int32 = RTM_VERSION
    ) -> [UInt8] {
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_addr.s_addr = address.value.bigEndian
        let inBytes = withUnsafeBytes(of: sin) { Array($0) }
        var dl: [UInt8] = [0, UInt8(AF_LINK)] + withUnsafeBytes(of: index) { Array($0) }
            + [UInt8(IFT_ETHER), UInt8(name.utf8.count), UInt8(mac.count), 0] + Array(name.utf8) + mac
        dl += [UInt8](repeating: 0, count: max(0, MemoryLayout<sockaddr_dl>.size - dl.count))
        dl[0] = dlLength ?? UInt8(dl.count)
        // sdl_len bytes, padded to 4.
        let written = 1 + ((Int(dl[0]) - 1) | 3)
        var body = inBytes + Array(dl.prefix(written)) + [UInt8](repeating: 0, count: max(0, written - dl.count))
        if netmask { body += [8, UInt8(AF_INET), 0, 0, 255, 255, 255, 255] }
        var h = rt_msghdr()
        h.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + body.count)
        h.rtm_version = UInt8(version)
        h.rtm_type = UInt8(RTM_GET)
        h.rtm_index = index
        h.rtm_flags = RTF_UP | RTF_HOST | RTF_LLINFO
        h.rtm_addrs = RTA_DST | RTA_GATEWAY | (netmask ? RTA_NETMASK : 0)
        return withUnsafeBytes(of: h) { Array($0) } + body
    }

    func testTheRoutingTablesLinkLayerEntries() throws {
        let mac: [UInt8] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
        let dump = Self.message(index: 28, address: F.ip("192.168.2.1"), mac: mac)
            + Self.message(index: 28, address: F.ip("192.168.2.9"), mac: [])
            + Self.message(index: 15, address: F.ip("192.168.1.1"), mac: [0xaa, 0xbb, 0xcc, 0, 0, 1], name: "en0")
            + Self.message(index: 7, address: F.ip("192.168.2.1"), mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 3], dlLength: 14, netmask: true)
        XCTAssertEqual(try XCTUnwrap(RouterHardwareAddress.parseLinkLayer(dump[...])), [
            LinkLayerEntry(interfaceIndex: 28, address: F.ip("192.168.2.1"), hardwareAddress: F.ethernetRouterMAC),
            LinkLayerEntry(interfaceIndex: 28, address: F.ip("192.168.2.9"), hardwareAddress: nil),
            LinkLayerEntry(interfaceIndex: 15, address: F.ip("192.168.1.1"), hardwareAddress: F.wifiRouterMAC),
            LinkLayerEntry(interfaceIndex: 7, address: F.ip("192.168.2.1"), hardwareAddress: F.mac("aa:bb:cc:dd:ee:03")),
        ], "resolved, incomplete, with the interface's name in sdl_data, a short sockaddr_dl padded, a netmask after it")
        XCTAssertEqual(RouterHardwareAddress.parseLinkLayer([][...]), [], "an empty table")

        let one = Self.message(index: 28, address: F.ip("192.168.2.1"), mac: mac)
        XCTAssertNil(RouterHardwareAddress.parseLinkLayer(one.dropLast()), "cut short")
        XCTAssertNil(RouterHardwareAddress.parseLinkLayer((one + [0, 0])[...]), "trailing bytes")
        XCTAssertNil(RouterHardwareAddress.parseLinkLayer(Self.message(index: 28, address: F.ip("192.168.2.1"), mac: mac, version: 4)[...]))
        var long = one
        long[0] = 0xff
        XCTAssertNil(RouterHardwareAddress.parseLinkLayer(long[...]), "a length past the end")
        var tooBig = one
        tooBig[MemoryLayout<rt_msghdr>.size + 16] = 60
        XCTAssertNil(RouterHardwareAddress.parseLinkLayer(tooBig[...]), "a sockaddr past its message")
        var eight = Self.message(index: 28, address: F.ip("192.168.2.1"), mac: [1, 2, 3, 4, 5, 6, 7, 8])
        XCTAssertEqual(RouterHardwareAddress.parseLinkLayer(eight[...])?.first?.hardwareAddress, nil, "not six bytes")
        eight = Self.message(index: 28, address: F.ip("192.168.2.1"), mac: mac, dlLength: 12)
        XCTAssertEqual(RouterHardwareAddress.parseLinkLayer(eight[...])?.first?.hardwareAddress, nil, "an address past sdl_len")
    }

    // MARK: The choice

    func find(
        router: String = "192.168.2.1", bsd: String = "en8", index: UInt32 = 28, address: String = "192.168.2.20",
        service: String? = NetFixtures.en8Service, services: [ServiceIPv4State] = NetFixtures.services,
        linkLayer: [LinkLayerEntry]? = NetFixtures.linkLayer
    ) -> HardwareAddress? {
        RouterHardwareAddress.find(
            router: F.ip(router), bsdName: bsd, index: index, address: F.ip(address), serviceID: service, services: services,
            linkLayer: linkLayer)
    }

    func testTheSignatureFirstThenTheRoutingTable() {
        XCTAssertEqual(find(), F.ethernetRouterMAC)
        XCTAssertEqual(find(linkLayer: nil), F.ethernetRouterMAC, "the signature alone")
        XCTAssertEqual(find(services: []), F.ethernetRouterMAC, "the routing table alone, by the interface's index")
        XCTAssertEqual(find(service: nil), F.ethernetRouterMAC, "ipconfig naming no service: by the interface")
        XCTAssertEqual(
            find(router: "192.168.1.1", bsd: "en0", index: 15, address: "192.168.1.20", service: F.en0Service, linkLayer: nil),
            F.wifiRouterMAC)

        // The signature counts only for this router, interface, address and service; else the routing table answers.
        let stale = [ServiceIPv4State(
            serviceID: F.en8Service, interfaceName: "en8", addresses: [F.ip("192.168.2.20")],
            networkSignature: "IPv4.Router=192.168.2.254;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:01")]
        XCTAssertEqual(find(services: stale), F.ethernetRouterMAC, "a signature for another router")
        XCTAssertNil(find(services: stale, linkLayer: nil))
        XCTAssertNil(find(services: F.services.map { var s = $0; s.interfaceName = "en7"; return s }, linkLayer: nil), "another interface")
        XCTAssertNil(find(services: F.services.map { var s = $0; s.addresses = [F.ip("192.168.2.99")]; return s }, linkLayer: nil), "another address")
        XCTAssertNil(find(service: "LINKLOCAL-en8", linkLayer: nil), "another service")
        XCTAssertNil(find(services: F.services.map { var s = $0; s.networkSignature = nil; return s }, linkLayer: nil), "no signature")
        XCTAssertNil(find(services: F.services.map { var s = $0; s.networkSignature = "IPv4.Router=192.168.2.1"; return s }, linkLayer: nil),
                     "a signature without the hardware address")

        // Answers that disagree: unknown.
        var two = F.services
        two.append(ServiceIPv4State(
            serviceID: "x", interfaceName: "en8", addresses: [F.ip("192.168.2.20")],
            networkSignature: "IPv4.Router=192.168.2.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:01"))
        XCTAssertNil(find(service: nil, services: two), "two signatures that disagree, and the routing table isn't asked")
        let both = F.linkLayer + [LinkLayerEntry(interfaceIndex: 28, address: F.ip("192.168.2.1"), hardwareAddress: F.mac("aa:bb:cc:dd:ee:01"))]
        XCTAssertNil(find(services: [], linkLayer: both), "two entries that disagree")
        XCTAssertEqual(find(services: [], linkLayer: F.linkLayer + F.linkLayer), F.ethernetRouterMAC, "two that agree")

        // The routing table: this interface's entry, resolved, a station's.
        XCTAssertNil(find(index: 29, services: []), "another interface's entry")
        XCTAssertNil(find(router: "192.168.2.9", services: []), "unresolved")
        XCTAssertNil(find(services: [], linkLayer: [LinkLayerEntry(interfaceIndex: 28, address: F.ip("192.168.2.1"), hardwareAddress: F.mac("00:00:00:00:00:00"))]))
        XCTAssertNil(find(services: [], linkLayer: []))
        XCTAssertNil(find(services: [], linkLayer: nil), "neither read")
    }

    // MARK: Into the observation

    func testTheClassifierFillsItIn() throws {
        let config = F.config()
        XCTAssertEqual(F.observation(NetworkClassifier.observations(F.snapshot()), "en8")?.routerMAC, F.ethernetRouterMAC)

        var tableOnly = F.snapshot()
        tableOnly.services = []
        let fromTable = try XCTUnwrap(F.observation(NetworkClassifier.observations(tableOnly), "en8"))
        XCTAssertEqual(fromTable.routerMAC, F.ethernetRouterMAC)
        XCTAssertEqual(config.trust(of: fromTable).reason, "on Ethernet (router 192.168.2.1, aa:bb:cc:dd:ee:ff)")

        var neither = tableOnly
        neither.linkLayer = nil
        let unknown = try XCTUnwrap(F.observation(NetworkClassifier.observations(neither), "en8"))
        XCTAssertNil(unknown.routerMAC)
        XCTAssertEqual(config.trust(of: unknown).reason, "the router's hardware address isn't known yet")

        // Another router behind the same address: not trusted, and the reason names both.
        var swapped = F.snapshot()
        swapped.services = swapped.services.map { s in
            var s = s
            s.networkSignature = s.networkSignature?.replacingOccurrences(of: "aa:bb:cc:dd:ee:ff", with: "aa:bb:cc:dd:ee:01")
            return s
        }
        let other = try XCTUnwrap(F.observation(NetworkClassifier.observations(swapped), "en8"))
        XCTAssertEqual(config.trust(of: other).reason, "the router's hardware address aa:bb:cc:dd:ee:01 isn't aa:bb:cc:dd:ee:ff")

        // A rule from before router_mac, which pins the DHCP server: trusted whatever is known of the hardware address.
        var older = config
        older.rules[1].routerMAC = nil
        older.rules[1].serverIn = F.cidr("192.168.0.1/32")
        XCTAssertEqual(older.trust(of: unknown).networkID, "home-ethernet")
        XCTAssertEqual(older.trust(of: other).networkID, "home-ethernet")
    }
}
