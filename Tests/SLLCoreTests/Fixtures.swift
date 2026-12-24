// Shared fixtures: a sample Mac's interfaces and a config that trusts them. Sample names and private addresses only.

import Foundation
@testable import SLLCore

enum Fixtures {
    static func ip(_ s: String) -> IPv4Address { try! IPv4Address(s) }
    static func cidr(_ s: String) -> IPv4CIDR { try! IPv4CIDR(s) }

    /// `ipconfig getsummary en0`: Wi-Fi on Home Wi-Fi, WPA2_PSK, DHCP 192.168.1.20/24.
    static var en0: InterfaceObservation {
        InterfaceObservation(
            bsdName: "en0", index: 14, kind: .wifi, label: "Wi-Fi", ipv4: ip("192.168.1.20"),
            subnet: cidr("192.168.1.0/24"), viaDHCP: true, dhcpDomain: "home.arpa", router: ip("192.168.1.1"),
            dhcpServer: ip("192.168.0.1"), ssid: "Home Wi-Fi", security: "WPA2_PSK")
    }

    /// `ipconfig getsummary en8`: the USB 10/100/1000 LAN, DHCP 192.168.2.20/24 from home.arpa.
    static var en8: InterfaceObservation {
        InterfaceObservation(
            bsdName: "en8", index: 22, kind: .ethernet, label: "USB 10/100/1000 LAN", ipv4: ip("192.168.2.20"),
            subnet: cidr("192.168.2.0/24"), viaDHCP: true, dhcpDomain: "home.arpa", router: ip("192.168.2.1"),
            dhcpServer: ip("192.168.0.1"))
    }

    /// The rules trusting the two in one step: Wi-Fi by SSID, security and subnet; Ethernet by router and subnet,
    /// with the DHCP server and domain it gave.
    static var rules: [NetworkRule] {
        [
            NetworkRule(id: "home-wifi", kind: .wifi, subnet: cidr("192.168.1.0/24"), ssid: "Home Wi-Fi", security: "PSK|SAE"),
            NetworkRule(
                id: "home-ethernet", kind: .ethernet, subnet: cidr("192.168.2.0/24"), routerIn: cidr("192.168.2.1/32"),
                serverIn: cidr("192.168.0.1/32"), dhcpDomain: "home.arpa"),
        ]
    }

    /// Both rules, CA 1 naming both subnets, Notes on and Logs off.
    static func config() -> Config {
        Config(
            hostLabel: "Example MacBook Pro", rules: rules,
            services: [
                Service(id: "notes", name: "Notes", port: 4280),
                Service(id: "logs", name: "Logs", port: 4290, enabled: false, websocket: true),
            ],
            cas: [CARecord(number: 1, ranges: [cidr("192.168.1.0/24"), cidr("192.168.2.0/24")])], nextCANumber: 2)
    }

    static let now = Date(timeIntervalSince1970: 1_798_099_200)  // 2026-12-24T08:00:00Z, a fixed sample time

    static func device(_ name: String, model: String = "iPad", byte: UInt8 = 1, enrolled: Date = now, days: Double = 825)
        -> DeviceEntry
    {
        DeviceEntry(
            id: DeviceID.random(), name: name, model: model, sha256: try! SHA256Fingerprint(bytes: [UInt8](repeating: byte, count: 32)),
            serial: "4a" + String(repeating: "0\(byte % 10)", count: 15), enrolled: enrolled,
            notAfter: enrolled.addingTimeInterval(days * 86400))
    }

    /// A fresh folder under the temporary directory, removed by the caller.
    static func folder() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("sll-core-tests-\(UUID().uuidString)", isDirectory: true)
    }
}
