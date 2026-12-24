// Sample fixtures in the shape the system tools print them, with sample names and addresses and the BSSID and MACs
// zeroed. Copied from smgw's SMGNetTests, without the VPN listing:
//   ipconfig-getsummary-en0.txt   Wi-Fi on Home Wi-Fi, WPA2_PSK, DHCP 192.168.1.20/24 from home.arpa
//   ipconfig-getsummary-en8.txt   the USB 10/100/1000 LAN, DHCP 192.168.2.20/24 from home.arpa
//   ipconfig-getsummary-en16.txt  a USB device's interface: DHCP found no server, link-local 169.254.217.160
//   ipconfig-getsummary-en3.txt   an inactive Ethernet Adapter
//   ipconfig-getsummary-utun4.txt what ipconfig says for a utun (it doesn't manage them)
//   networksetup-listallhardwareports.txt, scutil-nwi.txt
//   ifconfig-ipv4.txt             ifconfig's interface lines and IPv4 addresses only
//   if-nameindex.txt              if_nameindex(): index, name

import Foundation
@testable import SLLCore
@testable import SLLNet

enum NetFixtures {
    static func text(_ name: String) -> String {
        let url = Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "fixtures")!
        return try! String(contentsOf: url, encoding: .utf8)
    }

    static func ip(_ s: String) -> IPv4Address { try! IPv4Address(s) }
    static func cidr(_ s: String) -> IPv4CIDR { try! IPv4CIDR(s) }

    static func summary(_ bsdName: String) -> IPConfigSummary {
        try! IPConfigSummary(parsing: text("ipconfig-getsummary-\(bsdName).txt"))
    }

    static var hardwarePorts: [HardwarePort] {
        try! HardwarePorts.parse(networksetup: text("networksetup-listallhardwareports.txt"))
    }

    /// getifaddrs, rebuilt from ifconfig's output and if_nameindex.
    static var interfaces: [InterfaceAddresses] {
        var index: [String: UInt32] = [:]
        let words = text("if-nameindex.txt").split(whereSeparator: \.isWhitespace)
        for pair in stride(from: 0, to: words.count - 1, by: 2) { index[String(words[pair + 1])] = UInt32(words[pair])! }
        var result: [InterfaceAddresses] = []
        for line in text("ifconfig-ipv4.txt").split(separator: "\n") {
            if line.hasPrefix("\tinet ") {
                let f = line.split(separator: " ")
                let mask = UInt32(f[3].dropFirst(2), radix: 16)!
                result[result.count - 1].ipv4.append(.init(address: ip(String(f[1])), mask: IPv4Address(mask)))
            } else if let colon = line.firstIndex(of: ":") {
                let name = String(line[..<colon])
                let up = line.contains("<UP,") && line.contains("RUNNING")
                result.append(InterfaceAddresses(bsdName: name, index: index[name], isUp: up))
            }
        }
        return result
    }

    /// The snapshot the live source would have taken then: ipconfig run for exactly what `needsSummary` names.
    static func snapshot() -> NetworkSnapshot {
        let ports = hardwarePorts
        var summaries: [String: Result<IPConfigSummary, ObservationFailure>] = [:]
        for i in interfaces where NetworkClassifier.needsSummary(i, hardwarePorts: ports) {
            summaries[i.bsdName] = .success(summary(i.bsdName))
        }
        return NetworkSnapshot(interfaces: interfaces, hardwarePorts: ports, summaries: summaries)
    }

    /// A config trusting the sample networks: Home Wi-Fi by SSID, security and DHCP domain; the wired one by its
    /// router, DHCP server and domain. CA 1 names both subnets; Notes is on, Logs off.
    static func config() -> Config {
        Config(
            hostLabel: "Example MacBook Pro",
            rules: [
                NetworkRule(
                    id: "home-wifi", kind: .wifi, subnet: cidr("192.168.1.0/24"), ssid: "Home Wi-Fi", security: "PSK|SAE",
                    dhcpDomain: "home.arpa"),
                NetworkRule(
                    id: "home-ethernet", kind: .ethernet, subnet: cidr("192.168.2.0/24"), routerIn: cidr("192.168.2.1/32"),
                    serverIn: cidr("192.168.0.1/32"), dhcpDomain: "home.arpa"),
            ],
            services: [
                Service(id: "notes", name: "Notes", port: 4280),
                Service(id: "logs", name: "Logs", port: 4290, enabled: false),
            ],
            cas: [CARecord(number: 1, ranges: [cidr("192.168.1.0/24"), cidr("192.168.2.0/24")])], nextCANumber: 2)
    }

    static func observation(_ list: [InterfaceObservation], _ name: String) -> InterfaceObservation? {
        list.first { $0.bsdName == name }
    }

    /// A fixture with lines replaced, for synthetic networks.
    static func edited(_ name: String, _ replacements: [(String, String)]) -> String {
        var s = text(name)
        for (a, b) in replacements {
            precondition(s.contains(a), "\(name) has no \(a)")
            s = s.replacingOccurrences(of: a, with: b)
        }
        return s
    }

    static var live: Bool { ProcessInfo.processInfo.environment["SLL_LIVE_TESTS"] == "1" }
}
