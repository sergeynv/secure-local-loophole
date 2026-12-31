// Sample states for the admin API's tests and the web fixtures: the design's sample networks (docs/DESIGN.md 3, 4),
// an office's Wi-Fi and Ethernet in two /23s under one CA, and a fresh install at home. Built the way the daemon
// builds its state: the trust and the service states come from SLLCore's own functions over a config and the
// interfaces, so the fixtures say what the daemon would.

import Foundation
@testable import SLLAdmin
import SLLCore
import SLLNet

enum Samples {
    /// 2026-12-24T08:00:00Z, the sample time.
    static let now = Date(timeIntervalSince1970: 1_798_099_200)
    static let hostLabel = "Example MacBook Pro"

    static func ip(_ s: String) -> IPv4Address { try! IPv4Address(s) }
    static func cidr(_ s: String) -> IPv4CIDR { try! IPv4CIDR(s) }
    static func mac(_ s: String) -> HardwareAddress { try! HardwareAddress(s) }
    /// A made-up SHA-256: `digit` 64 times, with a tail that tells them apart.
    static func sha(_ seed: String) -> SHA256Fingerprint {
        let hex = String(repeating: seed, count: 64 / seed.count + 1).prefix(64)
        return try! SHA256Fingerprint(hex: String(hex))
    }

    static func days(_ n: Double) -> Date { now.addingTimeInterval(n * 86400) }

    // MARK: Interfaces

    static let officeWiFi = InterfaceObservation(
        bsdName: "en0", index: 14, kind: .wifi, label: "Wi-Fi", ipv4: ip("10.20.30.15"), subnet: cidr("10.20.30.0/23"),
        viaDHCP: true, router: ip("10.20.30.1"), dhcpServer: ip("10.20.30.1"), ssid: "Office Wi-Fi", security: "WPA2_8021X")
    static let officeEthernet = InterfaceObservation(
        bsdName: "en8", index: 22, kind: .ethernet, label: "USB 10/100/1000 LAN", ipv4: ip("10.20.40.15"),
        subnet: cidr("10.20.40.0/23"), viaDHCP: true, dhcpDomain: "office.example", router: ip("10.20.40.1"),
        routerMAC: mac("aa:bb:cc:dd:ee:ff"), dhcpServer: ip("10.20.40.2"))
    static let homeWiFi = InterfaceObservation(
        bsdName: "en0", index: 14, kind: .wifi, label: "Wi-Fi", ipv4: ip("192.168.1.20"), subnet: cidr("192.168.1.0/24"),
        viaDHCP: true, router: ip("192.168.1.1"), dhcpServer: ip("192.168.1.1"), ssid: "Home Wi-Fi", security: "WPA2_PSK")
    static let ethernetUnplugged = InterfaceObservation(
        bsdName: "en8", index: 22, kind: .ethernet, label: "USB 10/100/1000 LAN", ipv4: nil)
    static let thunderboltBridge = InterfaceObservation(
        bsdName: "bridge0", index: 9, kind: .other, label: "Thunderbolt Bridge", ipv4: nil,
        excludedReason: "it's a bridge between this Mac's Thunderbolt ports")

    // MARK: Config

    static let wifiRule = NetworkRule(id: "office-wifi", kind: .wifi, subnet: cidr("10.20.30.0/23"), ssid: "Office Wi-Fi", security: "8021X")
    /// As trusting makes one: the router's /32 and hardware address, the domain; not the DHCP server.
    static let ethernetRule = NetworkRule(
        id: "office-ethernet", kind: .ethernet, subnet: cidr("10.20.40.0/23"), routerIn: cidr("10.20.40.1/32"),
        routerMAC: mac("aa:bb:cc:dd:ee:ff"), dhcpDomain: "office.example")
    static let ca1 = CARecord(number: 1, ranges: [cidr("10.20.30.0/23"), cidr("10.20.40.0/23")])
    static let notes = Service(id: "notes", name: "Notes", port: 4280)
    static let logs = Service(id: "build-logs", name: "Build Logs", port: 4290, websocket: true)
    static let dashboard = Service(id: "dashboard", name: "Dashboard", port: 5173, enabled: false)
    /// Off, and its app listens on ::1 alone, which a browser's localhost reaches but SLL doesn't. Five digits, so the
    /// Services table's ports are of two lengths.
    static let storybook = Service(id: "storybook", name: "Storybook", port: 16006, enabled: false)

    static let officeConfig = Config(
        hostLabel: hostLabel, rules: [wifiRule, ethernetRule], services: [notes, logs, dashboard, storybook], cas: [ca1],
        nextCANumber: 2)

    /// The same, with SLL switched off on the Ethernet, which its rule still trusts.
    static var switchedOffConfig: Config {
        var c = officeConfig
        c.rules[1].setSwitchedOff(true, on: "en8")
        return c
    }

    // MARK: Devices

    static let iPad = DeviceEntry(
        id: try! DeviceID("4f1c2a9be07d43a18c5e6b2d90a7f3c1"), name: "My iPad", model: "iPad", sha256: sha("3c9e"),
        serial: "5d2a7e40b1c9f3a8", enrolled: days(-20), notAfter: days(805), lastSeen: days(-0.01))
    static let iPhone = DeviceEntry(
        id: try! DeviceID("a07e5d31c2b84f9e8d16b3c0f2a9e457"), name: "My iPhone", model: "iPhone", sha256: sha("7a41"),
        serial: "1e9c4b72a05d3f68", enrolled: days(-2), notAfter: days(823))
    static let oldPhone = DeviceEntry(
        id: try! DeviceID("0b6f2e8d4a1c47b39e5d7a2c8f0b1e63"), name: "Old iPhone", model: "iPhone", sha256: sha("e05b"),
        serial: "77c3a1e9d2b05f84", enrolled: days(-830), notAfter: days(-5), lastSeen: days(-40))

    static let caSHA = sha("b8d2")
    static let serverSHA = sha("41f7")
    static let signerSHA = sha("9e63")

    // MARK: States

    /// A state as Gateway.state() builds one, from a config, the interfaces, what's open and held.
    static func state(
        config: Config?, interfaces: [InterfaceObservation], health: GatewayHealth = .ready, notices: [String] = [],
        cas: [CAState] = [], open: Bool = true, held: [Binding: String] = [:], failed: [Binding: String] = [:],
        devices: [DeviceEntry] = [], setup: SetupStatus? = nil, backends: [String: BackendConnect] = [:],
        generation: UInt64 = 1
    ) -> GatewayState {
        var s = GatewayState(generation: generation, health: health, notices: notices)
        guard let config else { return s }
        s.hostLabel = config.hostLabel
        s.homePort = config.homePort
        let plan = config.exposurePlan(interfaces: interfaces)
        s.interfaces = interfaces.sorted { $0.bsdName < $1.bsdName }.map {
            InterfaceState(
                observation: $0, trust: config.trust(of: $0), unusable: plan.unusable[$0.bsdName],
                switchedOff: plan.switchedOff.contains($0.bsdName))
        }
        s.rules = config.rules
        s.cas = cas
        s.services = config.services.map { ServiceView(service: $0, state: plan.state(of: .service($0.id)), backend: backends[$0.id]) }
        s.home = plan.state(of: .home)
        var listeners: [ListenerState] = []
        for b in plan.bindings.sorted(by: { ($0.port, $0.address) < ($1.port, $1.address) }) {
            if let why = held[b] {
                listeners.append(ListenerState(binding: b, status: .held(why)))
            } else if let why = failed[b] {
                listeners.append(ListenerState(binding: b, status: .failed(why)))
            } else if open {
                listeners.append(ListenerState(binding: b, status: .open))
            }
        }
        s.listeners = listeners
        s.devices = devices
        s.setup = setup
        s.deviceSigner = signerSHA
        s.deviceSignerNotAfter = days(3650)
        return s
    }

    static let ca1State = CAState(
        record: ca1, name: "\(hostLabel), SLL CA 1", fingerprint: caSHA, notAfter: days(3650),
        rules: ["office-wifi", "office-ethernet"],
        server: ServerCertificateState(fingerprint: serverSHA, addresses: [ip("10.20.30.15"), ip("10.20.40.15")], notAfter: days(390)),
        problem: nil)

    static var starting: GatewayState { GatewayState(generation: 1) }

    static var refused: GatewayState {
        GatewayState(
            generation: 3,
            health: .refused("config.json can't be read: rules[0].subnet is invalid: 10.20.30.0/33 isn't a subnet"))
    }

    static var firstInstall: GatewayState {
        state(
            config: Config.fresh(hostLabel: hostLabel), interfaces: [homeWiFi, ethernetUnplugged, thunderboltBridge],
            notices: ["Trust a network to start: no network is trusted yet."])
    }

    /// The devices' last requests: Notes's app answered at 07:58; Build Logs' didn't at 07:59, its app not running.
    static let deskBackends = [
        "notes": BackendConnect(connected: true, at: now.addingTimeInterval(-120)),
        "build-logs": BackendConnect(connected: false, at: now.addingTimeInterval(-60)),
    ]

    static var desk: GatewayState {
        state(
            config: officeConfig, interfaces: [officeWiFi, officeEthernet], cas: [ca1State], devices: [iPad, iPhone],
            backends: deskBackends, generation: 42)
    }

    static var setupOpen: GatewayState {
        var s = desk
        s.setup = SetupStatus(
            address: ip("10.20.30.15"), expires: now.addingTimeInterval(540), stage: .caTrusted, wrongCodes: 0,
            redeemedBy: nil, enrolled: false, closed: nil)
        s.listeners.append(ListenerState(
            binding: Binding(service: .setup, port: 9171, interface: "en0", interfaceIndex: 14, address: ip("10.20.30.15"), ca: 1),
            status: .open))
        s.generation = 43
        return s
    }

    /// Everything that can go wrong at once: a CA whose key is gone, a retired one, a port another app holds, a bind
    /// that failed, a trusted interface no CA names, an expired device, devices.json unwritable.
    static var troubles: GatewayState {
        var config = officeConfig
        let ca2 = CARecord(number: 2, ranges: [cidr("10.20.60.0/23")])
        let ca3 = CARecord(number: 3, ranges: [cidr("10.20.70.0/23")], retired: true)
        config.cas = [ca1, ca2, ca3]
        config.rules.append(NetworkRule(id: "lab-wifi", kind: .wifi, subnet: cidr("10.20.60.0/23"), ssid: "Lab Wi-Fi", security: "PSK|SAE"))
        config.nextCANumber = 4
        var ethernet = officeEthernet
        ethernet.ipv4 = ip("10.20.80.15")
        ethernet.subnet = cidr("10.20.80.0/23")
        // A rule from before router_mac: the DHCP server's /32, no hardware address.
        config.rules.append(NetworkRule(
            id: "annex-ethernet", kind: .ethernet, subnet: cidr("10.20.80.0/23"), routerIn: cidr("10.20.40.1/32"),
            serverIn: cidr("10.20.40.2/32")))
        let plan = config.exposurePlan(interfaces: [officeWiFi, ethernet])
        let logsAtWiFi = plan.bindings.first { $0.service == .service("build-logs") && $0.interface == "en0" }!
        let notesAtWiFi = plan.bindings.first { $0.service == .service("notes") && $0.interface == "en0" }!
        let ca2State = CAState(
            record: ca2, name: nil, fingerprint: nil, rules: ["lab-wifi"], server: nil,
            problem: "its key isn't in the keychain (account ca-2)")
        let ca3State = CAState(record: ca3, name: "\(hostLabel), SLL CA 3", fingerprint: sha("c1d0"), notAfter: days(3650), rules: [], server: nil, problem: nil)
        var s = state(
            config: config, interfaces: [officeWiFi, ethernet],
            notices: [
                "devices.json can't be written (the disk is full): a removed device is refused now, but would be back after a "
                    + "restart; the write is tried again every 30 s.",
                "CA 2 can't be used: its key isn't in the keychain (account ca-2)",
            ],
            cas: [ca1State, ca2State, ca3State],
            held: [logsAtWiFi: "another app listens on every address at port 4290: node (pid 4242)"],
            failed: [notesAtWiFi: "the address is in use"],
            devices: [iPad, oldPhone], generation: 7)
        s.setup = SetupStatus(
            address: ip("10.20.30.15"), expires: now.addingTimeInterval(-60), stage: .closed, wrongCodes: 5, redeemedBy: nil,
            enrolled: false, closed: "too_many_wrong_codes")
        return s
    }

    /// Away from the office, at home: the rules and the CA stay, nothing is trusted here, so every service that's on
    /// waits; and a device whose certificate runs out in 12 days.
    static var away: GatewayState {
        var phone = iPhone
        phone.notAfter = days(12.5).wholeSeconds
        return state(config: officeConfig, interfaces: [homeWiFi, ethernetUnplugged], cas: [ca1State], devices: [iPad, phone], generation: 9)
    }

    /// At the desk, the office's router replaced: the same address behind another hardware address, so the Ethernet
    /// rule doesn't match and its listeners close until the network is trusted again; Wi-Fi goes on.
    static var newRouter: GatewayState {
        var ethernet = officeEthernet
        ethernet.routerMAC = mac("aa:bb:cc:dd:ee:01")
        return state(config: officeConfig, interfaces: [officeWiFi, ethernet], cas: [ca1State], devices: [iPad, iPhone], generation: 51)
    }

    /// At the desk after the CAs were replaced twice: CA 2 took over CA 1's subnets and the lab's, then CA 3 took over
    /// CA 2's, whose certificate isn't loaded. Both stay, retired, until they're removed, so a rule's subnet is named in
    /// up to three CAs; the lab's Wi-Fi isn't in range.
    static var replaced: GatewayState {
        var config = officeConfig
        config.rules.append(NetworkRule(id: "lab-wifi", kind: .wifi, subnet: cidr("10.20.60.0/23"), ssid: "Lab Wi-Fi", security: "PSK|SAE"))
        let all = [cidr("10.20.30.0/23"), cidr("10.20.40.0/23"), cidr("10.20.60.0/23")]
        let first = CARecord(number: 1, ranges: ca1.ranges, retired: true)
        let second = CARecord(number: 2, ranges: all, retired: true)
        let third = CARecord(number: 3, ranges: all)
        config.cas = [first, second, third]
        config.nextCANumber = 4
        let rules = config.rules
        /// As the daemon lists them: every rule whose subnet the CA's ranges hold, retired or not.
        func using(_ ca: CARecord) -> [String] { rules.filter { ca.covers($0.subnet) }.map(\.id) }
        let states = [
            CAState(
                record: first, name: "\(hostLabel), SLL CA 1", fingerprint: caSHA, notAfter: days(3600), rules: using(first), server: nil,
                problem: nil),
            CAState(record: second, name: nil, fingerprint: nil, rules: using(second), server: nil, problem: nil),
            CAState(
                record: third, name: "\(hostLabel), SLL CA 3", fingerprint: sha("d4a7"), notAfter: days(3650), rules: using(third),
                server: ServerCertificateState(fingerprint: sha("5e3a"), addresses: [ip("10.20.30.15"), ip("10.20.40.15")], notAfter: days(395)),
                problem: nil),
        ]
        return state(config: config, interfaces: [officeWiFi, officeEthernet], cas: states, devices: [iPad, iPhone], generation: 61)
    }

    /// At the desk with SLL switched off on the Ethernet: trusted all the same, nothing served there; Wi-Fi goes on.
    static var switchedOff: GatewayState {
        state(
            config: switchedOffConfig, interfaces: [officeWiFi, officeEthernet], cas: [ca1State], devices: [iPad, iPhone],
            backends: deskBackends, generation: 45)
    }

    /// A setup whose code a device redeemed, after one wrong try: its profile not fetched yet.
    static var setupRedeemed: GatewayState {
        var s = setupOpen
        s.setup = SetupStatus(
            address: ip("10.20.30.15"), expires: now.addingTimeInterval(480), stage: .redeemed, wrongCodes: 1,
            redeemedBy: "My iPhone (iPhone) from 10.20.31.80", enrolled: false, closed: nil)
        s.generation = 44
        return s
    }

    /// At the desk on a macOS that hides the Wi-Fi's name from ipconfig: Ethernet goes on, the Wi-Fi can't be told
    /// apart until Location is allowed, which macOS hasn't been told yet (the install's prompt went unanswered).
    static var hiddenName: GatewayState {
        var wifi = officeWiFi
        wifi.ssid = nil
        wifi.ssidHidden = true
        var s = state(config: officeConfig, interfaces: [wifi, officeEthernet], cas: [ca1State], devices: [iPad, iPhone], generation: 60)
        s.location = LocationState(needed: true, status: .notDetermined)
        return s
    }

    /// The same, with Location turned off for the app: only System Settings can show the name now.
    static var locationDenied: GatewayState {
        var s = hiddenName
        s.location = LocationState(needed: true, status: .denied, asked: false)
        s.generation = 61
        return s
    }

    static let states: [(String, GatewayState)] = [
        ("starting", starting), ("refused", refused), ("first-install", firstInstall), ("desk", desk),
        ("switched-off", switchedOff),
        ("setup-open", setupOpen), ("setup-redeemed", setupRedeemed), ("away", away), ("troubles", troubles),
        ("new-router", newRouter), ("replaced", replaced), ("hidden-name", hiddenName),
        ("location-denied", locationDenied),
    ]

    // MARK: Proposals

    static func candidate(_ o: InterfaceObservation, rule: NetworkRule?, problem: String? = nil, warning: String? = nil) -> TrustCandidate {
        let config = Config.fresh(hostLabel: hostLabel)
        return TrustCandidate(
            interface: o.bsdName, label: InterfaceLabel.text(InterfaceFacts(o, config.trust(of: o))),
            kind: o.kind == .wifi ? .wifi : .ethernet, subnet: o.subnet!, rule: rule, problem: problem, warning: warning)
    }

    static let ethernetWarning = "An Ethernet rule identifies this network, it doesn't authenticate it: the subnet, the "
        + "router's address and hardware address and the domain are all anyone needs to copy it, and the device "
        + "certificate still guards every port. A new router stops it matching: then trust the network again."

    static var proposalNewCA: TrustProposal {
        TrustProposal(
            candidates: [candidate(officeWiFi, rule: wifiRule), candidate(officeEthernet, rule: ethernetRule, warning: ethernetWarning)],
            chosen: ["en0", "en8"], subnets: [cidr("10.20.30.0/23"), cidr("10.20.40.0/23")],
            covers: [.init(subnet: cidr("10.20.30.0/23"), ca: 1, isNew: true), .init(subnet: cidr("10.20.40.0/23"), ca: 1, isNew: true)],
            newCA: ca1, reused: [], refusal: nil, replaceOffered: false, services: [notes, logs],
            notes: [
                "A new CA will name 10.20.30.0/23 and 10.20.40.0/23. Each device installs its profile once.",
                "Services that are on will answer here: Notes (4280), Build Logs (4290); and the home page, on 8443.",
            ])
    }

    static var proposalReuse: TrustProposal {
        let guest = NetworkRule(id: "office-guest", kind: .wifi, subnet: cidr("10.20.30.0/23"), ssid: "Office Guest", security: "PSK|SAE")
        var o = officeWiFi
        o.ssid = "Office Guest"
        o.security = "WPA3_SAE"
        return TrustProposal(
            candidates: [candidate(o, rule: guest)], chosen: ["en0"], subnets: [cidr("10.20.30.0/23")],
            covers: [.init(subnet: cidr("10.20.30.0/23"), ca: 1, isNew: false)], newCA: nil, reused: [1], refusal: nil,
            replaceOffered: false, services: [notes],
            notes: [
                "10.20.30.0/23 is inside CA 1: no new CA.",
                "Services that are on will answer here: Notes (4280); and the home page, on 8443.",
            ])
    }

    static var proposalReplace: TrustProposal {
        var o = officeWiFi
        o.subnet = cidr("10.20.28.0/22")
        let rule = NetworkRule(id: "office-wifi-2", kind: .wifi, subnet: cidr("10.20.28.0/22"), ssid: "Office Wi-Fi", security: "8021X")
        return TrustProposal(
            candidates: [candidate(o, rule: rule), candidate(homeWiFi, rule: nil, problem: "“Home Wi-Fi” is trusted already")],
            chosen: ["en0"], subnets: [cidr("10.20.28.0/22")], covers: [], newCA: nil, reused: [],
            refusal: "10.20.28.0/22 holds CA 1's range 10.20.30.0/23: no address may be covered by two CAs",
            replaceOffered: true, services: [notes],
            notes: ["Only replacing the CAs can name it: every device then installs the new CA's profile."])
    }

    static var proposalNothing: TrustProposal {
        TrustProposal(
            candidates: [], chosen: [], subnets: [], covers: [], newCA: nil, reused: [], refusal: nil, replaceOffered: false,
            services: [], notes: ["No Wi-Fi or Ethernet connection with an address is waiting to be trusted."])
    }

    static let proposals: [(String, TrustProposal)] = [
        ("new-ca", proposalNewCA), ("reuse", proposalReuse), ("replace-needed", proposalReplace), ("nothing", proposalNothing),
    ]

    // MARK: Sockets

    static let ownPID: Int32 = 812

    static var socketTable: SocketTable {
        func tcp(_ family: ListeningSocket.Family, _ address: String, _ port: Int, _ process: String, _ pid: Int32, pinned: Bool? = false)
            -> ListeningSocket
        {
            ListeningSocket(proto: .tcp, family: family, address: address, port: port, process: process, pid: pid, pinned: pinned)
        }
        func udp(_ family: ListeningSocket.Family, _ address: String, _ port: Int, _ process: String, _ pid: Int32) -> ListeningSocket {
            ListeningSocket(proto: .udp, family: family, address: address, port: port, process: process, pid: pid, pinned: false)
        }
        // The services' apps: Notes's and Dashboard's on 127.0.0.1, Storybook's on ::1 alone, Build Logs' not running
        // (nothing on 4290); pids of four, five and three digits; Dashboard's command long, as a versioned build's is.
        let sockets = [
            tcp(.v4, "127.0.0.1", 4280, "node", 2301),
            tcp(.v4, "127.0.0.1", 5173, "my-dev-server-1.17.1.darwin-arm64", 12588),
            tcp(.v4, "127.0.0.1", 5180, "vite", 2702),
            tcp(.v6, "::1", 16006, "storybook", 961),
            tcp(.v4, "127.0.0.1", 9171, "loophole", ownPID),
            tcp(.v6, "::1", 9171, "loophole", ownPID),
            tcp(.v4, "10.20.30.15", 8443, "loophole", ownPID, pinned: true),
            tcp(.v4, "10.20.40.15", 8443, "loophole", ownPID, pinned: true),
            tcp(.v4, "10.20.30.15", 4280, "loophole", ownPID, pinned: true),
            tcp(.v46, "*", 5000, "ControlCenter", 611),
            tcp(.v4, "*", 22, "launchd", 1),
            tcp(.v4, "*", 3000, "com.docker.backend", 1520, pinned: nil),
            udp(.v4, "*", 5353, "mDNSResponder", 402),
            udp(.v4, "*", 5353, "mDNSResponder", 402),
            udp(.v46, "*", 5353, "Chrome", 3120),
            tcp(.v6, "fe80::1c2b:3a4d:5e6f:7081%en0", 49152, "rapportd", 530),
        ]
        return SocketTable(
            sockets: sockets, addressOwners: ["10.20.30.15": "en0", "10.20.40.15": "en8"], ipv6Interfaces: ["en0", "lo0"],
            processNames: [1520: "com.docker.backend", 611: "ControlCenter"], ownPID: ownPID, pinnedReadable: true,
            problems: [])
    }
}

extension ListeningSocket.Family {
    static let v46 = ListeningSocket.Family.dual
}
