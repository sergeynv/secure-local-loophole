// The web fixtures (web/fixtures/v1) as the Swift encoders make them: each sample state, proposal, sockets reading,
// answer and error, encoded by the API's own code and compared with the file the page's tests render. With
// SLL_WRITE_FIXTURES=1 the files are written instead (then commit them, and the page's tests run over the new ones).
// Certificates hold fresh keys at every run, so their fixture is written only on request, and a fresh one is checked
// against the schema instead.

import Crypto
import Foundation
@testable import SLLAdmin
import SLLCerts
import SLLCore
import SLLSchemaCheck
import X509
import XCTest

final class FixtureTests: XCTestCase {
    static let daemonVersion = "0.1.0"

    /// Every fixture this test makes, by its path under web/fixtures/v1.
    static func made() throws -> [(String, Data)] {
        var out: [(String, Data)] = []
        for (name, state) in Samples.states { out.append(("state/\(name).json", Wire.encode(StateWire(state, version: daemonVersion)))) }
        for (name, p) in Samples.proposals { out.append(("proposal/\(name).json", Wire.encode(ProposalWire(p)))) }
        out.append(("sockets/desk.json", Wire.encode(SocketsView(table: Samples.socketTable, state: Samples.desk).build())))

        let ca = Samples.ca1
        out.append(("actions/trusted.json", Wire.encode(ActionWire(TrustOutcome(
            rules: ["office-wifi", "office-ethernet"], newCA: ca, reused: [],
            message: "CA 1 names 10.20.30.0/23 and 10.20.40.0/23: each device installs its profile once, from the home page "
                + "or during an enrollment.")))))
        out.append(("actions/rule-removed.json", Wire.encode(ActionWire(RuleRemoved(
            rule: Samples.ethernetRule,
            message: "office-ethernet is no longer trusted: its listeners close. CA 1 stays, so trusting it again needs "
                + "nothing on the devices.")))))
        var renamed = Samples.wifiRule
        renamed.id = "floor-3-wifi"
        out.append(("actions/rule-renamed.json", Wire.encode(ActionWire(RuleRenamed(
            from: "office-wifi", rule: renamed, ca: 1,
            message: "office-wifi is floor-3-wifi now: nothing else changes, and no listener closes.")))))
        out.append(("actions/sll-switched.json", Wire.encode(ActionWire(SLLSwitched(
            rule: Samples.switchedOffConfig.rules[1], ca: 1,
            message: "SLL is off on Ethernet (en8 · USB 10/100/1000 LAN): nothing is served there until you switch it on again. "
                + "The network stays trusted.")))))
        out.append(("actions/replaced.json", Wire.encode(ActionWire(CAReplaced(
            newCA: CARecord(number: 4, ranges: [Samples.cidr("10.20.30.0/23"), Samples.cidr("10.20.40.0/23"), Samples.cidr("10.20.60.0/23")]),
            retired: [1, 2],
            message: "CA 4 now names 10.20.30.0/23, 10.20.40.0/23 and 10.20.60.0/23, in place of CA 1 and CA 2. Every device "
                + "must install its profile before those addresses work again: until then Safari shows a certificate warning "
                + "there.")))))
        out.append(("actions/ca-removed.json", Wire.encode(ActionWire(CARemoved(
            number: 2, message: "CA 2 is gone. Remove its profile from each device: Settings › General › VPN & Device Management.")))))
        out.append(("services/added.json", Wire.encode(ServiceRecord(Service(id: "dashboard", name: "Dashboard", port: 5173)))))
        out.append(("devices/renamed.json", Wire.encode(StateWire.Device(Samples.iPad))))
        out.append(("setup/started.json", Wire.encode(SetupWire(SetupStarted(
            address: Samples.ip("10.20.30.15"), expires: Samples.now.addingTimeInterval(600))))))
        out.append(("setup/cancelled.json", Wire.encode(SetupWire(SetupCancelled()))))
        out.append(("location/asked.json", Wire.encode(LocationWire(LocationRequested(
            status: .notDetermined,
            message: "macOS asks on this Mac's screen: choose Allow, so Secure Localhost Loophole can read the Wi-Fi "
                + "network's name")))))
        out.append(("log.json", Wire.encode(LogWire(lines: [
            "2026-12-24T08:00:00.012Z loophole 0.1.0 starting, pid 812",
            "2026-12-24T08:00:00.140Z loading the state (start)",
            "2026-12-24T08:00:01.310Z trust changed: office-wifi (en0 · Wi-Fi) 10.20.30.15: trusted, network office-wifi, on Office Wi-Fi (WPA2_8021X)",
            "2026-12-24T08:00:01.402Z listener opened: home on 10.20.30.15:8443 · office-wifi (en0 · Wi-Fi)",
            "2026-12-24T08:03:12.551Z 10.20.30.15:8443 device 4f1c2a9be07d43a18c5e6b2d90a7f3c1 (My iPad) 10.20.31.77:52110 GET / 200 2048 B 3 ms",
            "2026-12-24T08:05:40.003Z WARNING listener held: service build-logs on 10.20.30.15:4290 · office-wifi (en0 · Wi-Fi): another app listens on every address at port 4290: node (pid 4242)",
        ]))))

        for (name, refusal) in Self.errors { out.append(("errors/\(name).json", Wire.encode(Wire.Failure(refusal)))) }
        return out
    }

    static let errors: [(String, AdminRefusal)] = [
        ("changed", AdminRefusal(409, "changed", "the Mac now reports 10.20.30.0/23, not the subnets shown: look again")),
        ("replace-needed", AdminRefusal(
            422, "replace-needed", "10.20.28.0/22 holds CA 1's range 10.20.30.0/23: no address may be covered by two CAs")),
        ("invalid", AdminRefusal(
            422, "invalid", "that would make config.json invalid",
            issues: ["services[dashboard].port: 8443 is the home page's port: a service can't use 9171, 8443 or 47100 to 47400"])),
        ("in-use", AdminRefusal(409, "in-use", "CA 1 names the subnet of office-wifi, office-ethernet: remove those rules first")),
        ("not-confirmed", AdminRefusal(403, "cancelled", "not confirmed: Touch ID was cancelled")),
        ("not-ready", AdminRefusal(503, "not-ready", "nothing is open: config.json can't be read")),
        ("unidentified", AdminRefusal(
            403, "unidentified-peer",
            "only this user's processes may use this page, and the process that asked can't be identified as one")),
        ("csrf", AdminRefusal(403, "csrf", "the page's token is missing or wrong: reload the page")),
        ("timeout", AdminRefusal(
            503, "timeout",
            "the daemon didn't answer within 150 s: something on this Mac is holding it up. Its log says more; reload the "
                + "page to see what's in force")),
        ("no-sockets", AdminRefusal(503, "no-sockets", "the listening sockets can't be read: the socket scan didn't finish within 10 s")),
        ("location-denied", AdminRefusal(
            409, "location-denied",
            "Location is off for Secure Localhost Loophole, and macOS won't ask again: turn it on in System Settings › "
                + "Privacy & Security › Location Services")),
    ]

    nonisolated(unsafe) static let requests: [(String, Any)] = [
        ("trust", [
            "interfaces": ["en0", "en8"], "subnets": ["10.20.30.0/23", "10.20.40.0/23"],
            "ids": ["en0": "office-wifi", "en8": "office-ethernet"],
        ]),
        ("replace", ["subnets": ["10.20.30.0/23", "10.20.40.0/23", "10.20.60.0/23"]]),
        ("add-service", ["name": "Dashboard", "port": 5173]),
        ("add-service-full", ["id": "dashboard", "name": "Dashboard", "port": 5173, "enabled": false, "websocket": true]),
        ("change-service", ["enabled": false]),
        ("change-service-websocket", ["websocket": true, "name": "Build Logs"]),
        ("setup", ["address": "10.20.30.15"]),
        ("setup-default", [String: Any]()),
        ("name", ["name": "Kitchen iPad"]),
        ("rename", ["id": "floor-3-wifi"]),
        ("sll", ["interface": "en8", "on": false]),
        ("empty", [String: Any]()),
    ]

    /// A CA's, a server's, the signer's and a device's certificate, taken apart: fresh keys each time.
    static func certificates() throws -> [(String, Data)] {
        let at = Samples.now
        let ca = try ServerCA.create(record: Samples.ca1, hostLabel: Samples.hostLabel, key: SoftwareSigningKey(P256.Signing.PrivateKey()), now: at)
        let server = try ServerCertificates.issue(ca: ca, addresses: [Samples.ip("10.20.30.15"), Samples.ip("10.20.40.15")], now: at)
        let signer = try DeviceSigner.create(hostLabel: Samples.hostLabel, key: SoftwareSigningKey(P256.Signing.PrivateKey()), now: at)
        let device = try signer.issueDeviceIdentity(name: "My iPad", hostID: "Example-MacBook-Pro", deviceID: Samples.iPad.id, now: at)
        func wire(_ kind: CertificateID.Kind, _ certificate: Certificate, _ label: String) throws -> Data {
            let held = HeldCertificate(
                id: CertificateID(kind: kind, sha256: try certificate.sha256()), label: label, pem: try certificate.pem(),
                filename: "sll-\(kind.rawValue).pem")
            return Wire.encode(CertificateWire(held, details: try CertificateDetails(der: try certificate.derBytes(), now: at)))
        }
        return [
            ("certificates/ca.json", try wire(.ca, ca.certificate, "CA 1")),
            ("certificates/server.json", try wire(.server, server.certificate, "CA 1's server certificate")),
            ("certificates/signer.json", try wire(.signer, signer.certificate, "Device signing")),
            ("certificates/device.json", try wire(.device, device.certificate, "My iPad")),
        ]
    }

    /// A real CA certificate's PEM, made once, for the tests that need one.
    nonisolated(unsafe) static let samplePEMText: String? = {
        let ca = try? ServerCA.create(
            record: Samples.ca1, hostLabel: Samples.hostLabel, key: SoftwareSigningKey(P256.Signing.PrivateKey()), now: Samples.now)
        return try? ca?.certificate.pem()
    }()

    static func samplePEM() throws -> String {
        guard let pem = samplePEMText else { throw Contract.Bad(description: "no sample certificate") }
        return pem
    }

    func testTheFixturesAreWhatSwiftEncodes() throws {
        var made = try Self.made()
        for (name, value) in Self.requests {
            made.append(("requests/\(name).json", try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])))
        }
        if Contract.writing {
            for (path, data) in made + (try Self.certificates()) { try Contract.write(try JSONSerialization.jsonObject(with: data), to: path) }
            return
        }
        for (path, data) in made {
            let url = Contract.fixtures.appendingPathComponent(path)
            guard let stored = try? Contract.json(url) else {
                XCTFail("\(path) is missing: SLL_WRITE_FIXTURES=1 swift test --filter FixtureTests")
                continue
            }
            let fresh = try JSONSerialization.jsonObject(with: data)
            XCTAssertEqual(stored as? NSObject, fresh as? NSObject, "\(path) differs from what Swift encodes: SLL_WRITE_FIXTURES=1 swift test --filter FixtureTests")
        }
    }

    func testFreshCertificatesMeetTheSchema() throws {
        let schema = try Contract.schema()
        for (path, data) in try Self.certificates() {
            XCTAssertEqual(schema.check(try JSONSerialization.jsonObject(with: data), against: "Certificate"), [], path)
        }
    }
}
