// Home in the daemon (docs/DESIGN.md 9; docs/PLAN.md step 9): a listener per trusted address on 8443, like every
// service, answered by the home responder over the device pages; its board lists the services that are on, where
// home is open and every CA's profile; and a signed-in device gets its page. In memory: no socket.

import Crypto
import Foundation
import NIOCore
import SLLCerts
@testable import SLLCore
@testable import SLLDaemon
import SLLNet
import SLLWeb
import X509
import XCTest

final class HomeDaemonTests: XCTestCase {
    let wifi = Net.wifi()
    let ethernet = Net.ethernet()

    func started(services: [Service] = [Net.notes, Service(id: "dashboard", name: "Dashboard", port: 5173, enabled: false)])
        async throws -> (TestDaemon, Gateway)
    {
        let t = try TestDaemon()
        t.deviceAssets = try WebAssets(directory: EnrollmentTests.repoRoot.appendingPathComponent("web/device"))
        try t.seed(rules: [Net.wifiRule, Net.ethernetRule], services: services, cas: [["10.20.30.0/23", "10.20.40.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi, ethernet])
        return (t, g)
    }

    func testHomeOpensAtEveryTrustedAddressAndItsBoardListsWhatsOn() async throws {
        let (t, g) = try await started()
        defer { withExtendedLifetime(t) {} }
        let open = await g.open()
        XCTAssertTrue(open.contains(binding(.home, wifi, port: 8443, ca: 1)))
        XCTAssertTrue(open.contains(binding(.home, ethernet, port: 8443, ca: 1)))
        let snapshot = try XCTUnwrap(g.homeBoard.snapshot)
        XCTAssertEqual(snapshot.hostLabel, "Example MacBook Pro")
        XCTAssertEqual(snapshot.port, 8443)
        XCTAssertEqual(snapshot.services, [HomeEntry(name: "Notes", port: 4280, addresses: [wifi.ipv4!, ethernet.ipv4!])])
        XCTAssertEqual(snapshot.addresses, [wifi.ipv4!, ethernet.ipv4!])
        XCTAssertEqual(snapshot.cas.map(\.number), [1])
        XCTAssertEqual(snapshot.cas.first?.name, "Example MacBook Pro, SLL CA 1")
        XCTAssertFalse(snapshot.cas.first?.profile.isEmpty ?? true)

        // Unplugging Ethernet: home and the service are open on Wi-Fi alone.
        await g.networkChanged([wifi])
        let after = try XCTUnwrap(g.homeBoard.snapshot)
        XCTAssertEqual(after.addresses, [wifi.ipv4!])
        XCTAssertEqual(after.services.first?.addresses, [wifi.ipv4!])
    }

    func testASignedInDeviceGetsItsPage() async throws {
        let (t, g) = try await started()
        defer { withExtendedLifetime(t) {} }
        let listener = try XCTUnwrap(g.directory.listener(for: binding(.home, wifi, port: 8443, ca: 1)))
        let v = await g.device()
        let signer = try XCTUnwrap(v)
        let key = P256.Signing.PrivateKey()
        let certificate = try signer.issueDevice(name: "My iPad", publicKey: .init(key.publicKey), now: t.clock.now)
        try g.devices.add(DeviceEntry(
            id: DeviceID.random(), name: "My iPad", model: "iPad", sha256: try certificate.sha256(), serial: certificate.serialHex,
            enrolled: t.clock.now, notAfter: certificate.notValidAfter))
        let device = try DeviceConnection(
            listener: listener, local: try SocketAddress(ipAddress: "10.20.30.15", port: 8443), certificate: certificate, key: key)
        device.send("GET / HTTP/1.1\r\nHost: 10.20.30.15:8443\r\n\r\n")
        let text = String(buffer: device.received)
        XCTAssertTrue(text.hasPrefix("HTTP/1.1 200 OK"), text)
        XCTAssertTrue(text.contains("This device: <b>My iPad</b>. Its certificate expires "), text)
        XCTAssertTrue(text.contains(#"<a href="https://10.20.30.15:4280/">Notes"#), text)
        XCTAssertFalse(text.contains("Dashboard"), "a service that's off isn't listed")
        XCTAssertTrue(text.contains(#"href="/ca/1.mobileconfig""#), text)
        XCTAssertTrue(t.lines("GET / 200").count == 1, "one line in the log for the request")
    }

    func testARefusedDaemonPublishesNothing() async throws {
        let (t, g) = try await started()
        defer { withExtendedLifetime(t) {} }
        XCTAssertNotNil(g.homeBoard.snapshot)
        try Data("{\"format\": \"sll/config/9\"}".utf8).write(to: t.paths.config)
        await g.reload("a test")
        XCTAssertNil(g.homeBoard.snapshot)
        let open = await g.open()
        XCTAssertTrue(open.isEmpty)
    }
}
