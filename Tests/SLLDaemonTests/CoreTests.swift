// The daemon's core (docs/PLAN.md step 5): a fresh start, the exposure loop, the server certificates per CA, the
// open-port check and its retries, revocation, bounded keychain reads. Everything in memory: fakes for the keys, the
// listener factory, the scanner and the clock.

import Crypto
import Foundation
import NIOCore
import NIOSSL
import SLLAdmin
import SLLCerts
@testable import SLLCore
@testable import SLLDaemon
import SLLNet
@testable import SLLProxy
import X509
import XCTest

final class StartupTests: XCTestCase {
    func testAFreshStartOpensNothingAndSaysTrustANetwork() async throws {
        let t = try TestDaemon()
        let g = t.gateway
        await g.start()
        await g.networkChanged([Net.wifi(), Net.ethernet()])

        let state = await g.state()
        XCTAssertEqual(state.health, .ready, "no CA is a normal state")
        XCTAssertEqual(state.hostLabel, "Example MacBook Pro")
        XCTAssertTrue(state.notices.contains { $0.hasPrefix("Trust a network to start") })
        XCTAssertEqual(state.home, .waiting("no network is trusted yet"))
        XCTAssertTrue(state.cas.isEmpty)
        XCTAssertEqual(t.factory.openCount, 0)
        XCTAssertEqual(t.scanner.count, 0, "nothing to open: no scan")
        let config = try XCTUnwrap(try t.files.readConfig())
        XCTAssertTrue(config.rules.isEmpty && config.cas.isEmpty && config.services.isEmpty)
        // The device signer is made on the first start, its issuer on disk.
        XCTAssertTrue(t.keys.has(.deviceSigning))
        XCTAssertNotNil(try t.files.readText(t.paths.issuerCertificate))
    }

    func testTheSecondStartReusesTheDeviceSigner() async throws {
        let t = try TestDaemon()
        await t.gateway.start()
        let v1 = await t.gateway.device()
        let first = try XCTUnwrap(v1).fingerprint
        let again = try TestDaemon(sharing: t)
        await again.gateway.start()
        let v2 = await again.gateway.device()
        XCTAssertEqual(try XCTUnwrap(v2).fingerprint, first)
        XCTAssertEqual(t.keys.creates, 1)
    }

    func testAnUnreadableConfigOpensNothingAndIsTriedAgain() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        try StateFiles.writeAtomically(Data("{\"format\":\"sll/config/1\",\"extra\":1}".utf8), to: t.paths.config)
        let g = t.gateway
        await g.start()
        await g.networkChanged([Net.wifi()])
        guard case .refused(let why) = await g.health else { return XCTFail("refused") }
        XCTAssertTrue(why.contains("config.json"), why)
        XCTAssertEqual(t.factory.openCount, 0)

        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        await g.tick()
        guard case .refused = await g.health else { return XCTFail("not before 30 s") }
        t.clock.advance(31)
        await g.tick()
        let health = await g.health
        XCTAssertEqual(health, .ready)
        let v3 = await g.open().count
        XCTAssertEqual(v3, 1, "notes on en0; home has no responder yet")
    }

    func testAKeychainThatHangsIsBoundedAndJoinedLater() async throws {
        let t = try TestDaemon()
        // After a rebuild: the key is there, and the keychain's dialog holds its read.
        _ = t.keys.put(.deviceSigning)
        t.options.keyTimeout = 0.3
        let gate = DispatchSemaphore(value: 0)
        t.keys.gate = gate
        let g = t.gateway
        let started = Date()
        await g.start()
        XCTAssertLessThan(Date().timeIntervalSince(started), 5, "the start doesn't wait on the keychain")
        guard case .refused(let why) = await g.health else { return XCTFail("refused") }
        XCTAssertTrue(why.contains("didn't finish"), why)

        // The dialog is answered: the read that was running finishes, and the retry joins it rather than asking again.
        t.keys.gate = nil
        gate.signal()
        try await Task.sleep(for: .milliseconds(200))
        t.clock.advance(31)
        await g.tick()
        let v4 = await g.health
        XCTAssertEqual(v4, .ready)
        XCTAssertEqual(t.keys.loads, 1, "one read of the device-signing item")
    }
}

final class ExposureLoopTests: XCTestCase {
    let wifi = Net.wifi()
    let ethernet = Net.ethernet()

    func testWithACAAndAServiceOnEachTrustedAddressListensWithItsCAsCertificate() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule, Net.ethernetRule], cas: [["10.20.30.0/23"], ["10.20.40.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi, ethernet])

        let onWifi = binding(.service("notes"), wifi, port: 4280, ca: 1)
        let onEthernet = binding(.service("notes"), ethernet, port: 4280, ca: 2)
        let v5 = await g.open()
        XCTAssertEqual(v5, [onWifi, onEthernet])
        XCTAssertEqual(t.scanner.count, 1, "one scan before they opened")
        for (b, ca) in [(onWifi, 1), (onEthernet, 2)] {
            let listener = try XCTUnwrap(g.directory.listener(for: b))
            let presented = try Certificate(derEncoded: try listener.configuration.tls.certificateChain[0].toDERBytes())
            let onDisk = try XCTUnwrap(try t.serverCertificate(ca: ca))
            XCTAssertEqual(presented, onDisk)
            XCTAssertEqual(Templates.ipv4Names(of: presented), [b.address])
            XCTAssertEqual(presented.issuer.commonNames, ["Example MacBook Pro, SLL CA \(ca)"])
            XCTAssertEqual(listener.configuration.clientCertificates, .required)
        }
        let state = await g.state()
        XCTAssertTrue(state.listeners.contains { $0.binding.service == .home && $0.status == .held("the device pages can't be loaded from the installed web folder, so there's no home page") })
        XCTAssertEqual(state.services.first?.state, .live([wifi.ipv4!, ethernet.ipv4!]))
        XCTAssertNotNil(try t.files.readAddresses(ca: 1).lastSeen(wifi.ipv4!), "the sighting is on disk")
    }

    func testUnpluggingEthernetClosesItsListenersAndReissuesNothing() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule, Net.ethernetRule], cas: [["10.20.30.0/23", "10.20.40.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi, ethernet])
        let certificate = try XCTUnwrap(try t.serverCertificate(ca: 1))
        XCTAssertEqual(Templates.ipv4Names(of: certificate), [wifi.ipv4!, ethernet.ipv4!], "one certificate for the CA's two ranges")
        XCTAssertEqual(t.lines("server certificate issued").count, 1)

        await g.networkChanged([wifi])
        let v6 = await g.open()
        XCTAssertEqual(v6, [binding(.service("notes"), wifi, port: 4280, ca: 1)])
        XCTAssertEqual(t.factory.closed, [binding(.service("notes"), ethernet, port: 4280, ca: 1)])
        XCTAssertEqual(try t.serverCertificate(ca: 1), certificate, "an address going away is no reason")
        XCTAssertEqual(t.lines("server certificate issued").count, 1)

        // Plugged back in within a day: it's named already, so nothing is issued either.
        await g.networkChanged([wifi, ethernet])
        let v7 = await g.open().count
        XCTAssertEqual(v7, 2)
        XCTAssertEqual(try t.serverCertificate(ca: 1), certificate)
    }

    func testANewAddressInTheRangesReissuesOnceAndKeepsTheSocketsOpen() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi])
        let onWifi = binding(.service("notes"), wifi, port: 4280, ca: 1)
        let before = try XCTUnwrap(g.directory.listener(for: onWifi))

        // A second Wi-Fi-like interface in the same range (a USB adapter on the same network, say).
        let second = Net.wifi("10.20.31.7", bsd: "en9", index: 31)
        await g.networkChanged([wifi, second])
        XCTAssertEqual(t.lines("server certificate issued").count, 2, "the first, then one reissue")
        XCTAssertEqual(Templates.ipv4Names(of: try XCTUnwrap(try t.serverCertificate(ca: 1))), [wifi.ipv4!, second.ipv4!])
        XCTAssertEqual(t.factory.opened.filter { $0 == onWifi }.count, 1, "en0's socket stayed open")
        let after = try XCTUnwrap(g.directory.listener(for: onWifi))
        XCTAssertNotEqual(
            try before.configuration.tls.certificateChain[0].toDERBytes(), try after.configuration.tls.certificateChain[0].toDERBytes(),
            "new connections present the new certificate")

        await g.networkChanged([second, wifi])
        await g.recompute()
        XCTAssertEqual(t.lines("server certificate issued").count, 2, "once")
    }

    func testARestartKeepsTheCertificateAndItsSightings() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        await t.gateway.start()
        await t.gateway.networkChanged([wifi])
        let certificate = try t.serverCertificate(ca: 1)

        let again = try TestDaemon(sharing: t)
        await again.gateway.start()
        await again.gateway.networkChanged([wifi])
        XCTAssertEqual(try again.serverCertificate(ca: 1), certificate)
        XCTAssertTrue(again.lines("server certificate issued").isEmpty)
        let v8 = await again.gateway.open().count
        XCTAssertEqual(v8, 1)
    }

    func testAServiceSwitchedOffClosesAndOnReopensAfterAScan() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi])
        let v9 = await g.open().count
        XCTAssertEqual(v9, 1)
        _ = await g.changeService(id: "notes", ServiceChange(enabled: false))
        let v10 = await g.open().isEmpty
        XCTAssertTrue(v10)
        _ = await g.changeService(id: "notes", ServiceChange(enabled: true))
        let v11 = await g.open().count
        XCTAssertEqual(v11, 1)
        XCTAssertEqual(t.scanner.count, 2, "scanned again before it reopened")
    }

    func testAnUntrustedNetworkClosesEverything() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi])
        await g.networkChanged([Net.wifi(ssid: "Cafe")])
        let v12 = await g.open().isEmpty
        XCTAssertTrue(v12)
        let state = await g.state()
        XCTAssertEqual(state.services.first?.state, .waiting("the Mac isn't on a trusted network now"))
    }

    func testACAWhoseKeyIsGoneKeepsOnlyItsOwnAddressesShut() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule, Net.ethernetRule], cas: [["10.20.30.0/23"], ["10.20.40.0/23"]])
        t.keys.failLoads(.ca(2), times: 1)
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi, ethernet])
        let v13 = await g.open()
        XCTAssertEqual(v13, [binding(.service("notes"), wifi, port: 4280, ca: 1)])
        let state = await g.state()
        XCTAssertNotNil(state.cas.first { $0.record.number == 2 }?.problem)
        XCTAssertTrue(state.listeners.contains { $0.binding.ca == 2 && $0.binding.service == .service("notes") && $0.status != .open })

        t.clock.advance(31)
        await g.tick()
        let v14 = await g.open().count
        XCTAssertEqual(v14, 2, "tried again 30 s later")
    }
}

final class ScanTests: XCTestCase {
    func testAFailedScanHoldsWhatWouldOpenAndIsTriedAgainOnlyWhileNeeded() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        t.scanner.failure = "netstat timed out"
        let g = t.gateway
        await g.start()
        await g.networkChanged([Net.wifi()])
        let v15 = await g.open().isEmpty
        XCTAssertTrue(v15)
        XCTAssertEqual(t.scanner.count, 1)
        let held = await g.held[binding(.service("notes"), Net.wifi(), port: 4280, ca: 1)] ?? ""
        XCTAssertTrue(held.contains("can't be read"), held)

        await g.recompute()
        XCTAssertEqual(t.scanner.count, 1, "not again within 30 s")
        t.scanner.failure = nil
        t.clock.advance(31)
        await g.tick()
        XCTAssertEqual(t.scanner.count, 2)
        let v16 = await g.open().count
        XCTAssertEqual(v16, 1)

        for _ in 0..<3 {
            t.clock.advance(61)
            await g.tick()
        }
        XCTAssertEqual(t.scanner.count, 2, "no regular scan once it's open")
    }

    func testAnotherAppsWildcardListenerHoldsThatPortOnly() async throws {
        let t = try TestDaemon()
        try t.seed(
            rules: [Net.wifiRule], services: [Net.notes, Service(id: "logs", name: "Logs", port: 4290)],
            cas: [["10.20.30.0/23"]])
        t.scanner.sockets = [
            ListeningSocket(proto: .tcp, family: .dual, address: "*", port: 4290, process: "other-app", pid: 77),
            ListeningSocket(proto: .tcp, family: .v4, address: "127.0.0.1", port: 4280, process: "notes", pid: 78),
        ]
        let g = t.gateway
        await g.start()
        let wifi = Net.wifi()
        await g.networkChanged([wifi])
        let v17 = await g.open()
        XCTAssertEqual(v17, [binding(.service("notes"), wifi, port: 4280, ca: 1)])
        let why = await g.held[binding(.service("logs"), wifi, port: 4290, ca: 1)] ?? ""
        XCTAssertTrue(why.contains("every address") && why.contains("other-app"), why)
    }
}

final class RevocationTests: XCTestCase {
    func testRemovingADeviceClosesItsConnectionsAtOnceWithNoPrompt() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        let g = t.gateway
        await g.start()
        let wifi = Net.wifi()
        await g.networkChanged([wifi])
        let b = binding(.service("notes"), wifi, port: 4280, ca: 1)
        let listener = try XCTUnwrap(g.directory.listener(for: b))

        // A device enrolled by this Mac's device signer.
        let v18 = await g.device()
        let signer = try XCTUnwrap(v18)
        let key = P256.Signing.PrivateKey()
        let certificate = try signer.issueDevice(name: "My iPad", publicKey: .init(key.publicKey), now: t.clock.now)
        let id = DeviceID.random()
        try g.devices.add(DeviceEntry(
            id: id, name: "My iPad", model: "iPad", sha256: try certificate.sha256(), serial: certificate.serialHex,
            enrolled: t.clock.now, notAfter: certificate.notValidAfter))
        try g.devices.save()

        let device = try DeviceConnection(
            listener: listener, local: try SocketAddress(ipAddress: "10.20.30.15", port: 4280), certificate: certificate, key: key)
        XCTAssertTrue(device.server.isActive)
        XCTAssertEqual(g.engine.registry.count(forDevice: id.rawValue), 1, "the connection is the device's")

        guard case .success(let removed) = g.removeDevice(id: id) else { return XCTFail("removed") }
        XCTAssertEqual(removed.id, id)
        device.pump()
        XCTAssertFalse(device.server.isActive, "closed at once")
        XCTAssertTrue(try t.files.readDevices().devices.isEmpty, "off devices.json")
        let authorizer = DeviceListAuthorizer(devices: g.devices)
        XCTAssertEqual(
            authorizer.authorization(forCertificateSHA256: CertificateFingerprint(derBytes: try certificate.derBytes()), at: t.clock.now),
            .unknown)
        XCTAssertTrue(t.lines("removed").first?.contains(try certificate.sha256().short) ?? false)
        if case .success = g.removeDevice(id: id) { XCTFail("a second removal finds nothing") }
    }

    func testAnUnknownDeviceIsRefusedAtTheHandshake() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        let g = t.gateway
        await g.start()
        let wifi = Net.wifi()
        await g.networkChanged([wifi])
        let listener = try XCTUnwrap(g.directory.listener(for: binding(.service("notes"), wifi, port: 4280, ca: 1)))
        let v19 = await g.device()
        let signer = try XCTUnwrap(v19)
        let key = P256.Signing.PrivateKey()
        let certificate = try signer.issueDevice(name: "Not listed", publicKey: .init(key.publicKey), now: t.clock.now)
        let device = try DeviceConnection(
            listener: listener, local: try SocketAddress(ipAddress: "10.20.30.15", port: 4280), certificate: certificate, key: key)
        XCTAssertFalse(device.server.isActive, "signed by the device signer, but not on the list")
    }

    func testTheLogNamesCertificatesOnlyByTheirShortFingerprint() async throws {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
        await t.gateway.start()
        await t.gateway.networkChanged([Net.wifi()])
        let certificate = try XCTUnwrap(try t.serverCertificate(ca: 1))
        let full = try certificate.sha256().hex
        XCTAssertFalse(t.log.recent.contains { $0.contains(full) })
        XCTAssertTrue(t.log.recent.contains { $0.contains(String(full.prefix(16))) })
        XCTAssertFalse(t.log.recent.contains { $0.contains("PRIVATE KEY") })
    }
}
