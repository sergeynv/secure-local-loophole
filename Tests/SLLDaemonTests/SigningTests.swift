// Signatures with a server CA's key (docs/DESIGN.md 3): a server certificate and a new CA's own certificate are signed
// off the Gateway actor, on a thread of their own, within `signTimeout`. A key made to stall, as a Secure Enclave that
// doesn't answer would, holds neither the actor nor the recompute: the CA gets an issue problem, the 30 s retry signs
// again once the stall is over, and a stalled signature isn't started twice. And which keys sign with the screen locked.

import Foundation
import SLLAdmin
import SLLCerts
@testable import SLLCore
@testable import SLLDaemon
import NIOConcurrencyHelpers
import SLLNet
import X509
import XCTest

final class SigningTests: XCTestCase {
    /// Calls `body` once a stalled signature has started, and checks the actor answered meanwhile: `release` is called
    /// after 5 s at the latest, so a signature on the actor fails the test instead of hanging it.
    func whileStalled(_ key: StallingSigningKey, _ g: Gateway, file: StaticString = #filePath, line: UInt = #line) async {
        let entered = await eventually { key.stalls >= 1 }
        XCTAssertTrue(entered, "the signature started", file: file, line: line)
        let released = NIOLockedValueBox(false)
        DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
            released.withLockedValue { $0 = true }
            key.release()
        }
        _ = await g.state()
        XCTAssertFalse(released.withLockedValue { $0 }, "the actor answered while the signature was stalled", file: file, line: line)
    }

    func testAStalledServerCertificateHoldsNeitherTheActorNorTheRecompute() async throws {
        let t = try TestDaemon()
        t.options.signTimeout = 0.3
        let key = StallingSigningKey()
        try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]], keys: [1: key])
        let g = t.gateway
        await g.start()
        key.stall()

        let wifi = Net.wifi()
        let started = Date()
        let recompute = Task { await g.networkChanged([wifi]) }
        await whileStalled(key, g)
        await recompute.value
        XCTAssertLessThan(Date().timeIntervalSince(started), 4, "the recompute went on after the deadline")

        // The CA has an issue problem, its listeners stay shut, and nothing was written.
        let state = await g.state()
        let problem = try XCTUnwrap(state.cas.first?.problem)
        XCTAssertTrue(problem.contains("didn't finish within 1 s"), problem)
        let opened = await g.open()
        XCTAssertTrue(opened.isEmpty)
        let held = await g.held[binding(.service("notes"), wifi, port: 4280, ca: 1)] ?? ""
        XCTAssertTrue(held.contains("has no server certificate"), held)
        XCTAssertNil(try t.serverCertificate(ca: 1))
        XCTAssertTrue(t.lines("can't be issued").first?.contains("tried again every 30 s") ?? false)

        // The retry, while the stalled signature is still running: no second one starts.
        t.clock.advance(30)
        await g.tick()
        XCTAssertEqual(key.stalls, 1, "one stalled signature, not one per retry")
        let again = await g.state()
        XCTAssertTrue(again.cas.first?.problem?.contains("hasn't ended") ?? false, again.cas.first?.problem ?? "")

        // The stall ends; the next retry signs, and the listeners open.
        key.release()
        let ended = await eventually { g.signing.withLockedValue { $0.isEmpty } }
        XCTAssertTrue(ended)
        t.clock.advance(30)
        await g.tick()
        let issued = try XCTUnwrap(try t.serverCertificate(ca: 1))
        XCTAssertEqual(Templates.ipv4Names(of: issued), [wifi.ipv4!])
        let after = await g.state()
        XCTAssertNil(after.cas.first?.problem)
        let open = await g.open()
        XCTAssertTrue(open.contains(binding(.service("notes"), wifi, port: 4280, ca: 1)))
    }

    func testLeavingANetworkIsntDelayedByAStalledSignature() async throws {
        let t = try TestDaemon()
        t.options.signTimeout = 30  // longer than the test: only the release ends the stall
        let key = StallingSigningKey()
        try t.seed(rules: [Net.wifiRule, Net.ethernetRule], cas: [["10.20.30.0/23", "10.20.40.0/23"]], keys: [1: key])
        let g = t.gateway
        await g.start()
        let wifi = Net.wifi()
        let ethernet = Net.ethernet()
        await g.networkChanged([wifi])
        let wifiNotes = binding(.service("notes"), wifi, port: 4280, ca: 1)
        let v1 = await g.open()
        XCTAssertTrue(v1.contains(wifiNotes))

        // Ethernet arrives (a new address: a reissue, which stalls) while Wi-Fi goes away: Wi-Fi's listeners close at
        // once, not after the signature's deadline.
        key.stall()
        let recompute = Task { await g.networkChanged([ethernet]) }
        let entered = await eventually { key.stalls >= 1 }
        XCTAssertTrue(entered)
        let closed = await eventually(timeout: 2) { t.factory.closedBindings.contains(wifiNotes) }
        XCTAssertTrue(closed, "closed while the signature is stalled")
        key.release()
        await recompute.value
    }

    func testAStalledNewCAIsRefusedWithoutHoldingTheActorAndLeavesNothing() async throws {
        let t = try TestDaemon()
        t.options.signTimeout = 0.3
        try t.seed(rules: [], cas: [])
        let g = t.gateway
        await g.start()
        let key = StallingSigningKey()
        t.keys.nextCreated = key  // the device signer was made at the start: the next key made is the CA's
        let wifi = Net.wifi()
        await g.networkChanged([wifi])
        key.stall()

        let trust = Task { await g.trustNetworks(TrustRequest(interfaces: ["en0"], subnets: [Net.cidr("10.20.30.0/23")])) }
        await whileStalled(key, g)
        guard case .failure(let refusal) = await trust.value else { return XCTFail("refused") }
        XCTAssertEqual(refusal.status, 500)
        XCTAssertTrue(refusal.message.contains("didn't finish within"), refusal.message)
        let config = try XCTUnwrap(try t.files.readConfig())
        XCTAssertTrue(config.cas.isEmpty && config.rules.isEmpty, "config.json untouched")
        XCTAssertFalse(t.keys.has(.ca(1)), "its key deleted")
        XCTAssertNil(try t.files.readText(t.paths.caCertificate(1)))
        key.release()
    }

    func testOnlyTheServerCAsKeysSignWithTheScreenLocked() {
        XCTAssertEqual(KeychainKeyStore.accessibility(.ca(1)) as String, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        XCTAssertEqual(KeychainKeyStore.accessibility(.ca(7)) as String, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        XCTAssertEqual(KeychainKeyStore.accessibility(.deviceSigning) as String, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    }
}
