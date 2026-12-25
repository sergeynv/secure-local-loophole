// The device list in memory and on disk (docs/DESIGN.md 7, 12): a device's last-seen time is written to devices.json
// at most once a minute, with the minute's save, while a real change is written at once and retried every 30 s; and a
// last-seen time doesn't move the state's generation, so the page's ETag stays put while a device is in use.

import Crypto
import Foundation
import SLLAdmin
import SLLCerts
@testable import SLLCore
@testable import SLLDaemon
import X509
import XCTest

/// A daemon on Wi-Fi with one enrolled device, saved.
func startedWithADevice() async throws -> (TestDaemon, Gateway, DeviceEntry, Certificate, P256.Signing.PrivateKey) {
    let t = try TestDaemon()
    try t.seed(rules: [Net.wifiRule], cas: [["10.20.30.0/23"]])
    let g = t.gateway
    await g.start()
    await g.networkChanged([Net.wifi()])
    let made = await g.device()
    let signer = try XCTUnwrap(made)
    let key = P256.Signing.PrivateKey()
    let certificate = try signer.issueDevice(name: "My iPad", publicKey: .init(key.publicKey), now: t.clock.now)
    let entry = DeviceEntry(
        id: DeviceID.random(), name: "My iPad", model: "iPad", sha256: try certificate.sha256(), serial: certificate.serialHex,
        enrolled: t.clock.now, notAfter: certificate.notValidAfter)
    try g.devices.add(entry)
    try g.devices.save()
    return (t, g, entry, certificate, key)
}

final class LastSeenTests: XCTestCase {
    func onDisk(_ t: TestDaemon, _ id: DeviceID) throws -> Date? { try t.files.readDevices().device(id: id)?.lastSeen }

    func testALastSeenTimeIsWrittenAtMostOnceAMinute() async throws {
        let (t, g, entry, _, _) = try await startedWithADevice()
        await g.tick()  // the minute and the retry start counting now
        let t0 = t.clock.now

        g.devices.noteSeen(id: entry.id, at: t0.addingTimeInterval(1))
        t.clock.advance(30)
        await g.tick()
        XCTAssertNil(try onDisk(t, entry.id), "the 30 s retry doesn't write for a last-seen time")
        XCTAssertFalse(g.devices.unsaved.0, "and it isn't an unsaved change")
        t.clock.advance(30)
        await g.tick()
        XCTAssertEqual(try onDisk(t, entry.id), t0.addingTimeInterval(1).wholeSeconds, "the minute's save writes it")

        // In use all the time: still once a minute.
        for second in stride(from: 61, to: 120, by: 5) {
            g.devices.noteSeen(id: entry.id, at: t0.addingTimeInterval(TimeInterval(second)))
            t.clock.advance(5)
            await g.tick()
            if t.clock.now.timeIntervalSince(t0) < 120 {
                XCTAssertEqual(try onDisk(t, entry.id), t0.addingTimeInterval(1).wholeSeconds, "at \(second) s")
            }
        }
        t.clock.advance(5)
        await g.tick()
        XCTAssertEqual(try onDisk(t, entry.id), t0.addingTimeInterval(116).wholeSeconds)
    }

    func testARealChangeIsStillRetriedEvery30Seconds() async throws {
        let (t, g, entry, _, _) = try await startedWithADevice()
        await g.tick()
        // A rename whose write fails (the state folder read-only for a moment) is written by the next 30 s retry.
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: t.paths.directory.path)
        guard case .success = g.renameDevice(id: entry.id, to: "Kitchen iPad") else { return XCTFail("renamed") }
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: t.paths.directory.path)
        XCTAssertTrue(g.devices.unsaved.0)
        XCTAssertEqual(try t.files.readDevices().device(id: entry.id)?.name, "My iPad")
        t.clock.advance(30)
        await g.tick()
        XCTAssertEqual(try t.files.readDevices().device(id: entry.id)?.name, "Kitchen iPad")
        XCTAssertFalse(g.devices.unsaved.0)
    }

    func testALastSeenTimeDoesntMoveTheGeneration() async throws {
        let (t, g, entry, _, _) = try await startedWithADevice()
        let first = await g.state()
        XCTAssertNil(first.devices.first?.lastSeen)

        g.devices.noteSeen(id: entry.id, at: t.clock.now.addingTimeInterval(1))
        let polled = await g.state()
        XCTAssertEqual(polled.generation, first.generation, "the ETag stays")
        XCTAssertEqual(polled, first, "one generation, one body: the last-seen time waits for the next change")
        g.devices.noteSeen(id: entry.id, at: t.clock.now.addingTimeInterval(2))
        let again = await g.state()
        XCTAssertEqual(again.generation, first.generation)

        // Something else changes: the generation moves, and the state carries the latest last-seen time with it.
        guard case .success = g.renameDevice(id: entry.id, to: "Kitchen iPad") else { return XCTFail("renamed") }
        let changed = await g.state()
        XCTAssertEqual(changed.generation, first.generation + 1)
        XCTAssertEqual(changed.devices.first?.name, "Kitchen iPad")
        XCTAssertEqual(changed.devices.first?.lastSeen, t.clock.now.addingTimeInterval(2).wholeSeconds)
    }
}
