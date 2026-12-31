// The device list in memory and on disk (docs/DESIGN.md 7, 12): a device's last-seen time is written to devices.json
// at most once a minute, with the minute's save, while a real change is written at once and retried every 30 s; a
// last-seen time moves the state's generation once a minute at most, so the page knows which devices are in use without
// fetching the state at every poll; and a removal closes the device's connections before it's saved, and survives a reload until it is.

import Crypto
import Foundation
import NIOCore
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

    func testALastSeenTimeMovesTheGenerationOnceAMinute() async throws {
        let (t, g, entry, _, _) = try await startedWithADevice()
        let t0 = t.clock.now
        let first = await g.state()
        XCTAssertNil(first.devices.first?.lastSeen)

        // Seen for the first time: the page has to know.
        g.devices.noteSeen(id: entry.id, at: t0.addingTimeInterval(1))
        let seen = await g.state()
        XCTAssertEqual(seen.generation, first.generation + 1, "never seen, then seen")
        XCTAssertEqual(seen.devices.first?.lastSeen, t0.addingTimeInterval(1).wholeSeconds)

        // In use all the time: nothing until a minute after the time the page has.
        g.devices.noteSeen(id: entry.id, at: t0.addingTimeInterval(2))
        let polled = await g.state()
        XCTAssertEqual(polled.generation, seen.generation, "the ETag stays")
        XCTAssertEqual(polled, seen, "one generation, one body: the last-seen time waits")
        g.devices.noteSeen(id: entry.id, at: t0.addingTimeInterval(59))
        let again = await g.state()
        XCTAssertEqual(again, seen)
        g.devices.noteSeen(id: entry.id, at: t0.addingTimeInterval(62))
        let minute = await g.state()
        XCTAssertEqual(minute.generation, seen.generation + 1, "a minute on")
        XCTAssertEqual(minute.devices.first?.lastSeen, t0.addingTimeInterval(62).wholeSeconds)

        // Something else changes: the generation moves, and the state carries the latest last-seen time with it.
        g.devices.noteSeen(id: entry.id, at: t0.addingTimeInterval(63))
        guard case .success = g.renameDevice(id: entry.id, to: "Kitchen iPad") else { return XCTFail("renamed") }
        let changed = await g.state()
        XCTAssertEqual(changed.generation, minute.generation + 1)
        XCTAssertEqual(changed.devices.first?.name, "Kitchen iPad")
        XCTAssertEqual(changed.devices.first?.lastSeen, t0.addingTimeInterval(63).wholeSeconds)
    }
}

/// Revocation (docs/DESIGN.md 7): memory first, then the device's connections closed, then devices.json; and a reload
/// never brings back a removal devices.json doesn't have yet.
final class RevocationOrderTests: XCTestCase {
    func connect(_ g: Gateway, _ certificate: Certificate, _ key: P256.Signing.PrivateKey) throws -> DeviceConnection {
        let wifi = Net.wifi()
        let listener = try XCTUnwrap(g.directory.listener(for: binding(.service("notes"), wifi, port: 4280, ca: 1)))
        return try DeviceConnection(
            listener: listener, local: try SocketAddress(ipAddress: "10.20.30.15", port: 4280), certificate: certificate, key: key)
    }

    /// devices.json can't be written while `body` runs: the state folder is read-only.
    func withSavesFailing(_ t: TestDaemon, _ body: () async throws -> Void) async rethrows {
        try? FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: t.paths.directory.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: t.paths.directory.path) }
        try await body()
    }

    func testTheConnectionsCloseBeforeTheSaveEvenWhenTheSaveFails() async throws {
        let (t, g, entry, certificate, key) = try await startedWithADevice()
        let device = try connect(g, certificate, key)
        XCTAssertTrue(device.server.isActive)

        try await withSavesFailing(t) {
            guard case .success = g.removeDevice(id: entry.id) else { return XCTFail("removed") }
        }
        device.pump()
        XCTAssertFalse(device.server.isActive, "closed although devices.json couldn't be written")
        XCTAssertEqual(try t.files.readDevices().devices.map(\.id), [entry.id], "the write failed")
        XCTAssertEqual(g.devices.lookup(entry.sha256, at: t.clock.now), .unknown, "refused from now on")
        // The order, as the log has it: the connections were closed, then the write was tried.
        let lines = t.log.recent
        let removed = try XCTUnwrap(lines.lastIndex { $0.contains("device \(entry.id.rawValue) (My iPad) removed") })
        let failed = try XCTUnwrap(lines.lastIndex { $0.contains("devices.json can't be written") })
        XCTAssertTrue(lines[removed].contains("1 connection closed"), lines[removed])
        XCTAssertLessThan(removed, failed, "closed first, saved after")
    }

    func testAReloadDoesntBringBackAnUnsavedRemoval() async throws {
        let (t, g, entry, certificate, key) = try await startedWithADevice()
        await g.tick()
        try await withSavesFailing(t) {
            guard case .success = g.removeDevice(id: entry.id) else { return XCTFail("removed") }
        }
        XCTAssertTrue(g.devices.unsaved.0)
        XCTAssertEqual(try t.files.readDevices().devices.map(\.id), [entry.id], "still in devices.json")

        // SIGHUP: devices.json is read again, and still lists the device; the list in memory stays in force.
        await g.reload("SIGHUP")
        let health = await g.health
        XCTAssertEqual(health, .ready)
        XCTAssertEqual(g.devices.lookup(entry.sha256, at: t.clock.now), .unknown, "not brought back")
        let device = try connect(g, certificate, key)
        XCTAssertFalse(device.server.isActive, "refused at the handshake")
        XCTAssertTrue(t.lines("stays in force").count == 1)

        // The 30 s retry writes it; a reload afterwards reads the file as usual.
        t.clock.advance(30)
        await g.tick()
        XCTAssertFalse(g.devices.unsaved.0)
        XCTAssertTrue(try t.files.readDevices().devices.isEmpty)
        await g.reload("SIGHUP")
        XCTAssertEqual(g.devices.lookup(entry.sha256, at: t.clock.now), .unknown)
        XCTAssertTrue(t.lines("stays in force").count == 1, "replaced this time")
    }

    func testAReadDoesntReplaceAListThatChangedSince() throws {
        let t = try TestDaemon()
        let store = DeviceStore(files: t.files)
        let iPad = DeviceEntry(
            id: DeviceID.random(), name: "My iPad", model: "iPad", sha256: SHA256Fingerprint(of: [1]), serial: "01",
            enrolled: t.clock.now, notAfter: t.clock.now.addingTimeInterval(86400))
        var onDisk = DeviceList()
        try onDisk.add(iPad)
        XCTAssertTrue(store.replace(with: onDisk, readAt: store.changes), "the first read")

        // A removal, written, while the file was being read again: the stale read doesn't undo it.
        let readAt = store.changes
        _ = store.remove(id: iPad.id)
        try t.files.ensureFolders()
        try store.save()
        XCTAssertFalse(store.replace(with: onDisk, readAt: readAt))
        XCTAssertNil(store.device(id: iPad.id))
        // A last-seen time meanwhile isn't a change: a fresh read replaces.
        let fresh = store.changes
        store.noteSeen(id: iPad.id, at: t.clock.now)
        XCTAssertTrue(store.replace(with: try t.files.readDevices(), readAt: fresh))
    }
}
