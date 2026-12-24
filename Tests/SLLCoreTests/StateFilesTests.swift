// The state folder: 0700 folders, 0600 files written atomically, strict reads, and a fresh state.

import Darwin
import Foundation
@testable import SLLCore
import XCTest

final class StateFilesTests: XCTestCase {
    var root: URL!
    var store: StateStore!

    override func setUpWithError() throws {
        root = Fixtures.folder()
        store = StateStore(paths: StatePaths(
            directory: root.appendingPathComponent("state", isDirectory: true),
            logDirectory: root.appendingPathComponent("logs", isDirectory: true)))
        try store.ensureFolders()
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: root)
    }

    func mode(_ url: URL) -> Int {
        var st = stat()
        XCTAssertEqual(lstat(url.path, &st), 0, url.path)
        return Int(st.st_mode & 0o777)
    }

    func testFoldersAre0700AndFiles0600() throws {
        for url in [store.paths.directory, store.paths.cas, store.paths.deviceSigning, store.paths.devices] {
            XCTAssertEqual(mode(url), 0o700, url.lastPathComponent)
        }
        try store.writeConfig(Fixtures.config())
        try store.writeDevices(DeviceList(devices: [Fixtures.device("My iPad")]))
        try store.writeAddresses(AddressSightings([.init(address: Fixtures.ip("192.168.1.20"), lastSeen: Fixtures.now)]), ca: 1)
        try store.writeText("-----BEGIN CERTIFICATE-----\n", to: store.paths.caCertificate(1))
        for url in [store.paths.config, store.paths.deviceList, store.paths.addresses(1), store.paths.caCertificate(1)] {
            XCTAssertEqual(mode(url), 0o600, url.lastPathComponent)
        }
        XCTAssertEqual(mode(store.paths.ca(1)), 0o700)
        // A folder made wider by someone is narrowed again.
        chmod(store.paths.devices.path, 0o755)
        try store.ensureFolders()
        XCTAssertEqual(mode(store.paths.devices), 0o700)
    }

    func testWritesAreAtomic() throws {
        try store.writeConfig(Fixtures.config())
        let before = try XCTUnwrap(try StateFiles.read(store.paths.config))
        // A config that isn't valid is never written: the old file stays as it was.
        var bad = Fixtures.config()
        bad.services[0].port = 80
        XCTAssertThrowsError(try store.writeConfig(bad))
        XCTAssertEqual(try StateFiles.read(store.paths.config), before)
        // A write that can't rename leaves no temporary file behind.
        let folder = store.paths.directory.appendingPathComponent("blocked", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        XCTAssertThrowsError(try StateFiles.writeAtomically(Data("x".utf8), to: folder), "a folder in the way")
        let names = try FileManager.default.contentsOfDirectory(atPath: store.paths.directory.path)
        XCTAssertFalse(names.contains { $0.contains(".tmp.") }, "\(names)")
    }

    func testReadsRefuseLinksAndLargeFiles() throws {
        let target = root.appendingPathComponent("elsewhere.json")
        try Data(try StrictJSON.encode(Fixtures.config())).write(to: target)
        try FileManager.default.createSymbolicLink(at: store.paths.config, withDestinationURL: target)
        XCTAssertThrowsError(try store.readConfig()) { XCTAssertEqual($0 as? StateFileError, .notAPlainFile(self.store.paths.config.path)) }
        try FileManager.default.removeItem(at: store.paths.config)
        try Data(count: StateFiles.maxFile + 1).write(to: store.paths.config)
        XCTAssertThrowsError(try store.readConfig()) { XCTAssertEqual($0 as? StateFileError, .tooLarge(self.store.paths.config.path)) }
        // A folder that's a link isn't the state folder.
        let other = root.appendingPathComponent("other", isDirectory: true)
        try FileManager.default.createDirectory(at: other, withIntermediateDirectories: false)
        let link = root.appendingPathComponent("linked", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: other)
        XCTAssertThrowsError(try StateFiles.ensureFolder(link)) { XCTAssertEqual($0 as? StateFileError, .notAFolder(link.path)) }
    }

    func testTheFilesRoundTrip() throws {
        let config = Fixtures.config()
        try store.writeConfig(config)
        XCTAssertEqual(try store.readConfig(), config)
        let devices = DeviceList(devices: [Fixtures.device("My iPad", byte: 1), Fixtures.device("My iPhone", model: "iPhone", byte: 2)])
        try store.writeDevices(devices)
        XCTAssertEqual(try store.readDevices(), devices)
        var seen = AddressSightings()
        seen.note([Fixtures.ip("192.168.2.20"), Fixtures.ip("192.168.1.20")], at: Fixtures.now)
        try store.writeAddresses(seen, ca: 1)
        XCTAssertEqual(try store.readAddresses(ca: 1), seen)
        XCTAssertEqual(try store.readAddresses(ca: 1).addresses.map(\.address.description), ["192.168.1.20", "192.168.2.20"])
        try store.writeText("pem", to: store.paths.serverCertificate(1))
        XCTAssertEqual(try store.readText(store.paths.serverCertificate(1)), "pem")
        try store.removeCA(1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: store.paths.ca(1).path))
        XCTAssertNoThrow(try store.removeCA(1), "removing one that's gone is fine")
        XCTAssertEqual(try store.readConfig(), config, "removing a CA's files touches nothing else")
    }

    func testAnInvalidFileOnDiskIsRefused() throws {
        var c = Fixtures.config()
        c.cas.append(CARecord(number: 2, ranges: [Fixtures.cidr("192.168.0.0/16")]))
        c.nextCANumber = 3
        try StateFiles.writeAtomically(try StrictJSON.encode(c), to: store.paths.config)
        XCTAssertThrowsError(try store.readConfig()) { XCTAssertTrue($0 is ValidationError, "\($0)") }
    }

    func testAFreshStateIsValidAndHoldsNothing() throws {
        XCTAssertNil(try store.readConfig(), "no config before the first write")
        XCTAssertEqual(try store.readDevices(), DeviceList())
        XCTAssertTrue(try store.readDevices().devices.isEmpty)
        XCTAssertTrue(try store.readAddresses(ca: 1).addresses.isEmpty)
        let fresh = Config.fresh(hostLabel: "Example MacBook Pro")
        try store.writeConfig(fresh)
        let read = try XCTUnwrap(try store.readConfig())
        XCTAssertTrue(read.rules.isEmpty)
        XCTAssertTrue(read.cas.isEmpty)
        XCTAssertTrue(read.services.isEmpty)
        XCTAssertTrue(read.exposurePlan(interfaces: [Fixtures.en0, Fixtures.en8]).bindings.isEmpty)
    }

    func testThePaths() {
        let paths = store.paths
        XCTAssertEqual(paths.caCertificate(2).path, paths.directory.path + "/cas/2/ca.pem")
        XCTAssertEqual(paths.serverKey(2).lastPathComponent, "server.key.pem")
        XCTAssertEqual(paths.issuerCertificate.path, paths.directory.path + "/device-signing/issuer.pem")
        let id = DeviceID.random()
        XCTAssertEqual(paths.deviceCertificate(id).path, paths.directory.path + "/devices/\(id).pem")
        XCTAssertEqual(paths.log.lastPathComponent, "loophole.log")
        XCTAssertTrue(try StatePaths.forCurrentUser().directory.path.hasSuffix("Library/Application Support/secure-local-loophole"))
    }

    func testAddressSightings() {
        var s = AddressSightings()
        let a = Fixtures.ip("192.168.1.20"), b = Fixtures.ip("192.168.2.20")
        XCTAssertTrue(s.note([a, b], at: Fixtures.now))
        XCTAssertFalse(s.note([a], at: Fixtures.now), "nothing new")
        XCTAssertTrue(s.note([a], at: Fixtures.now.addingTimeInterval(3600)))
        XCTAssertEqual(s.seen(since: Fixtures.now.addingTimeInterval(60)), [a])
        s.forget(before: Fixtures.now.addingTimeInterval(60))
        XCTAssertEqual(s.addresses.map(\.address), [a])
        XCTAssertEqual(AddressSightings([.init(address: a, lastSeen: Fixtures.now), .init(address: a, lastSeen: Fixtures.now.addingTimeInterval(5))])
            .lastSeen(a), Fixtures.now.addingTimeInterval(5), "one entry per address, the latest")
    }
}
