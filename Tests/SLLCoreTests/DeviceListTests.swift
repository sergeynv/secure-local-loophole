// The device list: lookups, adding and removing, and its file's rules.

import Foundation
@testable import SLLCore
import XCTest

final class DeviceListTests: XCTestCase {
    func testLookups() throws {
        let iPad = Fixtures.device("My iPad", byte: 1)
        let iPhone = Fixtures.device("My iPhone", model: "iPhone", byte: 2)
        var list = DeviceList()
        try list.add(iPad)
        try list.add(iPhone)
        XCTAssertEqual(list.lookup(iPad.sha256, at: Fixtures.now), .allowed(iPad))
        XCTAssertEqual(list.lookup(try SHA256Fingerprint(bytes: [UInt8](repeating: 9, count: 32)), at: Fixtures.now), .unknown)
        let later = Fixtures.now.addingTimeInterval(826 * 86400)
        XCTAssertEqual(list.lookup(iPad.sha256, at: later), .expired(iPad), "825 days, then refused")
        XCTAssertEqual(list.lookup(iPad.sha256, at: iPad.notAfter), .expired(iPad), "not after means not at")
        XCTAssertEqual(list.device(id: iPhone.id), iPhone)
    }

    func testRemovingADeviceMakesItUnknownAtOnce() throws {
        let iPad = Fixtures.device("My iPad")
        var list = DeviceList(devices: [iPad])
        XCTAssertEqual(list.remove(id: iPad.id), iPad)
        XCTAssertEqual(list.lookup(iPad.sha256, at: Fixtures.now), .unknown)
        XCTAssertNil(list.remove(id: iPad.id))
    }

    func testAddingRefusesASecondCopy() throws {
        let iPad = Fixtures.device("My iPad", byte: 1)
        var list = DeviceList(devices: [iPad])
        var sameCertificate = Fixtures.device("Other", byte: 1)
        XCTAssertThrowsError(try list.add(sameCertificate))
        sameCertificate.sha256 = try SHA256Fingerprint(bytes: [UInt8](repeating: 3, count: 32))
        sameCertificate.id = iPad.id
        XCTAssertThrowsError(try list.add(sameCertificate))
        XCTAssertEqual(list.devices.count, 1, "nothing added on a refusal")
        var bad = Fixtures.device("My iPad, again", byte: 4)
        XCTAssertThrowsError(try list.add(bad), "a name a certificate can't carry")
        bad.name = "My iPad 2"
        bad.serial = "ABCD"
        XCTAssertThrowsError(try list.add(bad), "uppercase serial")
    }

    func testRenamingAndLastSeen() throws {
        let iPad = Fixtures.device("My iPad")
        var list = DeviceList(devices: [iPad])
        try list.rename(id: iPad.id, to: "  Desk iPad!  ")
        XCTAssertEqual(list.device(id: iPad.id)?.name, "Desk iPad")
        XCTAssertThrowsError(try list.rename(id: iPad.id, to: "É"))
        XCTAssertThrowsError(try list.rename(id: DeviceID.random(), to: "x"))
        XCTAssertTrue(list.noteSeen(id: iPad.id, at: Fixtures.now.addingTimeInterval(10.7)))
        XCTAssertEqual(list.device(id: iPad.id)?.lastSeen, Fixtures.now.addingTimeInterval(10))
        XCTAssertFalse(list.noteSeen(id: iPad.id, at: Fixtures.now.addingTimeInterval(10.2)), "no change within the second")
        XCTAssertEqual(list.lookup(iPad.sha256, at: Fixtures.now).isAllowed, true, "renaming changes no access")
    }

    func testTheFileRoundTripsAndIsStrict() throws {
        let list = DeviceList(devices: [Fixtures.device("My iPad", byte: 1), Fixtures.device("My iPhone", model: "iPhone", byte: 2)])
        let data = try StrictJSON.encode(list)
        XCTAssertEqual(try StrictJSON.decode(DeviceList.self, from: data, what: "devices.json"), list)
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertTrue(text.contains("\"not_after\" : \"2029-"), text)
        let extra = text.replacingOccurrences(of: "\"model\"", with: "\"revoked\" : true, \"model\"")
        XCTAssertThrowsError(try StrictJSON.decode(DeviceList.self, from: Data(extra.utf8), what: "devices.json")) {
            XCTAssertEqual($0 as? StrictJSONError, .unknownField("devices.json", "devices[0].revoked"))
        }
        var wrong = list
        wrong.format = "smg/device/1"
        XCTAssertEqual(wrong.validationIssues().count, 1)
    }
}

extension DeviceList.Lookup {
    var isAllowed: Bool { if case .allowed = self { return true } else { return false } }
}
