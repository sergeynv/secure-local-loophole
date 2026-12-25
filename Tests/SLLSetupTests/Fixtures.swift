// Shared fixtures: a sample Mac with Wi-Fi and Ethernet under one CA, and a third address under a second CA; a clock;
// a recorder. Sample names and private addresses only.

import Foundation
import SLLCore
@testable import SLLSetup
import Synchronization
import XCTest

enum F {
    static func ip(_ s: String) -> IPv4Address { try! IPv4Address(s) }
    static func cidr(_ s: String) -> IPv4CIDR { try! IPv4CIDR(s) }

    static let start = Date(timeIntervalSince1970: 1_798_013_400)  // a fixed sample time
    static let wifi = ip("10.20.30.15")
    static let ethernet = ip("10.20.40.15")
    static let lab = ip("10.20.60.9")
    static let ipad = ip("10.20.30.40")

    static let ca1 = EnrollRequest.CA(
        number: 1, name: "Example MacBook Pro, SLL CA 1", ranges: [cidr("10.20.30.0/23"), cidr("10.20.40.0/23")],
        sha256: SHA256Fingerprint(of: Data("CA 1".utf8)))
    static let ca2 = EnrollRequest.CA(
        number: 2, name: "Example MacBook Pro, SLL CA 2", ranges: [cidr("10.20.60.0/23")],
        sha256: SHA256Fingerprint(of: Data("CA 2".utf8)))

    static let choices = [
        EnrollRequest.Choice(address: wifi, label: "Office Wi-Fi (en0 · Wi-Fi)", ca: ca1),
        EnrollRequest.Choice(address: ethernet, label: "office-ethernet (en8 · USB 10/100/1000 LAN)", ca: ca1),
        EnrollRequest.Choice(address: lab, label: "Lab Wi-Fi (en0 · Wi-Fi)", ca: ca2),
    ]

    static func request(address: IPv4Address = wifi, expiresIn: Int = 600, choices: [EnrollRequest.Choice] = choices)
        -> EnrollRequest
    {
        EnrollRequest(hostLabel: "Example MacBook Pro", address: address, expiresIn: expiresIn, choices: choices)
    }

    static func line(_ value: some Encodable) -> String {
        String(decoding: try! SetupWire.encodeLine(value), as: UTF8.self)
    }
}

/// A clock the tests move by hand.
final class TestClock: Sendable {
    private let time = Mutex<Date>(F.start)
    var now: Date { time.withLock { $0 } }
    func advance(_ seconds: TimeInterval) { time.withLock { $0.addTimeInterval(seconds) } }
}

final class Recorder<T: Sendable>: Sendable {
    private let items = Mutex<[T]>([])
    func add(_ t: T) { items.withLock { $0.append(t) } }
    var all: [T] { items.withLock { $0 } }
}

/// Waits up to `seconds` for `condition`.
func eventually(_ seconds: TimeInterval = 5, _ condition: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(seconds)
    while !condition() {
        if Date() >= deadline { return false }
        usleep(20_000)
    }
    return true
}

func XCTAssertSetupError<T>(
    _ expression: @autoclosure () throws -> T, _ code: SetupAppError.Code, _ contains: String? = nil,
    file: StaticString = #filePath, line: UInt = #line
) {
    XCTAssertThrowsError(try expression(), file: file, line: line) { error in
        guard let e = error as? SetupAppError else { return XCTFail("\(error)", file: file, line: line) }
        XCTAssertEqual(e.code, code, e.message, file: file, line: line)
        if let contains { XCTAssertTrue(e.message.contains(contains), "\(e.message)", file: file, line: line) }
    }
}
