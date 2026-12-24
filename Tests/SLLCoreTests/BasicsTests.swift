// Addresses, fingerprints, ids, names and the enrollment code. Ported from smgw's SMGCoreTests/BasicsTests.swift.

import Crypto
import Foundation
@testable import SLLCore
import XCTest

final class BasicsTests: XCTestCase {
    func testIPv4ParsesDottedQuadsOnly() throws {
        XCTAssertEqual(try IPv4Address("192.168.1.20").value, 0xC0A8_0114)
        XCTAssertEqual(try IPv4Address("0.0.0.0").description, "0.0.0.0")
        XCTAssertEqual(try IPv4Address("255.255.255.255").octets, [255, 255, 255, 255])
        for bad in ["", "192.168.1", "192.168.1.20.5", "192.168.1.256", "192.168.01.20", "192.168.1.-1", "192.168.1. 1",
            "192.168.1.20 ", "+192.168.1.20", "١٩٢.168.1.20", "192..1.20", "0xC0.168.1.20", "192.168.1.20/24"]
        {
            XCTAssertThrowsError(try IPv4Address(bad), bad)
        }
    }

    func testIPv4Classes() throws {
        XCTAssertTrue(try IPv4Address("169.254.10.1").isLinkLocal)
        XCTAssertFalse(try IPv4Address("169.253.10.1").isLinkLocal)
        XCTAssertTrue(try IPv4Address("127.0.0.1").isLoopback)
        XCTAssertFalse(try IPv4Address("128.0.0.1").isLoopback)
    }

    func testCIDR() throws {
        let lan = try IPv4CIDR("192.168.0.0/16")
        XCTAssertTrue(lan.contains(try IPv4Address("192.168.1.20")))
        XCTAssertFalse(lan.contains(try IPv4Address("10.0.0.1")))
        XCTAssertTrue(try IPv4CIDR("0.0.0.0/0").contains(try IPv4Address("198.51.100.7")))
        XCTAssertTrue(try IPv4CIDR("192.168.1.20/32").contains(try IPv4Address("192.168.1.20")))
        XCTAssertTrue(lan.contains(try IPv4CIDR("192.168.1.0/24")))
        XCTAssertFalse(try IPv4CIDR("192.168.1.0/24").contains(lan))
        XCTAssertThrowsError(try IPv4CIDR("192.168.1.0/16")) { XCTAssertEqual($0 as? AddressError, .hostBitsSet("192.168.1.0/16")) }
        for bad in ["192.168.0.0", "192.168.0.0/33", "192.168.0.0/-1", "192.168.0.0/016", "192.168.0.0/16/8", "/8"] {
            XCTAssertThrowsError(try IPv4CIDR(bad), bad)
        }
    }

    func testOverlapsAndSlug() throws {
        let a = try IPv4CIDR("10.20.30.0/23")
        XCTAssertTrue(a.overlaps(try IPv4CIDR("10.20.30.0/24")))
        XCTAssertTrue(a.overlaps(try IPv4CIDR("10.20.28.0/22")), "a wider block around it")
        XCTAssertFalse(a.overlaps(try IPv4CIDR("10.20.32.0/23")), "the next one along")
        XCTAssertEqual(a.slug, "10-20-30-0-23")
    }

    func testCIDRFromAnInterfaceMask() throws {
        let subnet = try IPv4CIDR(address: try IPv4Address("192.168.1.20"), mask: try IPv4Address("255.255.255.0"))
        XCTAssertEqual(subnet.description, "192.168.1.0/24")
        XCTAssertThrowsError(try IPv4CIDR(address: try IPv4Address("192.168.1.20"), mask: try IPv4Address("255.0.255.0")))
    }

    func testFingerprint() throws {
        let fp = SHA256Fingerprint(of: Data("abc".utf8))
        XCTAssertEqual(fp.hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        XCTAssertEqual(try SHA256Fingerprint(hex: fp.hex), fp)
        XCTAssertEqual(fp.short, "ba7816bf8f01cfea")
        XCTAssertTrue(fp.grouped.hasPrefix("BA78 16BF 8F01 "))
        XCTAssertEqual(fp.grouped.split(separator: " ").count, 16)
        XCTAssertThrowsError(try SHA256Fingerprint(hex: fp.hex.uppercased()), "one spelling only")
        XCTAssertThrowsError(try SHA256Fingerprint(hex: String(fp.hex.dropLast())))
        XCTAssertThrowsError(try SHA256Fingerprint(bytes: [1, 2, 3]))
    }

    func testDeviceIDs() throws {
        let id = DeviceID.random()
        XCTAssertEqual(id.rawValue.count, 32)
        XCTAssertEqual(try DeviceID(id.rawValue), id)
        XCTAssertNotEqual(DeviceID.random(), DeviceID.random())
        for bad in ["", "../../../etc/passwd", String(repeating: "A", count: 32), String(repeating: "a", count: 31),
            String(repeating: "g", count: 32), String(repeating: "a", count: 31) + "/"]
        {
            XCTAssertThrowsError(try DeviceID(bad), bad)
        }
    }

    func testIdentifiersAndNames() {
        XCTAssertTrue(Identifier.isValid("home-wifi"))
        XCTAssertTrue(Identifier.isValid("4280"))
        for bad in ["", "-x", "Home", "a_b", "a b", String(repeating: "a", count: 33)] {
            XCTAssertFalse(Identifier.isValid(bad), bad)
        }
        XCTAssertTrue(DisplayName.isValid("Notes (beta) — ✓"))
        XCTAssertFalse(DisplayName.isValid(""))
        XCTAssertFalse(DisplayName.isValid("a\nb"))
        XCTAssertFalse(DisplayName.isValid(String(repeating: "x", count: 65)))
    }

    func testCertificateNames() {
        XCTAssertEqual(CertificateName.sanitize("  Example MacBook Pro  "), "Example MacBook Pro")
        XCTAssertEqual(CertificateName.sanitize("Sam's iPad (2)"), "Sams iPad 2")
        XCTAssertEqual(CertificateName.sanitize("iPad\u{0}\n<script>"), "iPadscript")
        XCTAssertEqual(CertificateName.sanitize("Café"), "Caf")
        XCTAssertEqual(CertificateName.sanitize(String(repeating: "x", count: 50)).count, 40)
        XCTAssertEqual(CertificateName.sanitize(String(repeating: "x", count: 39) + " y"), String(repeating: "x", count: 39))
        XCTAssertTrue(CertificateName.isSanitized("Example MacBook Pro"))
        XCTAssertFalse(CertificateName.isSanitized(""))
        XCTAssertFalse(CertificateName.isSanitized(" Example"))
        XCTAssertFalse(CertificateName.isSanitized("Example, MacBook"))
    }

    func testTheEnrollmentCode() throws {
        let code = EnrollmentCode.random()
        XCTAssertEqual(code.base64url.count, 22)
        let parsed = try EnrollmentCode(base64url: code.base64url)
        XCTAssertTrue(parsed.matches(code.sha256))
        XCTAssertFalse(EnrollmentCode.random().matches(code.sha256))
        XCTAssertEqual("\(code)", "EnrollmentCode(redacted)", "never in a log line")
        XCTAssertFalse("\(code)".contains(code.base64url))
        for bad in ["", String(code.base64url.dropLast()), code.base64url + "A", code.base64url.replacingOccurrences(of: code.base64url.prefix(1), with: "+")] {
            XCTAssertThrowsError(try EnrollmentCode(base64url: bad), bad)
        }
        // 22 characters carry 132 bits: the last 4 must be zero, so each code has one spelling.
        var last = Array(code.base64url)
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        let i = alphabet.firstIndex(of: last[21])!
        last[21] = alphabet[i ^ 1]
        XCTAssertThrowsError(try EnrollmentCode(base64url: String(last)), "a second spelling of the same bytes")
    }

    func testDedicatedThreadRunsAndKeepsItsDeadline() async throws {
        let value = try await DedicatedThread.run("a sum") { 2 + 2 }
        XCTAssertEqual(value, 4)
        let started = Date()
        do {
            _ = try await DedicatedThread.run("a stuck call", timeout: 0.2) { Thread.sleep(forTimeInterval: 2); return 0 }
            XCTFail("the deadline should have passed first")
        } catch let e as DeadlinePassed {
            XCTAssertEqual(e.what, "a stuck call")
            XCTAssertLessThan(Date().timeIntervalSince(started), 1.5, "the caller goes on at the deadline")
        }
        let eventual = Eventual<Int>()
        DedicatedThread.start("set it") { eventual.set(7) }
        let seven = await eventual.value()
        XCTAssertEqual(seven, 7)
        XCTAssertFalse(eventual.set(8), "set once")
    }
}
