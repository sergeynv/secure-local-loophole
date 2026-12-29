// The pure parts on their own (the gate's pieces, the rewriter, the registry), and the caps through the pipeline.
// Adapted from smgw's Tests/SMGProxyTests/UnitTests.swift: no path blocklist and no source filter, and the gate's
// device reasons as SLL has them.

import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOHTTP1
@testable import SLLProxy
import XCTest

final class UnitTests: XCTestCase {
    let certs = Certificates.shared

    // MARK: Fingerprints

    func testFingerprintHex() throws {
        let fp = certs.iPad.fingerprint
        XCTAssertEqual(fp.hex.count, 64)
        XCTAssertEqual(CertificateFingerprint(hex: fp.hex), fp)
        let colons = stride(from: 0, to: 64, by: 2).map { i -> String in
            let s = fp.hex.index(fp.hex.startIndex, offsetBy: i)
            return String(fp.hex[s..<fp.hex.index(s, offsetBy: 2)]).uppercased()
        }.joined(separator: ":")
        XCTAssertEqual(CertificateFingerprint(hex: colons), fp)
        XCTAssertNil(CertificateFingerprint(hex: "abc"))
        XCTAssertNil(CertificateFingerprint(hex: String(repeating: "g", count: 64)))
        XCTAssertEqual(fp.short.count, 16)
    }

    // MARK: Each service's last upstream connect

    func testUpstreamOutcomesKeepTheNewestPerService() {
        let o = UpstreamOutcomes()
        let t = Date(timeIntervalSince1970: 1_798_099_200)
        XCTAssertNil(o.outcome(of: "notes"), "absent before any attempt")
        o.record(service: "notes", port: 4280, connected: true, at: t)
        XCTAssertEqual(o.outcome(of: "notes"), UpstreamOutcome(connected: true, port: 4280, at: t))
        o.record(service: "notes", port: 4280, connected: false, at: t.addingTimeInterval(2))
        XCTAssertEqual(o.outcome(of: "notes"), UpstreamOutcome(connected: false, port: 4280, at: t.addingTimeInterval(2)), "newest wins")
        // Two loops finishing out of order: the older attempt, noted last, doesn't win.
        o.record(service: "notes", port: 4280, connected: true, at: t.addingTimeInterval(1))
        XCTAssertEqual(o.outcome(of: "notes")?.connected, false)
        o.record(service: "notes", port: 4280, connected: true, at: t.addingTimeInterval(2))
        XCTAssertEqual(o.outcome(of: "notes")?.connected, true, "at the same time, the one noted last")
        // Per service; forgotten when it's removed.
        o.record(service: "build-logs", port: 4290, connected: false, at: t)
        XCTAssertEqual(o.outcome(of: "build-logs")?.connected, false)
        XCTAssertEqual(o.outcome(of: "notes")?.connected, true)
        o.forget("notes")
        XCTAssertNil(o.outcome(of: "notes"))
        XCTAssertNotNil(o.outcome(of: "build-logs"))
    }

    // MARK: The device, per request

    func testTheGatesDeviceReasons() {
        let head = HTTPRequestHead(version: .http1_1, method: .GET, uri: "/", headers: ["Host": "192.168.1.20:4280"])
        let device = DeviceIdentity(id: "dev-ipad", name: "My iPad")
        func decision(_ authorization: DeviceAuthorization?, mode: ClientCertificateMode = .required) -> GateDecision {
            RequestGate.evaluate(head, GateContext(
                isTLS: true, mode: mode, service: Harness.service(), enforceFetchMetadata: mode == .required,
                plainHTTP: .redirectToHTTPS, localIP: "192.168.1.20", authorization: authorization))
        }
        let admitted = GateDecision.admit(
            Admission(authority: "192.168.1.20:4280", origin: "https://192.168.1.20:4280", isWebSocket: false))
        XCTAssertEqual(decision(.authorized(device)), admitted)
        XCTAssertEqual(decision(.expired(device)), .refuse(.forbidden, reason: "device expired"))
        XCTAssertEqual(decision(.unknown), .refuse(.forbidden, reason: "device not enrolled"))
        XCTAssertEqual(decision(nil), .refuse(.forbidden, reason: "no client certificate"))
        // The setup port leaves the device to its responder.
        XCTAssertEqual(decision(.unknown, mode: .optional), admitted)
        XCTAssertEqual(decision(nil, mode: .optional), admitted)
    }

    // MARK: Request targets

    func testCheckedPath() {
        XCTAssertEqual(RequestTarget.checkedPath("/a/b?c=%2e%2e"), "/a/b", "the query isn't the path")
        XCTAssertEqual(RequestTarget.checkedPath("/a%20b"), "/a b")
        XCTAssertEqual(RequestTarget.checkedPath("/"), "/")
        for bad in ["", "*", "a/b", "//host/x", "http://x/", "/a/./b", "/a/../b", "/..", "/%2e%2E/x", "/a/.%2e",
                    "/%", "/%4", "/%zz", "/a\\b", "/a%5Cb", "/a%00", "/a%0d%0a", "/a#frag", "/%ff"] {
            XCTAssertNil(RequestTarget.checkedPath(bad), bad)
        }
    }

    // MARK: Host

    func testHostValidation() {
        func check(_ hosts: [String], tls: Bool = true, port: Int = 4280) -> String? {
            HostHeader.validated(
                HTTPHeaders(hosts.map { ("Host", $0) }), localIP: "192.168.1.20", port: port, isTLS: tls)
        }
        XCTAssertEqual(check(["192.168.1.20:4280"]), "192.168.1.20:4280")
        XCTAssertEqual(check(["192.168.1.20:8443"], port: 8443), "192.168.1.20:8443")
        XCTAssertNil(check(["192.168.1.20"]), "no port: 443, where SLL never listens")
        XCTAssertNil(check(["192.168.1.20:443"]))
        XCTAssertNil(check(["192.168.1.21:4280"]))
        XCTAssertNil(check(["mbp.local:4280"]), "no host names")
        XCTAssertNil(check(["localhost:4280"]))
        XCTAssertNil(check(["192.168.1.20:4280", "192.168.1.20:4280"]))
        XCTAssertNil(check([]))
        XCTAssertNil(check(["192.168.1.20:04280"]))
        XCTAssertNil(check(["192.168.1.20:4280x"]))
        XCTAssertNil(check(["user@192.168.1.20:4280"]))
        XCTAssertNil(check(["[::1]:4280"]))
        XCTAssertNil(HostHeader.validated(["Host": "192.168.1.20:4280"], localIP: nil, port: 4280, isTLS: true))
    }

    // MARK: Fetch Metadata

    func testFetchMetadataRules() {
        let origin = "https://192.168.1.20:4280"
        func refusal(_ method: HTTPMethod, _ headers: [(String, String)]) -> String? {
            FetchMetadata.refusal(HTTPRequestHead(version: .http1_1, method: method, uri: "/",
                                                  headers: HTTPHeaders(headers)), origin: origin)
        }
        XCTAssertNil(refusal(.GET, []), "not a browser")
        XCTAssertNil(refusal(.HEAD, [("Sec-Fetch-Site", "cross-site"), ("Sec-Fetch-Mode", "navigate")]))
        XCTAssertNotNil(refusal(.GET, [("Sec-Fetch-Site", "cross-site"), ("Sec-Fetch-Mode", "navigate"),
                                       ("Sec-Fetch-Dest", "embed")]))
        XCTAssertNotNil(refusal(.PUT, [("Sec-Fetch-Site", "same-site")]))
        XCTAssertNotNil(refusal(.GET, [("Origin", origin), ("Origin", origin)]), "repeated Origin")
        XCTAssertNil(refusal(.POST, [("Sec-Fetch-Site", "same-origin"), ("Origin", "HTTPS://192.168.1.20:4280")]))
        XCTAssertNotNil(refusal(.POST, [("Origin", "https://192.168.1.20")]), "the port is part of the origin")
    }

    // MARK: The rewriter

    func testUpstreamHeadersForAWebSocket() {
        let head = HTTPRequestHead(version: .http1_1, method: .GET, uri: "/ws", headers: [
            "Host": "192.168.1.20:4280", "Connection": "keep-alive, Upgrade", "Upgrade": "websocket",
            "Sec-WebSocket-Key": "k", "Origin": "https://192.168.1.20:4280",
        ])
        let admission = Admission(authority: "192.168.1.20:4280", origin: "https://192.168.1.20:4280", isWebSocket: true)
        let out = HeaderRewriter.upstreamRequest(head, upstreamPort: 4281, admission: admission, clientIP: "192.168.1.30")
        XCTAssertEqual(out.headers["connection"], ["Upgrade"])
        XCTAssertEqual(out.headers["upgrade"], ["websocket"])
        XCTAssertEqual(out.headers["host"], ["localhost:4281"])
        XCTAssertEqual(out.headers["origin"], ["http://localhost:4281"])
        XCTAssertEqual(out.headers["sec-websocket-key"], ["k"])
        XCTAssertEqual(out.version, .http1_1)
    }

    /// The rewriter alone: `Sec-Fetch-Site: none` only for a GET or HEAD top-level navigation, whatever the gate does
    /// with the rest (a same-site fetch never gets this far through the engine).
    func testOnlyATopLevelNavigationGoesUpAsNone() {
        let admission = Admission(authority: "192.168.1.20:4280", origin: "https://192.168.1.20:4280", isWebSocket: false)
        func site(_ method: HTTPMethod, _ headers: [(String, String)]) -> [String] {
            let head = HTTPRequestHead(version: .http1_1, method: method, uri: "/", headers: HTTPHeaders(
                [("Host", "192.168.1.20:4280")] + headers))
            return HeaderRewriter.upstreamRequest(head, upstreamPort: 4280, admission: admission, clientIP: nil)
                .headers["sec-fetch-site"]
        }
        let document = [("Sec-Fetch-Mode", "navigate"), ("Sec-Fetch-Dest", "document")]
        XCTAssertEqual(site(.GET, [("Sec-Fetch-Site", "same-site")] + document), ["none"])
        XCTAssertEqual(site(.HEAD, [("Sec-Fetch-Site", "cross-site")] + document), ["none"])
        XCTAssertEqual(site(.GET, document), ["none"], "a navigation as a bookmark makes it")
        XCTAssertEqual(site(.GET, [("Sec-Fetch-Site", "same-site"), ("Sec-Fetch-Mode", "cors"), ("Sec-Fetch-Dest", "empty")]),
                       ["same-site"], "a same-site fetch")
        XCTAssertEqual(site(.GET, [("Sec-Fetch-Site", "same-site"), ("Sec-Fetch-Mode", "no-cors"), ("Sec-Fetch-Dest", "image")]),
                       ["same-site"], "a same-site subresource")
        XCTAssertEqual(site(.GET, [("Sec-Fetch-Site", "same-site"), ("Sec-Fetch-Mode", "navigate"), ("Sec-Fetch-Dest", "iframe")]),
                       ["same-site"], "a navigation into a frame")
        XCTAssertEqual(site(.POST, [("Sec-Fetch-Site", "same-site")] + document), ["same-site"], "a POST")
        XCTAssertEqual(site(.PUT, [("Sec-Fetch-Site", "same-origin")] + document), ["same-origin"])
        XCTAssertEqual(site(.GET, []), [], "nothing added to a request that isn't a browser's")

        let ws = Admission(authority: admission.authority, origin: admission.origin, isWebSocket: true)
        let upgrade = HTTPRequestHead(version: .http1_1, method: .GET, uri: "/ws", headers: HTTPHeaders(
            [("Sec-Fetch-Site", "same-origin")] + document))
        XCTAssertEqual(HeaderRewriter.upstreamRequest(upgrade, upstreamPort: 4280, admission: ws, clientIP: nil)
            .headers["sec-fetch-site"], ["same-origin"], "never on a WebSocket upgrade")
    }

    func testTheRefererRebase() {
        let origin = "https://192.168.1.20:4280"
        let to = "http://localhost:4280"
        XCTAssertEqual(HeaderRewriter.rebase(referer: "https://192.168.1.20:4280/a?b#c", from: origin, to: to),
                       "http://localhost:4280/a?b")
        XCTAssertEqual(HeaderRewriter.rebase(referer: "https://192.168.1.20:4280", from: origin, to: to),
                       "http://localhost:4280/")
        XCTAssertNil(HeaderRewriter.rebase(referer: "https://192.168.1.20:42801/", from: origin, to: to))
        XCTAssertNil(HeaderRewriter.rebase(referer: "https://192.168.1.20:8443/", from: origin, to: to))
        XCTAssertNil(HeaderRewriter.rebase(referer: "https://evil.example/", from: origin, to: to))
    }

    func testResponseFramingHeaders() {
        let head = HTTPResponseHead(version: .http1_0, status: .ok, headers: [
            "Transfer-Encoding": "chunked", "Content-Length": "10", "Location": "/x", "Proxy-Authenticate": "Basic",
        ])
        let out = HeaderRewriter.clientResponse(head, upstreamPort: 4280, origin: "https://h:4280", closeAfter: true)
        XCTAssertNil(out.headers.first(name: "content-length"), "both: Transfer-Encoding wins, the length goes")
        XCTAssertNil(out.headers.first(name: "transfer-encoding"), "NIO's encoder frames")
        XCTAssertNil(out.headers.first(name: "proxy-authenticate"))
        XCTAssertEqual(out.headers["connection"], ["close"])
        XCTAssertEqual(out.headers["location"], ["/x"])
        XCTAssertEqual(out.version, .http1_1)
    }

    // MARK: The caps

    func testTheCapsOnConnections() throws {
        var limits = ConnectionLimits()
        limits.maxUnauthenticatedPerSource = 2
        limits.maxConnectionsPerDevice = 1
        limits.maxConnections = 3
        limits.reservedForDevices = 0  // the reserve's own test is below
        let registry = ConnectionRegistry(limits: limits)
        let a = try Harness(registry: registry)
        let b = try Harness(registry: registry)
        let c = try Harness(registry: registry)
        XCTAssertTrue(a.server.isActive)
        XCTAssertTrue(b.server.isActive)
        XCTAssertFalse(c.server.isActive, "a third unauthenticated connection from one source")
        XCTAssertEqual(c.log.events(.connectionRefused).first?.reason, ConnectionRegistry.Refusal.tooManyFromSource.rawValue)

        try a.connectTLS(as: certs.iPad)
        XCTAssertTrue(a.handshakeCompleted)
        try b.connectTLS(as: certs.iPad)
        XCTAssertFalse(b.server.isActive, "a second connection for one device, over its cap")
        XCTAssertEqual(b.log.events(.connectionRefused).first?.reason, ConnectionRegistry.Refusal.tooManyForDevice.rawValue)
        XCTAssertEqual(registry.count, 1)

        let d = try Harness(registry: registry, remote: try SocketAddress(ipAddress: "192.168.11.1", port: 1))
        let e = try Harness(registry: registry, remote: try SocketAddress(ipAddress: "192.168.11.2", port: 1))
        let f = try Harness(registry: registry, remote: try SocketAddress(ipAddress: "192.168.11.3", port: 1))
        XCTAssertTrue(d.server.isActive)
        XCTAssertTrue(e.server.isActive)
        XCTAssertFalse(f.server.isActive, "three in all")
        XCTAssertEqual(f.log.events(.connectionRefused).first?.reason, ConnectionRegistry.Refusal.tooManyConnections.rawValue)
    }

    /// Unfinished handshakes from many addresses fill only the part of the cap that isn't kept for devices: an address
    /// that has presented an enrolled certificate still gets in, for an hour after its last device connection.
    func testUnfinishedHandshakesCantTakeTheConnectionsKeptForDevices() throws {
        let clock = NIOLockedValueBox(Date(timeIntervalSince1970: 1_798_099_200))
        var limits = ConnectionLimits()
        limits.maxConnections = 6
        limits.reservedForDevices = 2
        let registry = ConnectionRegistry(limits: limits, now: { clock.withLockedValue { $0 } })
        func from(_ ip: String, mode: ClientCertificateMode = .required) throws -> Harness {
            try Harness(mode: mode, registry: registry, remote: try SocketAddress(ipAddress: ip, port: 50000))
        }
        let iPadAddress = Harness.remoteAddress.ipAddress!

        // The iPad in use: one connection, its handshake done with its enrolled certificate.
        let first = try Harness(registry: registry).connectTLS(as: certs.iPad)
        XCTAssertTrue(first.handshakeCompleted)
        XCTAssertTrue(registry.isDeviceAddress(iPadAddress))
        // A certificate the list doesn't know, on the setup listener, doesn't make its address a device's.
        let setup = try from("192.168.1.31", mode: .optional).connectTLS(as: certs.unenrolled)
        XCTAssertTrue(setup.handshakeCompleted)
        XCTAssertFalse(registry.isDeviceAddress("192.168.1.31"))

        // Someone with many addresses, each holding an unfinished handshake: admitted up to 6 - 2 open in all.
        let held = try (40..<42).map { try from("192.168.1.\($0)") }
        XCTAssertEqual(held.map(\.server.isActive), [true, true])
        XCTAssertEqual(registry.count, 4)
        let late = try from("192.168.1.42")
        XCTAssertFalse(late.server.isActive, "a fifth from an address with no device: the rest is kept for devices")
        XCTAssertEqual(late.log.events(.connectionRefused).last?.reason, ConnectionRegistry.Refusal.tooManyConnections.rawValue)

        // The iPad opens two more, as Safari does: both get in, the second up to the whole cap.
        let second = try Harness(registry: registry).connectTLS(as: certs.iPad)
        let third = try Harness(registry: registry)
        XCTAssertTrue(second.handshakeCompleted)
        XCTAssertTrue(third.server.isActive)
        XCTAssertEqual(registry.count, 6)
        let fourth = try Harness(registry: registry)
        XCTAssertFalse(fourth.server.isActive, "the cap itself still holds")

        // Closed, the iPad's address still counts for an hour after its last device connection.
        for h in [first, second, third, setup] + held {
            h.server.close(promise: nil)
            h.pump()
            h.advance(.seconds(10))
        }
        XCTAssertEqual(registry.count, 0)
        clock.withLockedValue { $0 += 3599 }
        XCTAssertTrue(registry.isDeviceAddress(iPadAddress))
        clock.withLockedValue { $0 += 2 }
        XCTAssertFalse(registry.isDeviceAddress(iPadAddress), "forgotten once its hour is up")
    }

    func testTheRegistryForgetsClosedConnections() throws {
        let registry = ConnectionRegistry()
        let h = try Harness(registry: registry).connectTLS()
        XCTAssertEqual(registry.count(forDevice: "dev-ipad"), 1)
        h.server.close(promise: nil)
        h.pump()
        h.advance(.seconds(10))
        XCTAssertEqual(registry.count, 0)
        XCTAssertEqual(registry.count(forDevice: "dev-ipad"), 0)
    }

    func testCloseAll() throws {
        let registry = ConnectionRegistry()
        let a = try Harness(registry: registry).connectTLS()
        let b = try Harness(registry: registry)
        registry.closeAll()
        a.pump()
        b.pump()
        a.advance(.seconds(10))
        XCTAssertFalse(a.server.isActive)
        XCTAssertFalse(b.server.isActive)
    }
}
