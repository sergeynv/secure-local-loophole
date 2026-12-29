// HTTP through the engine: keep-alive, framing, the refusals, rewriting, the limits and the timeouts
// (docs/DESIGN.md 5, 10). Adapted from smgw's Tests/SMGProxyTests/ProxyTests.swift: no path blocklist, no read-only
// services, no host names, and the rewriting always on.

import Foundation
import NIOCore
import NIOEmbedded
import NIOHTTP1
@testable import SLLProxy
import XCTest

final class ProxyTests: XCTestCase {
    let certs = Certificates.shared

    private func tls(_ service: ServiceOptions? = nil, proxyLimits: ProxyLimits = ProxyLimits(),
                     timeouts: ProxyTimeouts = ProxyTimeouts()) throws -> Harness {
        try Harness(service: service, proxyLimits: proxyLimits, timeouts: timeouts).connectTLS()
    }

    // MARK: Forwarding and rewriting

    func testTheUpstreamGetsRewrittenHeaders() throws {
        let h = try tls()
        h.send("""
            POST /api/x?q=1 HTTP/1.1\r
            Host: 192.168.1.20:4280\r
            Origin: https://192.168.1.20:4280\r
            Referer: https://192.168.1.20:4280/page?a=1#frag\r
            Cookie: session=abc; theme=dark\r
            Connection: keep-alive, X-Secret\r
            X-Secret: drop-me\r
            Keep-Alive: timeout=5\r
            Proxy-Authorization: Basic Zm9v\r
            X-Forwarded-For: 203.0.113.66\r
            X-Forwarded-Host: evil.example\r
            Forwarded: for=203.0.113.66\r
            X-SLL-Device: forged\r
            Sec-Fetch-Site: same-origin\r
            Sec-Fetch-Mode: cors\r
            Content-Type: application/json\r
            Content-Length: 2\r
            \r
            {}
            """)
        let request = try XCTUnwrap(TestRequest(h.upstreamReceived()))
        XCTAssertEqual(request.requestLine, "POST /api/x?q=1 HTTP/1.1")
        XCTAssertEqual(h.connector.ports, [4280])
        XCTAssertEqual(request.header("host"), "localhost:4280")
        XCTAssertEqual(request.header("origin"), "http://localhost:4280")
        XCTAssertEqual(request.header("referer"), "http://localhost:4280/page?a=1")
        XCTAssertEqual(request.header("cookie"), "session=abc; theme=dark", "cookies pass through untouched")
        XCTAssertEqual(request.header("connection"), "close", "one upstream connection per request")
        XCTAssertEqual(request.headers("x-forwarded-for"), ["192.168.1.30"])
        XCTAssertEqual(request.headers("x-forwarded-host"), ["192.168.1.20:4280"])
        XCTAssertEqual(request.headers("x-forwarded-proto"), ["https"])
        for gone in ["x-secret", "keep-alive", "proxy-authorization", "forwarded", "x-sll-device"] {
            XCTAssertNil(request.header(gone), gone)
        }
        XCTAssertEqual(request.header("content-length"), "2")
        XCTAssertEqual(request.body, "{}")
    }

    func testAForeignRefererIsDroppedNotDisguised() throws {
        let h = try tls()
        h.send(h.get("/", headers: [
            "Referer: https://evil.example/x", "Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: navigate",
            "Sec-Fetch-Dest: document",
        ]))
        let request = try XCTUnwrap(TestRequest(h.upstreamReceived()))
        XCTAssertNil(request.header("referer"))
    }

    /// A link from the home page on 8443 is same-site to the browser; the service sees `Sec-Fetch-Site: none`, as from a
    /// bookmark, for every top-level navigation the gate admits. Everything else goes up as it came.
    func testAnAdmittedNavigationReachesTheUpstreamAsABookmarkWould() throws {
        let navigate = ["Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document", "Sec-Fetch-User: ?1"]
        let cases: [(String, [String], String?)] = [
            ("GET", ["Sec-Fetch-Site: same-site"] + navigate, "none"),
            ("GET", ["Sec-Fetch-Site: cross-site"] + navigate, "none"),
            ("GET", ["Sec-Fetch-Site: same-origin"] + navigate, "none"),
            ("HEAD", ["Sec-Fetch-Site: same-site"] + navigate, "none"),
            ("GET", ["Sec-Fetch-Site: same-site", "Sec-Fetch-Site: cross-site"] + navigate, "none"),
            ("GET", ["sec-fetch-site: same-site", "sec-fetch-mode: NAVIGATE", "sec-fetch-dest: Document"], "none"),
            // Untouched: a fetch, a navigation into a frame, a POST navigation (a form), a navigation that names no
            // destination, and a request that isn't a browser's.
            ("GET", ["Sec-Fetch-Site: same-origin", "Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty"], "same-origin"),
            ("GET", ["Sec-Fetch-Site: same-origin", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: iframe"], "same-origin"),
            ("POST", ["Sec-Fetch-Site: same-origin", "Origin: https://192.168.1.20:4280"] + navigate, "same-origin"),
            ("GET", ["Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: navigate"], "same-site"),
            ("GET", [], nil),
        ]
        for (method, headers, expected) in cases {
            let h = try tls()
            let length = method == "POST" ? ["Content-Length: 0"] : []
            h.send("\(method) /page HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n"
                   + (headers + length).map { $0 + "\r\n" }.joined() + "\r\n")
            let request = try XCTUnwrap(TestRequest(h.upstreamReceived()), "\(method) \(headers): should be proxied")
            XCTAssertEqual(request.headers("sec-fetch-site"), expected.map { [$0] } ?? [], "\(method) \(headers)")
            if headers.contains("Sec-Fetch-User: ?1") {
                XCTAssertEqual(request.header("sec-fetch-mode"), "navigate", "the rest of Fetch Metadata goes up as it came")
                XCTAssertEqual(request.header("sec-fetch-user"), "?1")
            }
        }
    }

    func testLocationIsRewrittenAndCookiesPassThrough() throws {
        let h = try tls()
        h.send(h.get("/login"))
        h.upstreamSends(
            "HTTP/1.1 302 Found\r\nLocation: http://localhost:4280/home?x=1\r\nSet-Cookie: s=1; HttpOnly\r\n"
                + "Content-Length: 0\r\n\r\n")
        let response = try XCTUnwrap(h.responses().first)
        XCTAssertEqual(response.status, 302)
        XCTAssertEqual(response.header("location"), "https://192.168.1.20:4280/home?x=1")
        XCTAssertEqual(response.headers("set-cookie"), ["s=1; HttpOnly"], "the upstream's own cookie, untouched")
    }

    func testLocationRewritingVariants() {
        let origin = "https://192.168.1.20:4280"
        let cases: [(String, String)] = [
            ("http://localhost:4280/a", "\(origin)/a"),
            ("http://127.0.0.1:4280", origin),
            ("HTTP://LOCALHOST:4280?q", "\(origin)?q"),
            ("http://[::1]:4280/#x", "\(origin)/#x"),
            ("//localhost:4280/p", "\(origin)/p"),
            ("http://localhost:42800/a", "http://localhost:42800/a"),
            ("http://localhost:9999/a", "http://localhost:9999/a"),
            ("/relative", "/relative"),
            ("https://example.com/", "https://example.com/"),
        ]
        for (given, expected) in cases {
            XCTAssertEqual(HeaderRewriter.rewriteLocation(given, upstreamPort: 4280, origin: origin), expected, given)
        }
    }

    func testTheResponseLosesHopByHopHeadersAndGainsNothing() throws {
        let h = try tls()
        h.send(h.get("/"))
        h.upstreamSends(
            "HTTP/1.1 200 OK\r\nConnection: close, X-Internal\r\nX-Internal: 1\r\nKeep-Alive: timeout=1\r\n"
                + "Content-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello")
        let response = try XCTUnwrap(h.responses().first)
        XCTAssertEqual(response.body, "hello")
        XCTAssertNil(response.header("x-internal"))
        XCTAssertNil(response.header("keep-alive"))
        XCTAssertNil(response.header("connection"), "the client connection stays open: the upstream's close is its own")
        XCTAssertNil(response.header("set-cookie"))
        XCTAssertEqual(Set(response.headers.map { $0.0.lowercased() }), ["content-type", "content-length"])
        XCTAssertTrue(h.server.isActive)
    }

    // MARK: Keep-alive and pipelining

    func testKeepAliveServesSeveralRequestsEachOnItsOwnUpstreamConnection() throws {
        let h = try tls()
        for i in 0..<3 {
            h.send(h.get("/r\(i)"))
            XCTAssertTrue(h.upstreamReceived(i).hasPrefix("GET /r\(i) HTTP/1.1"))
            h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n\(i)", i)
            XCTAssertEqual(h.responses().first?.body, "\(i)")
            XCTAssertFalse(h.upstream(i)?.isActive ?? true, "upstream connection \(i) closed after its response")
        }
        XCTAssertTrue(h.server.isActive)
        XCTAssertEqual(h.connector.channels.count, 3)
        XCTAssertEqual(h.log.events(.request).map(\.status), [200, 200, 200])
    }

    func testPipelinedRequestsAreServedInOrder() throws {
        let h = try tls()
        h.send(h.get("/one") + h.get("/two"))
        XCTAssertEqual(h.connector.channels.count, 1, "the second waits for the first to finish")
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none", 0)
        XCTAssertTrue(h.upstreamReceived(1).hasPrefix("GET /two "))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo", 1)
        XCTAssertEqual(h.responses().map(\.body), ["one", "two"])
    }

    func testConnectionCloseFromTheClientIsHonoured() throws {
        let h = try tls()
        h.send(h.get("/", headers: ["Connection: close"]))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        XCTAssertEqual(h.responses().first?.header("connection"), "close")
        XCTAssertFalse(h.server.isActive)
    }

    func testTheLastAllowedRequestOnAConnectionClosesIt() throws {
        var limits = ProxyLimits()
        limits.maxRequestsPerConnection = 2
        let h = try tls(proxyLimits: limits)
        h.send(h.get("/1"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0)
        XCTAssertNil(h.responses().first?.header("connection"))
        h.send(h.get("/2"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 1)
        XCTAssertEqual(h.responses().first?.header("connection"), "close")
        XCTAssertFalse(h.server.isActive)
    }

    // MARK: Framing

    func testAChunkedRequestBodyIsForwardedChunked() throws {
        let h = try tls()
        h.send("POST /up HTTP/1.1\r\nHost: 192.168.1.20:4280\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")
        let text = h.upstreamReceived()
        let request = try XCTUnwrap(TestRequest(text))
        XCTAssertEqual(request.header("transfer-encoding"), "chunked")
        XCTAssertNil(request.header("content-length"))
        XCTAssertTrue(request.body.hasPrefix("3\r\nabc\r\n2\r\nde\r\n0\r\n"), request.body)
    }

    func testAPostWithoutABodySaysContentLength0() throws {
        let h = try tls()
        h.send("POST /x HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n\r\n")
        XCTAssertEqual(TestRequest(h.upstreamReceived())?.header("content-length"), "0")
    }

    func testAChunkedResponseStaysChunked() throws {
        let h = try tls()
        h.send(h.get("/"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n5\r\npedia\r\n0\r\n\r\n")
        let response = try XCTUnwrap(h.responses().first)
        XCTAssertTrue(response.chunked)
        XCTAssertEqual(response.body, "wikipedia")
        XCTAssertTrue(h.server.isActive)
    }

    func testACloseDelimitedResponseIsReframedAsChunkedAndTheClientStaysConnected() throws {
        let h = try tls()
        h.send(h.get("/"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npart one, ")
        h.upstreamSends("part two")
        h.upstreamCloses()
        let response = try XCTUnwrap(h.responses().first)
        XCTAssertTrue(response.chunked)
        XCTAssertEqual(response.body, "part one, part two")
        XCTAssertTrue(h.server.isActive, "keep-alive survives the upstream's close")
        h.send(h.get("/again"))
        XCTAssertEqual(h.connector.channels.count, 2)
    }

    func testHeadResponsesHaveNoBody() throws {
        let h = try tls()
        h.send("HEAD /file HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n\r\n")
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n")
        XCTAssertTrue(h.upstreamReceived().hasPrefix("HEAD /file "))
        let text = h.receivedText()
        XCTAssertTrue(text.hasPrefix("HTTP/1.1 200 OK"), text)
        XCTAssertTrue(text.lowercased().contains("content-length: 1234"), text)
        XCTAssertTrue(text.hasSuffix("\r\n\r\n"), "no body follows the head")
        XCTAssertTrue(h.server.isActive)
        h.send(h.get("/next"))
        XCTAssertEqual(h.connector.channels.count, 2, "the connection is still in step")
    }

    func test204And304HaveNoBody() throws {
        let h = try tls()
        h.send(h.get("/a"))
        h.upstreamSends("HTTP/1.1 204 No Content\r\n\r\n", 0)
        h.send(h.get("/b", headers: ["If-None-Match: \"x\""]))
        h.upstreamSends("HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\n\r\n", 1)
        let responses = h.responses()
        XCTAssertEqual(responses.map(\.status), [204, 304])
        XCTAssertEqual(responses.map(\.body), ["", ""])
        XCTAssertTrue(h.server.isActive)
    }

    func test100ContinueIsPassedThrough() throws {
        let h = try tls()
        h.send("PUT /f HTTP/1.1\r\nHost: 192.168.1.20:4280\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n")
        XCTAssertEqual(TestRequest(h.upstreamReceived())?.header("expect"), "100-continue")
        h.upstreamSends("HTTP/1.1 100 Continue\r\n\r\n")
        XCTAssertTrue(h.receivedText().hasPrefix("HTTP/1.1 100 Continue"))
        h.send("abc")
        XCTAssertEqual(h.upstreamReceived(), "abc")
        h.upstreamSends("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
        XCTAssertEqual(h.responses().first?.status, 201)
    }

    // MARK: Refusals

    private func refused(_ request: String, _ status: Int, service: ServiceOptions? = nil,
                         file: StaticString = #filePath, line: UInt = #line) throws {
        let h = try tls(service)
        h.send(request)
        let response = try XCTUnwrap(h.responses().first, file: file, line: line)
        XCTAssertEqual(response.status, status, request, file: file, line: line)
        XCTAssertEqual(response.header("connection"), "close", file: file, line: line)
        XCTAssertNil(response.header("set-cookie"), file: file, line: line)
        XCTAssertEqual(response.header("cache-control"), "no-store", file: file, line: line)
        XCTAssertTrue(h.connector.ports.isEmpty, "nothing reached the upstream", file: file, line: line)
        XCTAssertFalse(h.server.isActive, file: file, line: line)
    }

    func testAbsoluteFormAndConnectAreRefused() throws {
        try refused("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", 400)
        try refused("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 400)
        try refused("OPTIONS * HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n\r\n", 400)
        try refused("GET //evil.example/x HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n\r\n", 400)
    }

    func testDotSegmentsAndBadEscapesAreRefused() throws {
        try refused("GET /a/../admin/keys HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n\r\n", 400)
        try refused("GET /a/%2e%2e/admin/keys HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n\r\n", 400)
        try refused("GET /a%zz HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n\r\n", 400)
        try refused("GET /a%5capi HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n\r\n", 400)
        try refused("GET /a%00 HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n\r\n", 400)
    }

    func testEveryOriginFormPathAndMethodGoesThrough() throws {
        // No path blocklist and no read-only services: the service decides.
        for request in ["GET /admin/keys HTTP/1.1", "DELETE /admin/%6beys HTTP/1.1", "PUT /x//y HTTP/1.1"] {
            let h = try tls()
            h.send("\(request)\r\nHost: 192.168.1.20:4280\r\nContent-Length: 0\r\n\r\n")
            XCTAssertEqual(h.connector.ports, [4280], request)
        }
    }

    func testAForeignHostGets421() throws {
        try refused(h(get: "/", host: "evil.example:4280"), 421)
        try refused(h(get: "/", host: "192.168.1.20:4281"), 421)
        try refused(h(get: "/", host: "192.168.1.20"), 421)
        try refused("GET / HTTP/1.1\r\n\r\n", 421)
        try refused("GET / HTTP/1.1\r\nHost: 192.168.1.20:4280\r\nHost: 192.168.1.20:4280\r\n\r\n", 421)
        // No host names: the certificates name addresses only.
        try refused(h(get: "/", host: "Example-MacBook-Pro.local:4280"), 421)
        try refused(h(get: "/", host: "localhost:4280"), 421)
        // Another of the Mac's addresses, even one the same certificate names: not this connection's.
        try refused(h(get: "/", host: "192.168.2.20:4280"), 421)
        let own = try tls()
        own.send(own.get("/", host: "192.168.1.20:4280"))
        XCTAssertEqual(own.connector.ports.count, 1)
    }

    private func h(get path: String, host: String) -> String {
        "GET \(path) HTTP/1.1\r\nHost: \(host)\r\n\r\n"
    }

    func testUnsupportedTransferCodingsAndUpgradesAreRefused() throws {
        try refused("GET / HTTP/1.1\r\nHost: 192.168.1.20:4280\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n", 400)
    }

    // MARK: Fetch Metadata

    func testTheFetchMetadataMatrix() throws {
        let origin = "https://192.168.1.20:4280"
        let cases: [(String, [String], Int?)] = [
            ("GET", ["Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document"], nil),
            ("GET", ["Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document"], nil),
            ("GET", ["Sec-Fetch-Site: none", "Sec-Fetch-Mode: navigate"], nil),
            ("GET", ["Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: iframe"], 403),
            ("GET", ["Sec-Fetch-Site: same-origin", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: iframe"], nil),
            ("GET", ["Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: cors"], 403),
            ("GET", ["Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: cors", "Origin: https://192.168.1.20:8443"], 403),
            ("GET", ["Sec-Fetch-Site: same-origin", "Sec-Fetch-Mode: cors", "Origin: \(origin)"], nil),
            ("GET", ["Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: no-cors", "Sec-Fetch-Dest: image"], 403),
            ("POST", ["Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: navigate"], 403),
            ("POST", ["Sec-Fetch-Site: same-origin", "Origin: \(origin)"], nil),
            ("POST", ["Sec-Fetch-Site: same-origin", "Origin: https://evil.example"], 403),
            ("POST", ["Origin: https://evil.example"], 403),
            ("POST", ["Origin: null"], 403),
            // `Origin` is the scheme, the address and the port, exactly: no form without the port.
            ("POST", ["Origin: https://192.168.1.20"], 403),
            ("POST", ["Origin: http://192.168.1.20:4280"], 403),
            ("POST", ["Origin: https://192.168.2.20:4280"], 403),
            ("POST", [], nil),
        ]
        for (method, headers, expected) in cases {
            let h = try tls()
            let length = method == "POST" ? ["Content-Length: 0"] : []
            h.send("\(method) /api/x HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n"
                   + (headers + length).map { $0 + "\r\n" }.joined() + "\r\n")
            if let expected {
                XCTAssertEqual(h.responses().first?.status, expected, "\(method) \(headers)")
                XCTAssertTrue(h.connector.ports.isEmpty, "\(method) \(headers)")
            } else {
                XCTAssertEqual(h.connector.ports.count, 1, "\(method) \(headers): should be proxied")
            }
        }
    }

    // MARK: Limits

    func testHeadersOverTheLimitGet431() throws {
        let h = try tls()
        h.send(h.get("/", headers: ["X-Big: " + String(repeating: "a", count: 70 * 1024)]))
        XCTAssertEqual(h.responses().first?.status, 431)
        XCTAssertFalse(h.server.isActive)
    }

    func testTooManyHeadersGet431() throws {
        let h = try tls()
        h.send(h.get("/", headers: (0..<120).map { "X-H\($0): 1" }))
        XCTAssertEqual(h.responses().first?.status, 431)
    }

    func testAMalformedRequestGets400() throws {
        let h = try tls()
        h.send("GET / HTTP/1.1\r\nHost 192.168.1.20:4280\r\n\r\n")
        XCTAssertEqual(h.responses().first?.status, 400)
        XCTAssertFalse(h.server.isActive)
    }

    func testABodyOverTheLimitGets413() throws {
        let small = Harness.service { $0.maxBodyBytes = 10 }
        try refused("POST /x HTTP/1.1\r\nHost: 192.168.1.20:4280\r\nContent-Length: 11\r\n\r\n01234567890", 413,
                    service: small)
        // A chunked body has no length up front: refused once it passes the limit.
        let h = try tls(small)
        h.send("POST /x HTTP/1.1\r\nHost: 192.168.1.20:4280\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n012345\r\n")
        XCTAssertNil(h.responses().first, "within the limit so far")
        h.send("6\r\n678901\r\n")
        XCTAssertEqual(h.responses().first?.status, 413)
        XCTAssertFalse(h.server.isActive)
        XCTAssertFalse(h.upstream()?.isActive ?? true)
    }

    // MARK: Upstream failures and timeouts

    func testAnUnreachableUpstreamGets502() throws {
        let h = try Harness()
        h.connector.behaviour = .refuse
        try h.connectTLS()
        h.send(h.get("/"))
        XCTAssertEqual(h.responses().first?.status, 502)
        XCTAssertEqual(h.log.events(.upstreamError).count, 1)
    }

    // MARK: Each service's last connect (the admin page's backend record)

    func testNoOutcomeBeforeTheFirstConnect() throws {
        let h = try tls()
        XCTAssertNil(h.engine.upstreams.outcome(of: "notes"), "no request yet: nothing tried, nothing noted")
        h.send("GET / HTTP/1.1\r\nHost: evil.example:4280\r\n\r\n")
        XCTAssertEqual(h.responses().first?.status, 421)
        XCTAssertNil(h.engine.upstreams.outcome(of: "notes"), "refused at the gate: no connect, nothing noted")
    }

    func testAConnectThatSucceedsIsNotedOK() throws {
        let before = Date()
        let h = try tls()
        h.send(h.get("/"))
        let o = try XCTUnwrap(h.engine.upstreams.outcome(of: "notes"))
        XCTAssertEqual([o.connected ? 1 : 0, o.port], [1, 4280])
        XCTAssertTrue(o.at >= before && o.at <= Date(), "noted by the engine's clock as it ended")
        // Only the connect counts: what the app answers, an error page included, doesn't change it.
        h.upstreamSends("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
        XCTAssertEqual(h.responses().first?.status, 500)
        XCTAssertEqual(h.engine.upstreams.outcome(of: "notes")?.connected, true)
    }

    func testAConnectThatsRefusedIsNotedFailedAndTheNewestWins() throws {
        let h = try Harness()
        h.connector.behaviour = .refuse
        try h.connectTLS()
        h.send(h.get("/"))
        XCTAssertEqual(h.responses().first?.status, 502)
        let failed = try XCTUnwrap(h.engine.upstreams.outcome(of: "notes"))
        XCTAssertEqual([failed.connected ? 1 : 0, failed.port], [0, 4280])

        // The app is back: the next request's connect replaces it.
        h.connector.behaviour = .connect
        let again = try Harness(sharing: h).connectTLS()
        again.send(again.get("/"))
        let ok = try XCTUnwrap(h.engine.upstreams.outcome(of: "notes"))
        XCTAssertTrue(ok.connected)
        XCTAssertGreaterThanOrEqual(ok.at, failed.at)
    }

    func testAConnectThatTimesOutIsNotedFailedEvenWithTheClientGone() throws {
        let h = try Harness()
        h.connector.behaviour = .hang
        try h.connectTLS()
        h.send(h.get("/"))
        XCTAssertNil(h.engine.upstreams.outcome(of: "notes"), "still connecting")
        h.client.close(promise: nil)
        h.server.close(promise: nil)
        h.pump()
        h.connector.hanging[0].fail(ChannelError.connectTimeout(.seconds(5)))
        h.loop.run()
        XCTAssertEqual(h.engine.upstreams.outcome(of: "notes")?.connected, false, "nobody answered in time: noted all the same")
    }

        func testAnUpstreamThatClosesWithoutAnsweringGets502() throws {
        let h = try tls()
        h.send(h.get("/"))
        h.upstreamCloses()
        XCTAssertEqual(h.responses().first?.status, 502)
    }

    func testAnUpstreamThatBreaksOffMidResponseClosesTheClient() throws {
        let h = try tls()
        h.send(h.get("/"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
        h.upstreamCloses()
        XCTAssertFalse(h.server.isActive, "the response can't be completed: the client must see it cut")
    }

    func testASlowUpstreamGets504AfterTheResponseTimeout() throws {
        let h = try tls(Harness.service { $0.responseTimeout = .seconds(60) })
        h.send(h.get("/slow"))
        h.advance(.seconds(59))
        XCTAssertNil(h.responses().first)
        h.advance(.seconds(1))
        XCTAssertEqual(h.responses().first?.status, 504)
        XCTAssertFalse(h.upstream()?.isActive ?? true)
    }

    func testAClientThatStopsReadingIsDroppedAfterTheWriteStall() throws {
        let h = try tls()
        h.send(h.get("/big"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nsome")
        h.server.isWritable = false
        h.server.pipeline.fireChannelWritabilityChanged()
        h.advance(.seconds(59))
        XCTAssertTrue(h.server.isActive)
        h.advance(.seconds(1))
        XCTAssertFalse(h.server.isActive)
        XCTAssertFalse(h.upstream()?.isActive ?? true)
        XCTAssertTrue(h.log.events(.connectionClosed).contains { $0.reason?.contains("write stall") == true })
    }

    func testAClientThatCatchesUpIsntDropped() throws {
        let h = try tls()
        h.send(h.get("/big"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
        h.server.isWritable = false
        h.server.pipeline.fireChannelWritabilityChanged()
        h.advance(.seconds(30))
        h.server.isWritable = true
        h.server.pipeline.fireChannelWritabilityChanged()
        h.advance(.seconds(60))
        XCTAssertTrue(h.server.isActive)
        h.upstreamSends("done")
        XCTAssertEqual(h.responses().first?.body, "done")
    }

    func testClientReadsWaitForTheUpstreamConnection() throws {
        let h = try Harness()
        h.connector.behaviour = .hang
        try h.connectTLS()
        h.send("POST /x HTTP/1.1\r\nHost: 192.168.1.20:4280\r\nContent-Length: 4\r\n\r\nbody")
        XCTAssertEqual(h.connector.hanging.count, 1)
        // The connect never completes; when the client goes away the exchange is dropped cleanly.
        h.client.close(promise: nil)
        h.server.close(promise: nil)
        h.pump()
        let late = EmbeddedChannel(loop: h.loop)
        h.connector.hanging[0].succeed(late)
        h.loop.run()
        XCTAssertFalse(late.isActive, "a connection that arrives after the client left is closed at once")
    }

    func testAClientHalfCloseStillGetsItsResponse() throws {
        let h = try tls()
        h.send(h.get("/"))
        // What NIOSSL would fire on the device's close_notify with half-closure allowed (it isn't, in production: see
        // SLLNet's NIOListenerFactory), delivered just below the engine's handler: it must still answer, then close.
        try h.server.pipeline.syncOperations.context(handlerType: HTTPServerPipelineHandler.self)
            .fireUserInboundEventTriggered(ChannelEvent.inputClosed)
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        let response = try XCTUnwrap(h.responses().first)
        XCTAssertEqual(response.body, "ok")
        XCTAssertEqual(response.header("connection"), "close")
        XCTAssertFalse(h.server.isActive)
    }

    // MARK: Local answers

    func testLocalAnswersCarryNoCookieAndNoFramingFromTheResponder() throws {
        let responder = FakeResponder()
        responder.answer = { _ in
            LocalResponse(status: .ok, headers: [
                "Content-Type": "text/html", "Set-Cookie": "x=1", "Content-Length": "999", "Connection": "upgrade",
            ], body: ByteBuffer(string: "home"))
        }
        let h = try tls(Harness.service { $0.name = "home"; $0.target = .local(responder) })
        h.send(h.get("/"))
        let response = try XCTUnwrap(h.responses().first)
        XCTAssertEqual(response.body, "home")
        XCTAssertNil(response.header("set-cookie"))
        XCTAssertEqual(response.header("content-length"), "4")
        XCTAssertNil(response.header("connection"))
        XCTAssertEqual(response.header("cache-control"), "no-store")
        XCTAssertEqual(responder.requests.first?.origin, "https://192.168.1.20:4280")
        XCTAssertEqual(responder.requests.first?.device?.id, "dev-ipad")
        XCTAssertTrue(h.server.isActive)
        h.send(h.get("/again"))
        XCTAssertEqual(responder.requests.count, 2)
    }

    func testALocalRequestBodyIsCollectedWithinItsLimit() throws {
        let responder = FakeResponder()
        var limits = ProxyLimits()
        limits.maxLocalBodyBytes = 8
        let h = try tls(Harness.service { $0.target = .local(responder) }, proxyLimits: limits)
        h.send("POST /enroll/redeem HTTP/1.1\r\nHost: 192.168.1.20:4280\r\nContent-Length: 7\r\n\r\n{\"a\":1}")
        XCTAssertEqual(responder.requests.first.map { String(buffer: $0.body) }, "{\"a\":1}")
        let big = try tls(Harness.service { $0.target = .local(FakeResponder()) }, proxyLimits: limits)
        big.send("POST /x HTTP/1.1\r\nHost: 192.168.1.20:4280\r\nContent-Length: 9\r\n\r\n123456789")
        XCTAssertEqual(big.responses().first?.status, 413)
    }

    // MARK: Plain http

    func testPlainHTTPRedirectsToHTTPS() throws {
        let h = try Harness().connectPlain()
        h.send(h.get("/page?q=1"))
        let response = try XCTUnwrap(h.responses().first)
        XCTAssertEqual(response.status, 301)
        XCTAssertEqual(response.header("location"), "https://192.168.1.20:4280/page?q=1")
        XCTAssertFalse(h.server.isActive)
        XCTAssertTrue(h.connector.ports.isEmpty)
    }

    func testThePlainRedirectIgnoresAForeignHost() throws {
        let h = try Harness().connectPlain()
        h.send(h.get("/", host: "evil.example:4280"))
        XCTAssertEqual(h.responses().first?.header("location"), "https://192.168.1.20:4280/")
    }

    func testPlainHTTPIsNeverProxiedEvenWithACertificateLikeRequest() throws {
        let h = try Harness().connectPlain()
        h.send("GET http://127.0.0.1:4280/ HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n\r\n")
        XCTAssertEqual(h.responses().first?.status, 400)
        XCTAssertTrue(h.connector.ports.isEmpty)
    }

    func testPlainHTTPOnTheSetupPortGoesToItsResponder() throws {
        let responder = FakeResponder()
        let h = try Harness(
            service: Harness.service { $0.target = .local(FakeResponder()) }, mode: .optional,
            plainHTTP: .local(responder)
        ).connectPlain()
        h.send(h.get("/setup/"))
        XCTAssertEqual(h.responses().first?.status, 200)
        XCTAssertEqual(responder.requests.first?.isTLS, false)
        XCTAssertEqual(responder.requests.first?.origin, "http://192.168.1.20:4280")
    }

    func testPlainHTTPCanBeRefused() throws {
        let h = try Harness(plainHTTP: .refuse).connectPlain()
        h.send(h.get("/"))
        XCTAssertFalse(h.server.isActive)
        XCTAssertEqual(h.receivedText(), "")
    }

    func testASlowPlainRequestHeadGets408() throws {
        let h = try Harness().connectPlain()
        h.send("GET / HTTP/1.1\r\nHost: 192.168")
        h.advance(.seconds(14))
        XCTAssertTrue(h.server.isActive)
        h.advance(.seconds(1))
        XCTAssertTrue(h.receivedText().hasPrefix("HTTP/1.1 408 Request Timeout"))
        XCTAssertFalse(h.server.isActive)
    }

    // MARK: Pipelining behind a closing answer, HTTP/1.0, configuration

    func testAPipelinedRequestBehindARefusalDoesntCutTheRefusalShort() throws {
        let h = try tls()
        h.send(h.get("/x", headers: ["Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: cors"]) + h.get("/next"))
        let responses = h.responses()
        XCTAssertEqual(responses.map(\.status), [403])
        XCTAssertTrue(responses.first?.body.contains("isn't allowed") ?? false, "the whole page arrived")
        XCTAssertTrue(h.connector.ports.isEmpty)
        XCTAssertFalse(h.server.isActive)
    }

    func testAPipelinedRequestBehindAConnectionCloseIsDropped() throws {
        let h = try tls()
        h.send(h.get("/a", headers: ["Connection: close"]) + h.get("/b"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
        XCTAssertEqual(h.responses().map(\.body), ["a"])
        XCTAssertEqual(h.connector.channels.count, 1)
        XCTAssertFalse(h.server.isActive)
    }

    func testAnHTTP10ClientIsAnsweredIn10AndNotKeptAlive() throws {
        let h = try tls()
        h.send("GET / HTTP/1.0\r\nHost: 192.168.1.20:4280\r\nConnection: keep-alive\r\n\r\n")
        XCTAssertTrue(h.upstreamReceived().hasPrefix("GET / HTTP/1.1\r\n"), "upstream requests are always 1.1")
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nno length")
        h.upstreamCloses()
        let text = h.receivedText()
        XCTAssertTrue(text.hasPrefix("HTTP/1.0 200 OK\r\n"), text)
        XCTAssertFalse(text.lowercased().contains("transfer-encoding"), "1.0 can't read chunked framing")
        XCTAssertTrue(text.hasSuffix("\r\n\r\nno length"), text)
        XCTAssertFalse(h.server.isActive, "close-delimited: the close ends the body")
    }

    func testConfigurationsThatWouldWeakenTheEngineAreRefused() throws {
        let engine = GatewayEngine(authorizer: FakeAuthorizer())
        let tls = certs.tlsIdentity
        XCTAssertThrowsError(try engine.listener(ListenerConfiguration(
            service: Harness.service(), clientCertificates: .required, plainHTTP: .local(FakeResponder()), tls: tls))
        ) { XCTAssertEqual($0 as? GatewayListener.ConfigurationError, .plainHTTPServedOnARequiredPort) }
        XCTAssertThrowsError(try engine.listener(ListenerConfiguration(
            service: Harness.service { $0.target = .upstream(port: 70000) }, clientCertificates: .required,
            plainHTTP: .redirectToHTTPS, tls: tls))
        ) { XCTAssertEqual($0 as? GatewayListener.ConfigurationError, .invalidPort(70000)) }
        XCTAssertNoThrow(try engine.listener(ListenerConfiguration(
            service: Harness.service { $0.target = .local(FakeResponder()) }, clientCertificates: .optional,
            plainHTTP: .local(FakeResponder()), tls: tls)))
    }

    // MARK: The log

    func testTheLogHoldsNoQueryHeaderOrBody() throws {
        let h = try tls()
        h.send("POST /api/login?token=SECRET-QUERY HTTP/1.1\r\nHost: 192.168.1.20:4280\r\n"
               + "Authorization: Bearer SECRET-HEADER\r\nCookie: s=SECRET-COOKIE\r\nContent-Length: 11\r\n\r\nSECRET-BODY")
        h.upstreamSends("HTTP/1.1 200 OK\r\nSet-Cookie: t=SECRET-SETCOOKIE\r\nContent-Length: 13\r\n\r\nSECRET-ANSWER")
        h.send(h.get("/admin/keys?x=SECRET-2"))
        let other = try tls()
        other.send(other.get("/x", headers: ["Sec-Fetch-Site: SECRET-SITE", "Sec-Fetch-Mode: cors"]))
        XCTAssertEqual(other.responses().first?.status, 403)
        let all = (h.log.lines + other.log.lines).joined(separator: "\n")
        XCTAssertTrue(all.contains("POST /api/login"), all)
        XCTAssertFalse(all.contains("SECRET"), all)
        XCTAssertFalse(all.contains(certs.iPad.fingerprint.hex), "only a short fingerprint, ever")
    }

    func testSafePath() {
        XCTAssertEqual(ProxyLogEvent.safePath("/a/b?c=d#e"), "/a/b")
        XCTAssertEqual(ProxyLogEvent.safePath("/a#b?c"), "/a")
        XCTAssertEqual(ProxyLogEvent.safePath("/é"), "/?")
        XCTAssertEqual(ProxyLogEvent.safePath("/" + String(repeating: "x", count: 300)).count, 201)
    }
}
