// Streams and upgrades: SSE through the engine, and the WebSocket relay after a 101 (docs/DESIGN.md 5, 10). Adapted from
// smgw's Tests/SMGProxyTests/StreamingTests.swift: removals instead of revocations, and the WebSocket switch.

import NIOCore
import NIOEmbedded
import NIOHTTP1
@testable import SLLProxy
import XCTest

final class StreamingTests: XCTestCase {
    let certs = Certificates.shared

    // MARK: SSE

    func testServerSentEventsStreamThroughAsTheyCome() throws {
        let h = try Harness().connectTLS()
        h.send(h.get("/api/stream", headers: ["Accept: text/event-stream"]))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n")
        let head = h.receivedText()
        XCTAssertTrue(head.hasPrefix("HTTP/1.1 200 OK"), head)
        XCTAssertTrue(head.lowercased().contains("transfer-encoding: chunked"), "re-framed, so keep-alive survives")
        for i in 1...3 {
            h.upstreamSends("data: tick \(i)\n\n")
            XCTAssertTrue(h.receivedText().contains("data: tick \(i)\n\n"), "event \(i) arrives before the next")
        }
        // An hour of quiet: no idle timeout on a stream.
        h.advance(.seconds(3600))
        XCTAssertTrue(h.server.isActive)
        XCTAssertTrue(h.upstream()?.isActive ?? false)
        h.upstreamSends("data: still here\n\n")
        XCTAssertTrue(h.receivedText().contains("still here"))
    }

    func testTheClientLeavingAStreamClosesTheUpstream() throws {
        let h = try Harness().connectTLS()
        h.send(h.get("/api/stream"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n")
        h.server.close(promise: nil)
        h.pump()
        h.advance(.seconds(10))
        XCTAssertFalse(h.server.isActive)
        XCTAssertFalse(h.upstream()?.isActive ?? true)
        XCTAssertEqual(h.log.events(.request).first?.status, 200)
    }

    func testUpstreamReadsPauseWhileTheClientCantTakeMore() throws {
        let h = try Harness().connectTLS()
        h.send(h.get("/api/stream"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
        let upstream = try XCTUnwrap(h.upstream())
        let reads = ReadCounter()
        try upstream.pipeline.syncOperations.addHandler(reads, position: .first)

        h.server.isWritable = false
        h.server.pipeline.fireChannelWritabilityChanged()
        upstream.read()
        XCTAssertEqual(reads.count, 0, "held while the client isn't writable")
        h.server.isWritable = true
        h.server.pipeline.fireChannelWritabilityChanged()
        XCTAssertEqual(reads.count, 1, "released when it is again")
    }

    func testClientReadsPauseWhileTheUpstreamCantTakeMore() throws {
        let h = try Harness().connectTLS()
        h.send("POST /upload HTTP/1.1\r\nHost: 192.168.1.20:4280\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n")
        let upstream = try XCTUnwrap(h.upstream())
        let reads = ReadCounter()
        try h.server.pipeline.syncOperations.addHandler(reads, position: .first)

        upstream.isWritable = false
        upstream.pipeline.fireChannelWritabilityChanged()
        h.server.read()
        XCTAssertEqual(reads.count, 0, "held while the upstream isn't writable")
        upstream.isWritable = true
        upstream.pipeline.fireChannelWritabilityChanged()
        XCTAssertEqual(reads.count, 1)
    }

    func testTheGatewayKeepsReadingWhileAResponseStreams() throws {
        // NIO's HTTPServerPipelineHandler swallows reads while a response is in flight; the departure watcher, below
        // it, keeps one outstanding, so a device that leaves mid-stream is noticed at once.
        let h = try Harness().connectTLS()
        let reads = ReadCounter()
        try h.server.pipeline.syncOperations.addHandler(reads, position: .first)
        h.send(h.get("/api/stream"))
        let before = reads.count
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n")
        XCTAssertGreaterThan(reads.count, before, "a read is outstanding during the stream")
        h.server.pipeline.read()  // what autoRead does after each read: swallowed by the pipeline handler
        let during = reads.count
        h.upstreamSends("data: 2\n\n")
        XCTAssertEqual(reads.count, during, "no read pile-up from the upstream's events")
    }

    func testAClientPilingDataBehindAStreamIsClosed() throws {
        let h = try Harness().connectTLS()
        h.send(h.get("/api/stream"))
        h.upstreamSends("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
        h.send(h.get("/next"))  // one pipelined request is fine: it waits its turn
        XCTAssertTrue(h.server.isActive)
        h.send(String(repeating: "x", count: 70 * 1024))
        h.advance(.seconds(10))
        XCTAssertFalse(h.server.isActive)
        XCTAssertFalse(h.upstream()?.isActive ?? true)
    }

    // MARK: WebSocket

    private func webSocketHarness(allowed: Bool = true) throws -> Harness {
        try Harness(service: Harness.service { $0.websocket = allowed }).connectTLS()
    }

    private func upgradeRequest(origin: String = "https://192.168.1.20:4280") -> String {
        """
        GET /ws HTTP/1.1\r
        Host: 192.168.1.20:4280\r
        Connection: Upgrade\r
        Upgrade: websocket\r
        Origin: \(origin)\r
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r
        Sec-WebSocket-Version: 13\r
        Sec-WebSocket-Protocol: chat\r
        \r

        """
    }

    func testAWebSocketUpgradeBecomesARawRelay() throws {
        let h = try webSocketHarness()
        h.send(upgradeRequest())
        let request = try XCTUnwrap(TestRequest(h.upstreamReceived()))
        XCTAssertEqual(request.header("connection"), "Upgrade")
        XCTAssertEqual(request.header("upgrade"), "websocket")
        XCTAssertEqual(request.header("sec-websocket-key"), "dGhlIHNhbXBsZSBub25jZQ==")
        XCTAssertEqual(request.header("sec-websocket-protocol"), "chat")
        XCTAssertEqual(request.header("origin"), "http://localhost:4280")

        // The upstream accepts and, in the same segment, already sends a frame.
        h.upstreamSends("""
            HTTP/1.1 101 Switching Protocols\r
            Upgrade: websocket\r
            Connection: Upgrade\r
            Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r
            Sec-WebSocket-Protocol: chat\r
            \r
            \u{81}\u{05}hello
            """)
        let switched = h.receivedText()
        XCTAssertTrue(switched.hasPrefix("HTTP/1.1 101 Switching Protocols\r\n"), switched)
        let response = try XCTUnwrap(TestResponse.parseAll(switched).first)
        XCTAssertEqual(response.header("upgrade"), "websocket")
        XCTAssertEqual(response.header("connection"), "Upgrade")
        XCTAssertEqual(response.header("sec-websocket-accept"), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        XCTAssertTrue(switched.hasSuffix("\u{81}\u{05}hello"), "the frame sent with the 101 isn't lost")

        // HTTP is out of both pipelines: arbitrary bytes now pass both ways, unparsed.
        XCTAssertNil(try? h.server.pipeline.syncOperations.handler(type: GatewayHandler.self))
        XCTAssertNil(try? h.server.pipeline.syncOperations.handler(type: HTTPResponseEncoder.self))
        h.send("GET /not-http-any-more HTTP/1.1\r\n\r\n\u{0}\u{1}")
        XCTAssertEqual(h.upstreamReceived(), "GET /not-http-any-more HTTP/1.1\r\n\r\n\u{0}\u{1}")
        XCTAssertEqual(h.connector.channels.count, 1, "not parsed as a request")
        h.upstreamSends("\u{81}\u{03}bye")
        XCTAssertEqual(h.receivedText(), "\u{81}\u{03}bye")

        // No idle timeout on a WebSocket.
        h.advance(.seconds(3600))
        XCTAssertTrue(h.server.isActive)

        // The upstream closes: so does the client side.
        h.upstreamCloses()
        h.advance(.seconds(10))
        XCTAssertFalse(h.server.isActive)
        XCTAssertEqual(h.log.events(.request).first?.status, 101)
    }

    func testTheClientClosingAWebSocketClosesTheUpstream() throws {
        let h = try webSocketHarness()
        h.send(upgradeRequest())
        h.upstreamSends("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        h.server.close(promise: nil)
        h.pump()
        h.advance(.seconds(10))
        XCTAssertFalse(h.upstream()?.isActive ?? true)
    }

    func testARemovalClosesAWebSocket() throws {
        let h = try webSocketHarness()
        h.send(upgradeRequest())
        XCTAssertTrue(h.upstreamReceived().hasPrefix("GET /ws HTTP/1.1"))
        h.upstreamSends("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        h.send("\u{81}\u{02}hi")
        XCTAssertEqual(h.upstreamReceived(), "\u{81}\u{02}hi", "relaying")
        h.authorizer.remove(certs.iPad)
        XCTAssertEqual(h.engine.reauthorizeConnections(), 1)
        h.advance(.seconds(10))
        XCTAssertFalse(h.server.isActive)
        XCTAssertFalse(h.upstream()?.isActive ?? true)
    }

    func testAnExpiryClosesAWebSocket() throws {
        let h = try webSocketHarness()
        h.send(upgradeRequest())
        h.upstreamSends("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        h.authorizer.expire(certs.iPad)
        XCTAssertEqual(h.engine.reauthorizeConnections(), 1)
        h.advance(.seconds(10))
        XCTAssertFalse(h.server.isActive)
        XCTAssertFalse(h.upstream()?.isActive ?? true)
    }

    func testAStalledWebSocketClientIsDropped() throws {
        let h = try webSocketHarness()
        h.send(upgradeRequest())
        h.upstreamSends("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        h.server.isWritable = false
        h.server.pipeline.fireChannelWritabilityChanged()
        h.advance(.seconds(61))
        XCTAssertFalse(h.server.isActive)
        XCTAssertFalse(h.upstream()?.isActive ?? true)
    }

    func testWebSocketsAreOffUnlessTheServiceTurnsThemOn() throws {
        XCTAssertFalse(Harness.service().websocket, "off by default")
        let off = try Harness().connectTLS()
        off.send(upgradeRequest())
        let response = try XCTUnwrap(off.responses().first)
        XCTAssertEqual(response.status, 403)
        XCTAssertEqual(response.header("connection"), "close")
        XCTAssertTrue(off.connector.ports.isEmpty)
        XCTAssertEqual(off.log.events(.request).first?.reason, "WebSocket not allowed for this service")

        let on = try webSocketHarness()
        on.send(upgradeRequest())
        XCTAssertEqual(on.connector.ports, [4280])
        on.upstreamSends("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        XCTAssertEqual(on.responses().first?.status, 101)
    }

    func testAWebSocketMustBeAGetOverTLS() throws {
        let post = try webSocketHarness()
        post.send(upgradeRequest().replacingOccurrences(of: "GET /ws", with: "POST /ws"))
        XCTAssertEqual(post.responses().first?.status, 400)
        XCTAssertTrue(post.connector.ports.isEmpty)

        // The setup port's plain http, with the switch on: still refused, since it isn't TLS.
        let responder = FakeResponder()
        let plain = try Harness(
            service: Harness.service { $0.websocket = true; $0.target = .local(responder) }, mode: .optional,
            plainHTTP: .local(responder)
        ).connectPlain()
        plain.send(upgradeRequest().replacingOccurrences(of: "https://", with: "http://"))
        XCTAssertEqual(plain.responses().first?.status, 403)
        XCTAssertTrue(responder.requests.isEmpty)
    }

    func testAWebSocketFromAnotherOriginIsRefused() throws {
        for origin in ["https://evil.example", "https://192.168.1.20:8443", "https://192.168.1.20", "null"] {
            let h = try webSocketHarness()
            h.send(upgradeRequest(origin: origin))
            XCTAssertEqual(h.responses().first?.status, 403, origin)
            XCTAssertTrue(h.connector.ports.isEmpty, origin)
        }
        let h = try webSocketHarness()
        h.send(upgradeRequest().replacingOccurrences(of: "Origin: https://192.168.1.20:4280\r\n", with: ""))
        XCTAssertEqual(h.responses().first?.status, 403, "no Origin at all")
    }

    func testAnUpstreamThatDeclinesTheUpgradeAnswersNormallyAndTheConnectionCloses() throws {
        let h = try webSocketHarness()
        h.send(upgradeRequest())
        h.upstreamSends("HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n\r\nno!")
        let response = try XCTUnwrap(h.responses().first)
        XCTAssertEqual(response.status, 400)
        XCTAssertEqual(response.body, "no!")
        XCTAssertFalse(h.server.isActive, "after an upgrade request the request parser has stopped: close")
    }

    func testA101ToAPlainRequestIsABadGateway() throws {
        let h = try Harness().connectTLS()
        h.send(h.get("/"))
        h.upstreamSends("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        XCTAssertEqual(h.responses().first?.status, 502)
    }
}

/// Counts read() calls that reach the head of a pipeline.
final class ReadCounter: ChannelOutboundHandler {
    typealias OutboundIn = Any
    var count = 0
    func read(context: ChannelHandlerContext) {
        count += 1
        context.read()
    }
}
