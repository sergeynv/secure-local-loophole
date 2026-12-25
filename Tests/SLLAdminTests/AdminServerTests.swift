// The 9171 server's handler (docs/DESIGN.md 8) on an in-memory channel: exactly one answer per request, closing the
// connection; the peer lookup started at the head, except for the static files; bodies over the limit and heads the
// parser refuses answered once; and every request answered within its bound, even when the daemon never does. No
// socket is opened.

import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOHTTP1
@testable import SLLAdmin
import SLLCore
import XCTest

/// Answers every request with its method and path, or holds it until released.
final class EchoRouter: AdminRouter, @unchecked Sendable {
    let release = Eventual<Void>()
    let hold: Bool
    let peers = NIOLockedValueBox<[String]>([])

    init(hold: Bool = false) { self.hold = hold }

    func handle(_ request: AdminRequest) async -> AdminResponse {
        if hold { await release.value() }
        if request.uri != "/ui/main.js" {
            let p = await request.peer()
            peers.withLockedValue { $0.append(p.command ?? "?") }
        }
        return AdminAPI.error(200, "echo", "\(request.method.rawValue) \(request.uri) \(request.body.count)")
    }

    func needsPeer(_ method: HTTPMethod, _ uri: String) -> Bool { !uri.hasPrefix("/ui/") }
}

final class CountingResolver: LoopbackPeerResolver, @unchecked Sendable {
    let calls = NIOLockedValueBox(0)
    func peer(remote: SocketAddress?, local: SocketAddress?) -> PeerIdentity {
        calls.withLockedValue { $0 += 1 }
        return PeerIdentity(command: "curl", executablePath: "/usr/bin/curl", uid: 501, pid: 42)
    }
}

final class AdminServerTests: XCTestCase {
    func channel(_ router: any AdminRouter, _ resolver: any LoopbackPeerResolver = CountingResolver()) async throws -> NIOAsyncTestingChannel {
        let c = NIOAsyncTestingChannel()
        try await c.pipeline.addHandler(AdminHandler(router: router, resolver: resolver))
        return c
    }

    func send(_ c: NIOAsyncTestingChannel, _ method: HTTPMethod, _ uri: String, body: String = "") async throws {
        var head = HTTPRequestHead(version: .http1_1, method: method, uri: uri)
        head.headers.add(name: "Host", value: "localhost:9171")
        try await c.writeInbound(HTTPServerRequestPart.head(head))
        if !body.isEmpty { try await c.writeInbound(HTTPServerRequestPart.body(ByteBuffer(string: body))) }
        try await c.writeInbound(HTTPServerRequestPart.end(nil))
    }

    /// Every part written, once the response's end has been.
    func response(_ c: NIOAsyncTestingChannel) async throws -> (HTTPResponseHead, String, Int) {
        var head: HTTPResponseHead?
        var body = ""
        var parts = 0
        while true {
            let part = try await c.waitForOutboundWrite(as: HTTPServerResponsePart.self)
            parts += 1
            switch part {
            case .head(let h): head = h
            case .body(.byteBuffer(let b)): body += String(buffer: b)
            case .body: break
            case .end: return (try XCTUnwrap(head), body, parts)
            }
        }
    }

    func testOneAnswerThatClosesTheConnection() async throws {
        let resolver = CountingResolver()
        let router = EchoRouter()
        let c = try await channel(router, resolver)
        try await send(c, .POST, "/api/v1/setup", body: "{}")
        let (head, body, _) = try await response(c)
        XCTAssertEqual(head.status, .ok)
        XCTAssertEqual(head.headers["Connection"], ["close"])
        XCTAssertEqual(head.headers["Content-Length"], [String(body.utf8.count)])
        XCTAssertTrue(body.contains("POST /api/v1/setup 2"))
        try await c.closeFuture.get()
        XCTAssertEqual(resolver.calls.withLockedValue { $0 }, 1)
        XCTAssertEqual(router.peers.withLockedValue { $0 }, ["curl"])
    }

    func testTheStaticFilesNeedNoLookup() async throws {
        let resolver = CountingResolver()
        let c = try await channel(EchoRouter(), resolver)
        try await send(c, .GET, "/ui/main.js")
        _ = try await response(c)
        XCTAssertEqual(resolver.calls.withLockedValue { $0 }, 0)
    }

    func testWhatFollowsTheRequestIsIgnored() async throws {
        let c = try await channel(EchoRouter())
        try await send(c, .GET, "/api/v1/state")
        try? await send(c, .GET, "/api/v1/log")
        let (_, body, _) = try await response(c)
        XCTAssertTrue(body.contains("/api/v1/state"))
        try await c.closeFuture.get()
        let more = try await c.readOutbound(as: HTTPServerResponsePart.self)
        XCTAssertNil(more, "one answer only")
    }

    func testABodyOverTheLimitIsRefusedOnce() async throws {
        let router = EchoRouter()
        let c = try await channel(router)
        try await send(c, .POST, "/api/v1/services", body: String(repeating: "x", count: AdminAPI.maxBody + 10))
        let (head, body, _) = try await response(c)
        XCTAssertEqual(head.status.code, 413)
        XCTAssertTrue(body.contains("too-large"))
        XCTAssertEqual(router.peers.withLockedValue { $0 }, [], "the router was never asked")
    }

    func testAHeadAnswerHasNoBody() async throws {
        let c = try await channel(EchoRouter())
        try await send(c, .HEAD, "/api/v1/state")
        let (head, body, parts) = try await response(c)
        XCTAssertEqual(head.status, .ok)
        XCTAssertEqual(body, "")
        XCTAssertEqual(parts, 2, "a head and an end")
        XCTAssertNotEqual(head.headers["Content-Length"], ["0"], "the length a GET would have")
    }

    func testAMalformedHeadIsAnsweredOnce() async throws {
        let c = try await channel(EchoRouter())
        c.pipeline.fireErrorCaught(HTTPParserError.invalidHeaderToken)
        let (head, body, _) = try await response(c)
        XCTAssertEqual(head.status.code, 400)
        XCTAssertTrue(body.contains("malformed"))
    }

    func testARequestTheDaemonNeverAnswersIsAnsweredWithinItsBound() async throws {
        let router = EchoRouter(hold: true)
        let c = try await channel(router)
        try await send(c, .GET, "/api/v1/state")
        await c.testingEventLoop.advanceTime(by: .seconds(29))
        let early = try await c.readOutbound(as: HTTPServerResponsePart.self)
        XCTAssertNil(early, "not yet")
        await c.testingEventLoop.advanceTime(by: .seconds(2))
        let (head, body, _) = try await response(c)
        XCTAssertEqual(head.status.code, 503)
        XCTAssertTrue(body.contains("didn't answer within 30 s"))
        router.release.set(())
        try await c.closeFuture.get()
    }

    func testAPOSTGetsLongerForTouchID() async throws {
        let router = EchoRouter(hold: true)
        let c = try await channel(router)
        try await send(c, .POST, "/api/v1/setup", body: "{}")
        await c.testingEventLoop.advanceTime(by: .seconds(120))
        let early = try await c.readOutbound(as: HTTPServerResponsePart.self)
        XCTAssertNil(early, "a setup waits on Touch ID")
        await c.testingEventLoop.advanceTime(by: .seconds(31))
        let (head, body, _) = try await response(c)
        XCTAssertEqual(head.status.code, 503)
        XCTAssertTrue(body.contains("150 s"))
        router.release.set(())
    }
}

final class PeerLookupTests: XCTestCase {
    struct Slow: LoopbackPeerResolver {
        func peer(remote: SocketAddress?, local: SocketAddress?) -> PeerIdentity {
            Thread.sleep(forTimeInterval: 2)
            return PeerIdentity(command: "late", uid: 501)
        }
    }

    func testALookupThatDoesntFinishIsAnUnidentifiedPeer() async {
        let lookup = PeerLookup(resolver: Slow(), remote: nil, local: nil, deadline: 0.2)
        lookup.start()
        let p = await lookup.value()
        XCTAssertFalse(p.isProcess(of: 501))
        XCTAssertEqual(p.unresolved, "the lookup didn't finish within 1 s")
    }

    func testTheLookupRunsOnce() async {
        let resolver = CountingResolver()
        let lookup = PeerLookup(resolver: resolver, remote: nil, local: nil)
        lookup.start()
        lookup.start()
        _ = await lookup.value()
        _ = await lookup.value()
        XCTAssertEqual(resolver.calls.withLockedValue { $0 }, 1)
    }

    func testAProcessOfThisUser() {
        XCTAssertTrue(PeerIdentity(command: "Safari", uid: 501).isProcess(of: 501))
        XCTAssertTrue(PeerIdentity(command: nil, executablePath: "/usr/bin/curl", uid: 501).isProcess(of: 501))
        XCTAssertFalse(PeerIdentity(command: "Safari", uid: 502).isProcess(of: 501), "another user's")
        XCTAssertFalse(PeerIdentity(command: "Safari", uid: nil).isProcess(of: 501), "a uid that couldn't be read")
        XCTAssertFalse(PeerIdentity(command: "", executablePath: "", uid: 501).isProcess(of: 501), "nothing named")
        XCTAssertEqual(PeerIdentity(command: nil, unresolved: "gone").name, "an unidentified process (gone)")
    }

    func testOnlyLoopbackPeersAreLookedUp() throws {
        XCTAssertEqual(LibprocPeerResolver.loopbackBytes(try SocketAddress(ipAddress: "127.0.0.1", port: 50000)), [127, 0, 0, 1])
        XCTAssertEqual(LibprocPeerResolver.loopbackBytes(try SocketAddress(ipAddress: "::1", port: 50000))?.count, 16)
        XCTAssertEqual(LibprocPeerResolver.loopbackBytes(try SocketAddress(ipAddress: "::ffff:127.0.0.1", port: 50000)), [127, 0, 0, 1])
        XCTAssertNil(LibprocPeerResolver.loopbackBytes(try SocketAddress(ipAddress: "192.168.1.20", port: 50000)))
        XCTAssertNil(LibprocPeerResolver.loopbackBytes(try SocketAddress(ipAddress: "fe80::1", port: 50000)))
        let unknown = LibprocPeerResolver().peer(remote: try SocketAddress(ipAddress: "10.20.30.40", port: 1), local: nil)
        XCTAssertFalse(unknown.isProcess(of: getuid()))
    }

    func testThisProcessIsFoundAsOneOfThisUsers() throws {
        // libproc reads this test's own pid: a process of this user, with its uid.
        let me = LibprocPeerResolver.identity(getpid())
        XCTAssertEqual(me.uid, getuid())
        XCTAssertTrue(me.isProcess(of: getuid()))
        XCTAssertFalse(LibprocPeerResolver.allPIDs().isEmpty)
    }
}
