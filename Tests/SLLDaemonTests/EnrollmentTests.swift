// Enrollment through the daemon (docs/PLAN.md step 7), end to end in memory: a fake setup app answers Touch ID with
// the code's hash; the setup listener opens on the QR's address under its CA; a device downloads the CA profile over
// plain http, probes over https, redeems the code; the window approves it; the device list is written; the device
// downloads its identity once and makes its first request with it, and the setup closes 30 s later. Also: Touch ID
// declined, the window's Cancel and Reject, the network gone, the CAs changed, a setup closed before its profile was
// handed over, one setup at a time, an old window's late events, the interface order off the actor.

import Crypto
import Foundation
import NIOCore
import NIOEmbedded
import NIOSSL
import SLLAdmin
@testable import SLLCerts
@testable import SLLCore
@testable import SLLDaemon
import SLLNet
@testable import SLLProxy
import SLLSetup
import SLLWeb
import X509
import XCTest

/// The setup app, answering at once.
final class FakeSetupApp: SetupAppService, @unchecked Sendable {
    final class Handle: SetupAppHandle, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var events: [DaemonEvent] = []
        private(set) var closed = false
        func send(_ event: DaemonEvent) { lock.withLock { events.append(event) } }
        func close() { lock.withLock { closed = true } }
        func terminate() { close() }
        var seen: [DaemonEvent] { lock.withLock { events } }
        var isClosed: Bool { lock.withLock { closed } }
    }

    let code = EnrollmentCode.random()
    var refusal: SetupAppError?
    private(set) var requests: [EnrollRequest] = []
    private(set) var handles: [Handle] = []
    /// Each started app's callbacks, in order: what the real app's reader thread calls.
    private(set) var onEvents: [@Sendable (AppEvent) -> Void] = []
    private(set) var onEnds: [@Sendable (SetupAppError?) -> Void] = []

    func start(
        _ request: EnrollRequest, onEvent: @escaping @Sendable (AppEvent) -> Void,
        onEnd: @escaping @Sendable (SetupAppError?) -> Void
    ) -> Result<(any SetupAppHandle, Started), SetupAppError> {
        requests.append(request)
        if let refusal { return .failure(refusal) }
        onEvents.append(onEvent)
        onEnds.append(onEnd)
        let handle = Handle()
        handles.append(handle)
        return .success((handle, Started(codeSHA256: code.sha256, address: request.address)))
    }
}

extension Gateway {
    /// An event from the window that shows the open setup, as its app's callback delivers it.
    func window(_ event: AppEvent) async {
        await appEvent(event, from: setupEvents.currentSerial ?? 0)
    }
}

/// A device's connection to the setup listener: plain http, or TLS with or without an identity.
final class SetupConnection {
    let loop = EmbeddedEventLoop()
    let server: EmbeddedChannel
    let client: EmbeddedChannel
    let host: String
    var received: [UInt8] = []
    /// Every byte the device received, for the check that the code is never in an answer.
    nonisolated(unsafe) static var wire: [UInt8] = []

    init(_ listener: GatewayListener, address: IPv4Address, tls: Bool, identity: (Certificate, P256.Signing.PrivateKey)? = nil) throws {
        host = "\(address):\(Ports.setup)"
        let local = try SocketAddress(ipAddress: address.description, port: Ports.setup)
        server = EmbeddedChannel(loop: loop)
        server.localAddress = local
        server.remoteAddress = try SocketAddress(ipAddress: "10.20.30.40", port: 50124)
        try listener.configure(server)
        try server.connect(to: server.remoteAddress!).wait()
        client = EmbeddedChannel(loop: loop)
        if tls {
            var c = TLSConfiguration.makeClientConfiguration()
            c.trustRoots = .certificates([])
            c.certificateVerification = .none
            if let (certificate, key) = identity {
                c.certificateChain = [.certificate(try NIOSSLCertificate(bytes: try certificate.derBytes(), format: .der))]
                c.privateKey = .privateKey(try NIOSSLPrivateKey(bytes: Array(key.pemRepresentation.utf8), format: .pem))
            }
            try client.pipeline.syncOperations.addHandler(try NIOSSLClientHandler(context: NIOSSLContext(configuration: c), serverHostname: nil))
        }
        try client.connect(to: local).wait()
        pump()
    }

    func pump() {
        for _ in 0..<10_000 {
            loop.run()
            var moved = false
            while let data = try? client.readOutbound(as: IOData.self) {
                guard case .byteBuffer(let b) = data, b.readableBytes > 0 else { continue }
                moved = true
                if server.isActive { _ = try? server.writeInbound(b) }
            }
            while let data = try? server.readOutbound(as: IOData.self) {
                guard case .byteBuffer(let b) = data, b.readableBytes > 0 else { continue }
                moved = true
                if client.isActive { _ = try? client.writeInbound(b) }
            }
            loop.run()
            while let b = try? client.readInbound(as: ByteBuffer.self) {
                received += b.readableBytesView
                Self.wire += b.readableBytesView
            }
            if !moved { break }
        }
    }

    /// One request; the response's status and body (every answer here has a Content-Length).
    func request(_ method: String, _ path: String, headers: [String] = [], body: String = "") -> (status: Int, body: Data)? {
        var raw = "\(method) \(path) HTTP/1.1\r\nHost: \(host)\r\n" + headers.map { $0 + "\r\n" }.joined()
        if method == "POST" { raw += "Content-Length: \(body.utf8.count)\r\n" }
        raw += "\r\n" + body
        _ = try? client.writeOutbound(ByteBuffer(string: raw))
        pump()
        defer { received.removeAll() }
        guard let end = received.firstRange(of: Array("\r\n\r\n".utf8)) else { return nil }
        let head = String(decoding: received[..<end.lowerBound], as: UTF8.self)
        let status = Int(head.split(separator: " ").dropFirst().first ?? "") ?? 0
        let length = head.components(separatedBy: "\r\n").first { $0.lowercased().hasPrefix("content-length:") }
            .flatMap { Int($0.split(separator: ":")[1].trimmingCharacters(in: .whitespaces)) } ?? 0
        return (status, Data(received[end.upperBound...].prefix(length)))
    }

    deinit {
        client.close(promise: nil)
        server.close(promise: nil)
        pump()
        loop.advanceTime(by: .hours(1))
        loop.run()
    }
}

final class EnrollmentTests: XCTestCase {
    let wifi = Net.wifi()

    static let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent()

    func daemon(
        app: FakeSetupApp, interfaceOrder: @escaping @Sendable () -> [String] = { [] }
    ) async throws -> (TestDaemon, Gateway) {
        let t = try TestDaemon()
        t.setupApp = app
        t.interfaceOrder = interfaceOrder
        t.deviceAssets = try WebAssets(directory: Self.repoRoot.appendingPathComponent("web/device"))
        try t.seed(rules: [Net.wifiRule, Net.ethernetRule], cas: [["10.20.30.0/23"], ["10.20.40.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi, Net.ethernet()])
        return (t, g)
    }

    func setupListener(_ g: Gateway, _ o: InterfaceObservation, ca: Int) throws -> GatewayListener {
        try XCTUnwrap(g.directory.listener(for: binding(.setup, o, port: Ports.setup, ca: ca)))
    }

    /// The device's side up to redemption, on Wi-Fi: the CA profile, the enroll page, the POST. Returns its https
    /// connection and the identity profile's path.
    func redeem(_ g: Gateway, _ app: FakeSetupApp, name: String = "My iPad") throws -> (SetupConnection, String) {
        let listener = try setupListener(g, wifi, ca: 1)
        let plain = try SetupConnection(listener, address: wifi.ipv4!, tls: false)
        XCTAssertEqual(plain.request("GET", "/setup/ca.mobileconfig")?.status, 200)
        let secure = try SetupConnection(listener, address: wifi.ipv4!, tls: true)
        let enroll = String(decoding: try XCTUnwrap(secure.request("GET", "/enroll/")).body, as: UTF8.self)
        let csrfStart = try XCTUnwrap(enroll.range(of: #"<meta name="sll-csrf" content=""#))
        let csrf = String(enroll[csrfStart.upperBound...].prefix { $0 != "\"" })
        let origin = "https://\(wifi.ipv4!):\(Ports.setup)"
        let redeemed = try XCTUnwrap(secure.request(
            "POST", "/enroll/redeem",
            headers: ["Content-Type: application/json", "Origin: \(origin)", "X-SLL-CSRF: \(csrf)", "Sec-Fetch-Site: same-origin"],
            body: #"{"code":"\#(app.code.base64url)","name":"\#(name)","model":"iPad"}"#))
        XCTAssertEqual(redeemed.status, 200)
        let answer = try XCTUnwrap(try JSONSerialization.jsonObject(with: redeemed.body) as? [String: Any])
        return (secure, try XCTUnwrap(answer["profile"] as? String))
    }

    /// Waits for what the app's callbacks set off: they reach the actor in tasks of their own.
    func until(_ what: String, timeout: TimeInterval = 10, _ condition: () async -> Bool) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while !(await condition()) {
            guard Date() < deadline else { return XCTFail("timed out waiting for \(what)") }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    /// The identity profile's key and certificate, as the device installs them.
    func identity(in profile: Data) throws -> (Certificate, P256.Signing.PrivateKey) {
        let plist = try XCTUnwrap(try PropertyListSerialization.propertyList(from: profile, format: nil) as? [String: Any])
        let payload = try XCTUnwrap((plist["PayloadContent"] as? [[String: Any]])?.first)
        let p12 = try XCTUnwrap(payload["PayloadContent"] as? Data)
        let password = try XCTUnwrap(payload["Password"] as? String)
        func openssl(_ args: [String]) throws -> String {
            var inputs: [[UInt8]] = [Array(p12), Array((password + "\n").utf8)]
            let r = try SpawnedTool.run("/usr/bin/openssl", ["pkcs12", "-in", "/dev/fd/3", "-passin", "fd:4"] + args, inputs: &inputs)
            return String(decoding: r.stdout, as: UTF8.self)
        }
        func block(_ text: String, _ kind: String) throws -> String {
            let start = try XCTUnwrap(text.range(of: "-----BEGIN \(kind)-----"))
            let end = try XCTUnwrap(text.range(of: "-----END \(kind)-----"))
            return String(text[start.lowerBound..<end.upperBound])
        }
        let certificate = try Certificate(pemEncoded: try block(try openssl(["-clcerts", "-nokeys"]), "CERTIFICATE"))
        let key = try P256.Signing.PrivateKey(pemRepresentation: try block(try openssl(["-nocerts", "-nodes"]), "PRIVATE KEY"))
        return (certificate, key)
    }

    func testASetupRunsInMemoryFromStartToEnrolled() async throws {
        SetupConnection.wire = []
        let app = FakeSetupApp()
        let (t, g) = try await daemon(app: app)

        // Wi-Fi is trusted, so the QR's address is Wi-Fi's; the app is told every choice and the CA covering each.
        guard case .success(let started) = await g.startSetup(address: nil) else { return XCTFail("started") }
        XCTAssertEqual(started.address, wifi.ipv4)
        let request = try XCTUnwrap(app.requests.first)
        XCTAssertEqual(request.choices.map(\.address), [wifi.ipv4!, Net.ethernet().ipv4!])
        XCTAssertEqual(request.choices.map(\.ca.number), [1, 2])
        XCTAssertEqual(request.choice(wifi.ipv4!)?.ca.name, "Example MacBook Pro, SLL CA 1")
        let opened = await g.open()
        XCTAssertTrue(opened.contains(binding(.setup, wifi, port: Ports.setup, ca: 1)), "9171 on the QR's address")
        let state = await g.state()
        XCTAssertEqual(state.setup?.stage, .open)
        let loaded = await g.loadedCA(1)
        let ca1 = try XCTUnwrap(loaded)

        // Over plain http: the setup page names CA 1 and its fingerprint, and serves its profile.
        let listener = try setupListener(g, wifi, ca: 1)
        let plain = try SetupConnection(listener, address: wifi.ipv4!, tls: false)
        let page = try XCTUnwrap(plain.request("GET", "/setup/"))
        XCTAssertEqual(page.status, 200)
        XCTAssertTrue(String(decoding: page.body, as: UTF8.self).contains(ca1.fingerprint.grouped))
        let caProfile = try XCTUnwrap(plain.request("GET", "/setup/ca.mobileconfig"))
        XCTAssertEqual(caProfile.status, 200)
        XCTAssertEqual(caProfile.body, try Profiles.caProfile(ca: ca1, hostID: "Example-MacBook-Pro"))

        // Over https: the probe, then the enroll page and the redemption.
        let secure = try SetupConnection(listener, address: wifi.ipv4!, tls: true)
        XCTAssertEqual(secure.request("GET", "/setup/probe")?.status, 200)
        let enroll = String(decoding: try XCTUnwrap(secure.request("GET", "/enroll/")).body, as: UTF8.self)
        let csrfStart = try XCTUnwrap(enroll.range(of: #"<meta name="sll-csrf" content=""#))
        let csrf = String(enroll[csrfStart.upperBound...].prefix { $0 != "\"" })
        let origin = "https://\(wifi.ipv4!):\(Ports.setup)"
        let redeemed = try XCTUnwrap(secure.request(
            "POST", "/enroll/redeem",
            headers: ["Content-Type: application/json", "Origin: \(origin)", "X-SLL-CSRF: \(csrf)", "Sec-Fetch-Site: same-origin"],
            body: #"{"code":"\#(app.code.base64url)","name":"My iPad","model":"iPad"}"#))
        XCTAssertEqual(redeemed.status, 200)
        let answer = try XCTUnwrap(try JSONSerialization.jsonObject(with: redeemed.body) as? [String: Any])
        let profilePath = try XCTUnwrap(answer["profile"] as? String)
        let handle = try XCTUnwrap(app.handles.first)
        XCTAssertEqual(
            handle.seen.last, .redeemed(name: "My iPad", model: "iPad", from: Net.ip("10.20.30.40"), caFrom: [Net.ip("10.20.30.40")]))

        // Nothing is listed until the window approves.
        XCTAssertTrue(try t.files.readDevices().devices.isEmpty)
        XCTAssertTrue(g.devices.list.devices.isEmpty)
        XCTAssertEqual(secure.request("GET", profilePath, headers: ["Sec-Fetch-Site: same-origin"])?.status, 409)
        var waiting = await g.state()
        XCTAssertEqual(waiting.setup?.stage, .redeemed)
        await g.window(.approve)
        waiting = await g.state()
        XCTAssertEqual(waiting.setup?.stage, .approved)

        // The device list, in memory and on disk.
        let listed = try XCTUnwrap(try t.files.readDevices().devices.first)
        XCTAssertEqual(listed.name, "My iPad")
        XCTAssertEqual(listed.model, "iPad")
        XCTAssertNotNil(g.devices.device(id: listed.id))
        XCTAssertNotNil(try t.files.readText(t.paths.deviceCertificate(listed.id)))

        // The identity, once.
        let profile = try XCTUnwrap(secure.request("GET", profilePath, headers: ["Sec-Fetch-Site: same-origin"]))
        XCTAssertEqual(profile.status, 200)
        XCTAssertEqual(secure.request("GET", profilePath, headers: ["Sec-Fetch-Site: same-origin"])?.status, 410)

        // The device makes its first request with its new certificate.
        let (certificate, key) = try identity(in: profile.body)
        XCTAssertEqual(try certificate.sha256(), listed.sha256)
        let signedIn = try SetupConnection(listener, address: wifi.ipv4!, tls: true, identity: (certificate, key))
        XCTAssertEqual(signedIn.request("GET", "/enroll/")?.status, 200, "the pages answer through the 30 s grace")
        XCTAssertEqual(
            handle.seen,
            [.caDownloaded, .caTrusted,
             .redeemed(name: "My iPad", model: "iPad", from: Net.ip("10.20.30.40"), caFrom: [Net.ip("10.20.30.40")]),
             .profileFetched, .enrolled(port: Ports.setup)])

        // 30 s later the setup closes, and its listener with it.
        t.clock.advance(31)
        await g.tick()
        let after = await g.open()
        XCTAssertFalse(after.contains { $0.service == .setup })
        XCTAssertEqual(handle.seen.last, .closed(why: SetupCloseReason.enrolled.rawValue))
        XCTAssertTrue(handle.isClosed)
        let closedState = await g.state()
        XCTAssertEqual(closedState.setup?.closed, "enrolled")

        // The code was never in an answer or a log line.
        XCTAssertNil(SetupConnection.wire.firstRange(of: Array(app.code.base64url.utf8)))
        XCTAssertFalse(t.log.recent.contains { $0.contains(app.code.base64url) || $0.contains(app.code.sha256.hex) })
    }

    func testTouchIDDeclinedOpensNothing() async throws {
        let app = FakeSetupApp()
        app.refusal = SetupAppError(.denied, "the user declined")
        let (_, g) = try await daemon(app: app)
        guard case .failure(let refusal) = await g.startSetup(address: nil) else { return XCTFail("refused") }
        XCTAssertEqual(refusal.status, 403)
        let opened = await g.open()
        XCTAssertFalse(opened.contains { $0.service == .setup })
    }

    func testTheWindowsCancelAndThePagesCancelCloseTheSetup() async throws {
        let app = FakeSetupApp()
        let (_, g) = try await daemon(app: app)
        _ = await g.startSetup(address: nil)
        await g.window(.cancel)
        var opened = await g.open()
        XCTAssertFalse(opened.contains { $0.service == .setup })
        XCTAssertEqual(app.handles[0].seen.last, .closed(why: "cancelled"))

        _ = await g.startSetup(address: nil)
        guard case .success = await g.cancelSetup() else { return XCTFail("cancelled") }
        opened = await g.open()
        XCTAssertFalse(opened.contains { $0.service == .setup })
        if case .success = await g.cancelSetup() { XCTFail("nothing to cancel") }
    }

    func testTheWindowMovesTheSetupToAnotherAddressUnderItsOwnCA() async throws {
        let app = FakeSetupApp()
        let (_, g) = try await daemon(app: app)
        _ = await g.startSetup(address: nil)
        let ethernet = Net.ethernet()
        await g.window(.address(ethernet.ipv4!))
        let opened = await g.open()
        XCTAssertTrue(opened.contains(binding(.setup, ethernet, port: Ports.setup, ca: 2)), "under CA 2 now")
        XCTAssertFalse(opened.contains(binding(.setup, wifi, port: Ports.setup, ca: 1)))
        XCTAssertEqual(app.handles[0].seen.last, .address(ethernet.ipv4!))
    }

    func testTheSetupClosesWhenItsNetworkGoes() async throws {
        let app = FakeSetupApp()
        let (_, g) = try await daemon(app: app)
        _ = await g.startSetup(address: nil)
        await g.networkChanged([Net.ethernet()])
        let opened = await g.open()
        XCTAssertFalse(opened.contains { $0.service == .setup })
        XCTAssertEqual(app.handles[0].seen.last, .closed(why: SetupCloseReason.networkUntrusted.rawValue))
        let state = await g.state()
        XCTAssertEqual(state.setup?.closed, SetupCloseReason.networkUntrusted.rawValue)
    }

    func testANewCAClosesAnOpenSetup() async throws {
        let app = FakeSetupApp()
        let (_, g) = try await daemon(app: app)
        _ = await g.startSetup(address: nil)
        let floor = Net.wifi("10.20.60.9", subnet: "10.20.60.0/23", ssid: "Office Wi-Fi", router: "10.20.60.1", bsd: "en9", index: 31)
        await g.networkChanged([wifi, Net.ethernet(), floor])
        let proposal = await g.networksProposal(interfaces: ["en9"])
        guard case .success = await g.trustNetworks(TrustRequest(interfaces: proposal.chosen, subnets: proposal.subnets)) else {
            return XCTFail("trusted")
        }
        let state = await g.state()
        XCTAssertEqual(state.setup?.closed, SetupCloseReason.casChanged.rawValue)
    }

    // MARK: Approve and Reject (docs/DESIGN.md 6)

    func testTheWindowsRejectListsNothingAndClosesTheSetup() async throws {
        let app = FakeSetupApp()
        let (t, g) = try await daemon(app: app)
        _ = await g.startSetup(address: nil)
        let (secure, profilePath) = try redeem(g, app, name: "Not mine")
        await g.window(.reject)
        XCTAssertTrue(g.devices.list.devices.isEmpty)
        XCTAssertTrue(((try? t.files.readDevices())?.devices ?? []).isEmpty)
        let opened = await g.open()
        XCTAssertFalse(opened.contains { $0.service == .setup })
        XCTAssertEqual(app.handles[0].seen.last, .closed(why: SetupCloseReason.rejected.rawValue))
        XCTAssertTrue(app.handles[0].isClosed)
        let state = await g.state()
        XCTAssertEqual(state.setup?.closed, "rejected")
        XCTAssertEqual(t.lines("rejected in its window: nothing issued").count, 1)
        XCTAssertEqual(t.lines("waiting for the window's Approve").count, 1, "the redemption is logged")
        // The window can't take it back: its setup is over, and it no longer shows one.
        await g.window(.approve)
        XCTAssertTrue(g.devices.list.devices.isEmpty)
        _ = secure
        _ = profilePath
    }

    /// The reviewer's case (L1): an old window that closes late must not close the setup open now. And a second setup
    /// can't start while one is open.
    func testOneSetupAtATimeAndAnOldWindowsLateEventsChangeNothing() async throws {
        let app = FakeSetupApp()
        let (t, g) = try await daemon(app: app)
        guard case .success = await g.startSetup(address: nil) else { return XCTFail("A") }
        guard case .failure(let busy) = await g.startSetup(address: nil) else { return XCTFail("a second one refused") }
        XCTAssertEqual(busy.status, 409)
        XCTAssertEqual(busy.code, "setup-open")
        XCTAssertEqual(app.requests.count, 1, "no second app, no second Touch ID")
        XCTAssertFalse(app.handles[0].isClosed, "A goes on")

        // A's setup cancelled on the page, and B started; only then does A, told it closed, write and exit.
        guard case .success = await g.cancelSetup() else { return XCTFail("cancelled") }
        guard case .success = await g.startSetup(address: nil) else { return XCTFail("B") }
        app.onEvents[0](.cancel)
        app.onEvents[0](.approve)
        app.onEvents[0](.closed(why: "loophole ended the setup"))
        app.onEnds[0](nil)
        try await until("A's four callbacks, ignored") {
            t.lines("of a setup window that no longer shows the setup").count == 4
        }
        let open = await g.open().contains { $0.service == .setup }
        XCTAssertTrue(open, "B survives A's window closing")
        let status = await g.setupStatus()
        XCTAssertNil(status?.closed)
        XCTAssertFalse(app.handles[1].isClosed)

        // B's own window is heard.
        app.onEvents[1](.cancel)
        try await until("B's cancel") { await g.setupStatus()?.closed == "cancelled" }
    }

    func testAnApprovedDeviceWhoseProfileNeverLeftIsRemovedWhenTheSetupCloses() async throws {
        let app = FakeSetupApp()
        let (t, g) = try await daemon(app: app)
        _ = await g.startSetup(address: nil)
        _ = try redeem(g, app)
        await g.window(.approve)
        let listed = try XCTUnwrap(g.devices.list.devices.first)
        t.clock.advance(600)
        await g.tick()
        let state = await g.state()
        XCTAssertEqual(state.setup?.closed, "profile_not_fetched")
        XCTAssertNil(g.devices.device(id: listed.id), "nobody holds its key")
        XCTAssertEqual(t.lines("closed before its profile was downloaded").count, 1)

        // Once its profile has left, it stays when the setup times out.
        let app2 = FakeSetupApp()
        let (t2, g2) = try await daemon(app: app2)
        _ = await g2.startSetup(address: nil)
        let (secure, profilePath) = try redeem(g2, app2)
        await g2.window(.approve)
        XCTAssertEqual(secure.request("GET", profilePath, headers: ["Sec-Fetch-Site: same-origin"])?.status, 200)
        let kept = try XCTUnwrap(g2.devices.list.devices.first)
        t2.clock.advance(600)
        await g2.tick()
        let state2 = await g2.state()
        XCTAssertEqual(state2.setup?.closed, "no_sign_in")
        XCTAssertNotNil(g2.devices.device(id: kept.id))
    }

    /// Review N5: the system's interface order (scutil, up to 10 s) is read on a thread of its own, so the actor serves
    /// meanwhile; a second start meanwhile is busy.
    func testTheInterfaceOrderIsReadOffTheActor() async throws {
        final class Gate: @unchecked Sendable {
            let lock = NSLock()
            let release = DispatchSemaphore(value: 0)
            var asked = false
        }
        let gate = Gate()
        let app = FakeSetupApp()
        let (_, g) = try await daemon(app: app, interfaceOrder: {
            gate.lock.withLock { gate.asked = true }
            gate.release.wait()
            return ["en8", "en0"]
        })
        let starting = Task { await g.startSetup(address: nil) }
        try await until("the order asked") { gate.lock.withLock { gate.asked } }
        let state = await g.state()
        XCTAssertNil(state.setup, "the actor answers while scutil runs")
        guard case .failure(let busy) = await g.startSetup(address: nil) else { return XCTFail("busy") }
        XCTAssertEqual(busy.code, "busy")
        gate.release.signal()
        guard case .success(let started) = await starting.value else { return XCTFail("started") }
        XCTAssertEqual(started.address, wifi.ipv4, "Wi-Fi first, whatever the order")
        XCTAssertEqual(app.requests.count, 1)
    }

    func testADeviceListedForASetupThatClosedBeforeItsProfileIsRemoved() async throws {
        let app = FakeSetupApp()
        let (t, g) = try await daemon(app: app)
        _ = await g.startSetup(address: nil)
        let entry = DeviceEntry(
            id: DeviceID.random(), name: "Late iPad", model: "iPad", sha256: SHA256Fingerprint(of: Data("late".utf8)),
            serial: "01", enrolled: t.clock.now, notAfter: t.clock.now.addingTimeInterval(86400))
        try g.devices.add(entry)
        g.setupEvents.noteIssued(entry.id)
        _ = await g.cancelSetup()
        await g.tick()
        XCTAssertNil(g.devices.device(id: entry.id))
    }
}
