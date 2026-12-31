// The admin API on its own (docs/DESIGN.md 8): a fake AdminGateway that records every call, so each guard is shown to
// answer before the daemon is asked anything: Host, the peer a process of this user, Origin, Sec-Fetch-Site, CSRF, the
// content type and size, methods and paths; the state's ETag; every route's answer against the schema. Adapted from
// smgw's Tests/SMGLocalAPITests/LocalAPITests.swift.

import Foundation
import NIOConcurrencyHelpers
import NIOHTTP1
@testable import SLLAdmin
import SLLCore
import SLLNet
import SLLSchemaCheck
import XCTest

final class FakeGateway: AdminGateway, @unchecked Sendable {
    private let box = NIOLockedValueBox<(calls: [String], state: GatewayState, refusal: AdminRefusal?)>(
        ([], Samples.desk, nil))

    func note(_ s: String) { box.withLockedValue { $0.calls.append(s) } }
    var calls: [String] { box.withLockedValue { $0.calls } }
    var current: GatewayState {
        get { box.withLockedValue { $0.state } }
        set { box.withLockedValue { $0.state = newValue } }
    }
    /// Every action refused with this, when set.
    var refusal: AdminRefusal? {
        get { box.withLockedValue { $0.refusal } }
        set { box.withLockedValue { $0.refusal = newValue } }
    }

    func result<T>(_ value: T) -> AdminResult<T> { refusal.map { .failure($0) } ?? .success(value) }

    func state() async -> GatewayState { note("state"); return current }
    func networksProposal(interfaces: [String]?) async -> TrustProposal {
        note("proposal \(interfaces?.joined(separator: ",") ?? "all")")
        return Samples.proposalNewCA
    }
    func trustNetworks(_ request: TrustRequest) async -> AdminResult<TrustOutcome> {
        note("trust \(request.interfaces.joined(separator: ",")) \(request.subnets.map(\.description).joined(separator: ","))")
        return result(TrustOutcome(rules: ["office-wifi"], newCA: Samples.ca1, reused: [], message: "CA 1 names them."))
    }
    func removeRule(id: String) async -> AdminResult<RuleRemoved> {
        note("remove rule \(id)")
        return result(RuleRemoved(rule: Samples.wifiRule, message: "gone"))
    }
    func renameRule(id: String, to newID: String) async -> AdminResult<RuleRenamed> {
        note("rename rule \(id) \(newID)")
        var rule = Samples.wifiRule
        rule.id = newID
        return result(RuleRenamed(from: id, rule: rule, ca: 1, message: "renamed"))
    }
    func switchSLL(network id: String, interface bsd: String, on: Bool) async -> AdminResult<SLLSwitched> {
        note("sll \(id) \(bsd) \(on ? "on" : "off")")
        var rule = Samples.wifiRule
        rule.setSwitchedOff(!on, on: bsd)
        return result(SLLSwitched(rule: rule, ca: 1, message: "switched"))
    }
    func replaceCAs(subnets: [IPv4CIDR]) async -> AdminResult<CAReplaced> {
        note("replace \(subnets.map(\.description).joined(separator: ","))")
        return result(CAReplaced(newCA: CARecord(number: 2, ranges: subnets), retired: [1], message: "replaced"))
    }
    func removeCA(number: Int) async -> AdminResult<CARemoved> {
        note("remove ca \(number)")
        return result(CARemoved(number: number, message: "gone"))
    }
    func addService(_ service: Service) async -> AdminResult<Service> {
        note("add \(service.id) \(service.name) \(service.port) \(service.enabled) \(service.websocket)")
        return result(service)
    }
    func changeService(id: String, _ change: ServiceChange) async -> AdminResult<Service> {
        note("change \(id) \(change.enabled.map(String.init) ?? "-") \(change.websocket.map(String.init) ?? "-") \(change.name ?? "-")")
        return result(Samples.notes)
    }
    func removeService(id: String) async -> AdminResult<Service> {
        note("remove service \(id)")
        return result(Samples.notes)
    }
    func removeDevice(id: DeviceID) async -> AdminResult<DeviceEntry> {
        note("remove device \(id)")
        return result(Samples.iPad)
    }
    func renameDevice(id: DeviceID, to name: String) async -> AdminResult<DeviceEntry> {
        note("rename \(id) \(name)")
        return result(Samples.iPad)
    }
    func startSetup(address: IPv4Address?) async -> AdminResult<SetupStarted> {
        note("setup \(address?.description ?? "-")")
        return result(SetupStarted(address: address ?? Samples.ip("10.20.30.15"), expires: Samples.now.addingTimeInterval(600)))
    }
    func cancelSetup() async -> AdminResult<SetupCancelled> { note("cancel"); return result(SetupCancelled()) }
    func requestLocation() async -> AdminResult<LocationRequested> {
        note("location")
        return result(LocationRequested(status: .notDetermined, message: "macOS asks on this Mac's screen"))
    }
    func sockets() async -> AdminResult<SocketTable> { note("sockets"); return result(Samples.socketTable) }
    func logTail(_ n: Int) async -> [String] { note("log \(n)"); return ["a", "b"] }
    func certificate(_ id: CertificateID) async -> HeldCertificate? {
        note("certificate \(id.kind.rawValue)")
        return id.sha256 == Samples.caSHA ? FakeGateway.held(id) : nil
    }

    /// A real CA certificate's PEM, under the id asked for.
    static func held(_ id: CertificateID) -> HeldCertificate {
        HeldCertificate(id: id, label: "CA 1", pem: (try? FixtureTests.samplePEM()) ?? "", filename: "sll-ca-1.pem")
    }
}

final class AdminAPITests: XCTestCase {
    static let token = "tok-0123456789abcdef0123456789abcdef"
    static let me: uid_t = 501
    let files: [String: Data] = [
        "index.html": Data(#"<meta name="sll-csrf" content="{{csrf}}"><script type="module" src="/ui/main.js"></script>"#.utf8),
        "main.js": Data("// js\n".utf8), "lib/api.js": Data("// api\n".utf8), "ui.css": Data("/* css */\n".utf8),
        "icon.svg": Data("<svg/>".utf8),
    ]
    let lookups = NIOLockedValueBox(0)
    var peer = PeerIdentity(command: "Safari", executablePath: "/Applications/Safari.app/Contents/MacOS/Safari", uid: 501, pid: 900)

    func api(_ g: FakeGateway) -> AdminAPI {
        AdminAPI(gateway: g, version: "0.1.0", files: files, csrf: Self.token, user: Self.me, now: { Samples.now })
    }

    func request(
        _ method: HTTPMethod, _ uri: String, host: String? = "localhost:9171", body: String = "", headers: [(String, String)] = []
    ) -> AdminRequest {
        var h = HTTPHeaders()
        if let host { h.add(name: "Host", value: host) }
        for (k, v) in headers { h.add(name: k, value: v) }
        let lookups = self.lookups
        let peer = self.peer
        return AdminRequest(method: method, uri: uri, headers: h, body: Data(body.utf8)) {
            lookups.withLockedValue { $0 += 1 }
            return peer
        }
    }

    static let pageHeaders = [
        ("Content-Type", "application/json"), ("X-SLL-CSRF", token), ("Origin", "http://localhost:9171"), ("Sec-Fetch-Site", "same-origin"),
    ]

    /// A POST as the page sends it.
    func post(_ uri: String, _ body: String = "{}", headers: [(String, String)] = AdminAPITests.pageHeaders) -> AdminRequest {
        request(.POST, uri, body: body, headers: headers)
    }

    var lookupCount: Int { lookups.withLockedValue { $0 } }

    // MARK: The page

    func testThePageAndItsFiles() async {
        let u = api(FakeGateway())
        let page = await u.handle(request(.GET, "/"))
        XCTAssertEqual(page.status, .ok)
        XCTAssertTrue(page.text.contains(#"content="\#(Self.token)""#))
        XCTAssertEqual(page.headers["Content-Type"], ["text/html; charset=utf-8"])
        XCTAssertEqual(lookupCount, 1, "the page holds the token: a process of this user only")
        for (path, type) in [
            ("/ui/main.js", "text/javascript; charset=utf-8"), ("/ui/lib/api.js", "text/javascript; charset=utf-8"),
            ("/ui/ui.css", "text/css; charset=utf-8"), ("/ui/icon.svg", "image/svg+xml"),
        ] {
            let r = await u.handle(request(.GET, path))
            XCTAssertEqual(r.status, .ok, path)
            XCTAssertEqual(r.headers["Content-Type"], [type], path)
        }
        XCTAssertEqual(lookupCount, 1, "the static files need no lookup")
        for path in ["/ui/index.html", "/ui/missing.js", "/ui/", "/index.html", "/main.js", "/ui/../ui/main.js", "/ui//main.js"] {
            let r = await u.handle(request(.GET, path))
            XCTAssertEqual(r.code, 404, path)
        }
    }

    func testEveryAnswerCarriesTheHeaders() async {
        let u = api(FakeGateway())
        for r in [await u.handle(request(.GET, "/")), await u.handle(request(.GET, "/api/v1/state")),
                  await u.handle(request(.GET, "/ui/main.js")), await u.handle(request(.GET, "/nothing")),
                  await u.handle(post("/api/v1/setup/cancel"))] {
            XCTAssertEqual(r.headers["Cache-Control"], ["no-store"])
            XCTAssertEqual(r.headers["Content-Security-Policy"], ["default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"])
            XCTAssertEqual(r.headers["X-Frame-Options"], ["DENY"])
            XCTAssertEqual(r.headers["X-Content-Type-Options"], ["nosniff"])
            XCTAssertTrue(r.headers["Access-Control-Allow-Origin"].isEmpty, "no CORS, ever")
            XCTAssertEqual(r.headers["Date"], ["Thu, 24 Dec 2026 08:00:00 GMT"])
        }
    }

    func testAPageWithoutFilesSaysWhy() async {
        let u = AdminAPI(gateway: FakeGateway(), version: "0.1.0", files: nil, problem: "ui/index.html is missing", user: Self.me)
        let page = await u.handle(request(.GET, "/"))
        XCTAssertEqual(page.status, .ok)
        XCTAssertTrue(page.text.contains("ui/index.html is missing"))
        XCTAssertFalse(page.text.contains("<script"))
        let state = await u.handle(request(.GET, "/api/v1/state"))
        XCTAssertEqual(state.status, .ok, "the API answers as usual")
    }

    func testLoadingTheFolderKeepsOnlyPlainFilesOfThePagesTypes() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sll-ui-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("lib"), withIntermediateDirectories: true)
        try Data("<p>{{csrf}}</p>".utf8).write(to: dir.appendingPathComponent("index.html"))
        try Data("1".utf8).write(to: dir.appendingPathComponent("lib/a.js"))
        try Data("x".utf8).write(to: dir.appendingPathComponent("notes.txt"))
        try Data("x".utf8).write(to: dir.appendingPathComponent(".hidden.js"))
        let files = try AdminPage.load(dir)
        XCTAssertEqual(Set(files.keys), ["index.html", "lib/a.js"])
        try FileManager.default.createSymbolicLink(at: dir.appendingPathComponent("b.js"), withDestinationURL: dir.appendingPathComponent("lib/a.js"))
        XCTAssertThrowsError(try AdminPage.load(dir), "a symlink is refused")
        try FileManager.default.removeItem(at: dir.appendingPathComponent("b.js"))
        try FileManager.default.removeItem(at: dir.appendingPathComponent("index.html"))
        XCTAssertThrowsError(try AdminPage.load(dir), "no index.html")
    }

    // MARK: Guards

    func testTheHostMustBeTheLoopbackPagesOwn() async {
        let g = FakeGateway()
        let u = api(g)
        for host in ["evil.example:9171", "192.168.1.20:9171", "localhost:9173", "localhost", "127.0.0.1:80", ""] {
            for r in [request(.GET, "/api/v1/state", host: host), post("/api/v1/setup/cancel").with(host: host)] {
                let answer = await u.handle(r)
                XCTAssertEqual(answer.code, 421, host)
                XCTAssertEqual(answer.json["error"] as? String, "misdirected")
            }
        }
        let none = await u.handle(request(.GET, "/api/v1/state", host: nil))
        XCTAssertEqual(none.code, 421)
        var twice = request(.GET, "/api/v1/state")
        twice.headers.add(name: "Host", value: "evil.example")
        let two = await u.handle(twice)
        XCTAssertEqual(two.code, 421, "two Host headers")
        for host in ["localhost:9171", "127.0.0.1:9171", "[::1]:9171", "LOCALHOST:9171"] {
            let ok = await u.handle(request(.GET, "/api/v1/state", host: host))
            XCTAssertEqual(ok.status, .ok, host)
        }
        XCTAssertEqual(g.calls.filter { $0 == "state" }.count, 4, "only the good hosts reached the daemon")
    }

    /// Reads included: one rule for every route but the static files.
    func testEveryRequestMustComeFromAProcessOfThisUser() async {
        let g = FakeGateway()
        let strangers = [
            PeerIdentity(command: "curl", executablePath: "/usr/bin/curl", uid: 502, pid: 77),
            PeerIdentity(command: "curl", executablePath: "/usr/bin/curl", uid: nil, pid: 77),
            PeerIdentity(command: nil, executablePath: nil, uid: 501),
            PeerIdentity(command: nil, unresolved: "the lookup didn't finish within 5 s"),
        ]
        for stranger in strangers {
            peer = stranger
            let u = api(g)
            for r in [
                request(.GET, "/"), request(.GET, "/api/v1/state"), request(.GET, "/api/v1/log"), request(.GET, "/api/v1/sockets"),
                request(.GET, "/api/v1/networks/proposal"), request(.GET, "/nothing/here"), request(.PUT, "/api/v1/state"),
                post("/api/v1/setup"), post("/api/v1/devices/\(Samples.iPad.id)/remove"),
            ] {
                let answer = await u.handle(r)
                XCTAssertEqual(answer.code, 403, "\(r.method) \(r.uri) by \(stranger)")
                XCTAssertEqual(answer.json["error"] as? String, "unidentified-peer")
                XCTAssertFalse(answer.text.contains("Office"), "nothing of the state")
            }
            let file = await u.handle(request(.GET, "/ui/main.js"))
            XCTAssertEqual(file.status, .ok, "the static files are exempt")
        }
        XCTAssertEqual(g.calls, [], "the daemon was never asked")
        peer = PeerIdentity(command: "loophole", executablePath: "/usr/local/libexec/secure-local-loophole/loophole", uid: Self.me)
        let late = await api(g).handle(request(.GET, "/api/v1/state"))
        XCTAssertEqual(late.status, .ok)
    }

    func testEveryPOSTMustBeThePagesOwn() async {
        let g = FakeGateway()
        let u = api(g)
        let path = "/api/v1/setup/cancel"
        let good = Self.pageHeaders
        func without(_ name: String) -> [(String, String)] { good.filter { $0.0 != name } }
        func with(_ name: String, _ value: String) -> [(String, String)] { without(name) + [(name, value)] }
        let cases: [([(String, String)], Int, String)] = [
            (without("Content-Type"), 415, "content-type"),
            (with("Content-Type", "text/plain"), 415, "content-type"),
            (with("Content-Type", "application/x-www-form-urlencoded"), 415, "content-type"),
            (with("Origin", "http://evil.example"), 403, "origin"),
            (with("Origin", "http://localhost:9173"), 403, "origin"),
            (with("Origin", "null"), 403, "origin"),
            (with("Sec-Fetch-Site", "cross-site"), 403, "origin"),
            (with("Sec-Fetch-Site", "same-site"), 403, "origin"),
            (with("Sec-Fetch-Site", "none"), 403, "origin"),
            (without("X-SLL-CSRF"), 403, "csrf"),
            (with("X-SLL-CSRF", "tok-wrong"), 403, "csrf"),
            (with("X-SLL-CSRF", ""), 403, "csrf"),
            (good + [("X-SLL-CSRF", Self.token)], 403, "csrf"),
        ]
        for (headers, status, code) in cases {
            let r = await u.handle(post(path, headers: headers))
            XCTAssertEqual(r.code, status, "\(headers)")
            XCTAssertEqual(r.json["error"] as? String, code, "\(headers)")
        }
        let big = await u.handle(post(path, String(repeating: " ", count: AdminAPI.maxBody + 1)))
        XCTAssertEqual(big.code, 413)
        XCTAssertEqual(g.calls, [], "the daemon was never asked")
        // Without Origin and Sec-Fetch-Site (not a browser), with the token: fine.
        let bare = await u.handle(post(path, headers: [("Content-Type", "application/json; charset=utf-8"), ("X-SLL-CSRF", Self.token)]))
        XCTAssertEqual(bare.status, .ok)
        XCTAssertEqual(g.calls, ["cancel"])
    }

    func testEveryAPIGETMustBeThePagesOwnWhenABrowserSaysSo() async {
        let g = FakeGateway()
        let u = api(g)
        for (name, value) in [("Origin", "http://evil.example"), ("Sec-Fetch-Site", "cross-site"), ("Sec-Fetch-Site", "same-site")] {
            for path in ["/api/v1/state", "/api/v1/log", "/api/v1/sockets", "/api/v1/certificates/ca-\(Samples.caSHA.hex)"] {
                let r = await u.handle(request(.GET, path, headers: [(name, value)]))
                XCTAssertEqual(r.code, 403, "\(path) \(name): \(value)")
            }
        }
        XCTAssertEqual(g.calls, [])
        for (name, value) in [("Origin", "http://localhost:9171"), ("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-Site", "none")] {
            let r = await u.handle(request(.GET, "/api/v1/state", headers: [(name, value)]))
            XCTAssertEqual(r.status, .ok, "\(name): \(value)")
        }
        // The page itself opens from a link anywhere: it's a navigation.
        let page = await u.handle(request(.GET, "/", headers: [("Sec-Fetch-Site", "cross-site")]))
        XCTAssertEqual(page.status, .ok)
    }

    // MARK: Methods and paths

    func testMethodsAndPaths() async {
        let g = FakeGateway()
        let u = api(g)
        let wrong = await u.handle(request(.GET, "/api/v1/setup"))
        XCTAssertEqual(wrong.code, 405)
        XCTAssertEqual(wrong.headers["Allow"], ["POST"])
        let wrongGet = await u.handle(post("/api/v1/state"))
        XCTAssertEqual(wrongGet.code, 405)
        XCTAssertEqual(wrongGet.headers["Allow"], ["GET, HEAD"])
        for path in ["/api/v2/state", "/api/state", "/api/v1", "/api/v1/", "/api/v1/devices", "/api/v1/services/notes/rename",
                     "/favicon.ico"] {
            let r = await u.handle(request(.GET, path))
            XCTAssertEqual(r.code, 404, path)
        }
        let head = await u.handle(request(.HEAD, "/api/v1/state"))
        XCTAssertEqual(head.status, .ok, "HEAD answers as GET; the server sends no body")
        XCTAssertEqual(g.calls, ["state"])
    }

    // MARK: The state

    func testTheStatesETagIsItsGeneration() async throws {
        let g = FakeGateway()
        let u = api(g)
        let first = await u.handle(request(.GET, "/api/v1/state"))
        XCTAssertEqual(first.status, .ok)
        let tag = try XCTUnwrap(first.headers["ETag"].first)
        XCTAssertTrue(tag.hasSuffix("-42\""), tag)
        XCTAssertEqual(first.json["generation"] as? Int, 42)
        let same = await u.handle(request(.GET, "/api/v1/state", headers: [("If-None-Match", tag)]))
        XCTAssertEqual(same.status, .notModified)
        XCTAssertEqual(same.body, Data())
        XCTAssertEqual(same.headers["ETag"], [tag])
        let weak = await u.handle(request(.GET, "/api/v1/state", headers: [("If-None-Match", "W/" + tag)]))
        XCTAssertEqual(weak.status, .notModified)
        let listed = await u.handle(request(.GET, "/api/v1/state", headers: [("If-None-Match", "\"x\", \(tag)")]))
        XCTAssertEqual(listed.status, .notModified)
        g.current = Samples.setupOpen
        let moved = await u.handle(request(.GET, "/api/v1/state", headers: [("If-None-Match", tag)]))
        XCTAssertEqual(moved.status, .ok, "the generation moved")
        XCTAssertNotEqual(moved.headers["ETag"].first, tag)
        // Another run of the daemon counts generations again: its tags never match this run's.
        let restarted = api(g)
        g.current = Samples.desk
        let other = await restarted.handle(request(.GET, "/api/v1/state", headers: [("If-None-Match", tag)]))
        XCTAssertEqual(other.status, .ok)
    }

    func testTheStateNeverScansTheSockets() async {
        let g = FakeGateway()
        let u = api(g)
        for _ in 0..<5 { _ = await u.handle(request(.GET, "/api/v1/state")) }
        XCTAssertFalse(g.calls.contains("sockets"), "no scan for the state the page polls")
        _ = await u.handle(request(.GET, "/api/v1/sockets"))
        XCTAssertEqual(g.calls.filter { $0 == "sockets" }.count, 1, "one scan, when asked")
    }

    // MARK: Every route against the schema

    /// Each route, as the page calls it, answers a documented status with a body its schema definition takes; and,
    /// refused, an Error body with the refusal's status.
    func testEveryRouteAnswersAsRoutesJSONSays() async throws {
        let schema = try Contract.schema()
        let doc = try Contract.object(Contract.api.appendingPathComponent("routes.json"))
        let routes = try XCTUnwrap(doc["routes"] as? [[String: Any]])
        let device = Samples.iPad.id.rawValue
        let calls: [String: (AdminRequest, String?)] = [
            "GET /api/v1/state": (request(.GET, "/api/v1/state"), "State"),
            "GET /api/v1/log": (request(.GET, "/api/v1/log?n=5"), "Log"),
            "GET /api/v1/sockets": (request(.GET, "/api/v1/sockets"), "Sockets"),
            "GET /api/v1/networks/proposal": (request(.GET, "/api/v1/networks/proposal?interfaces=en0,en8"), "Proposal"),
            "GET /api/v1/certificates/{certificate}": (request(.GET, "/api/v1/certificates/ca-\(Samples.caSHA.hex)"), "Certificate"),
            "GET /api/v1/certificates/{certificate}/pem": (request(.GET, "/api/v1/certificates/ca-\(Samples.caSHA.hex)/pem"), nil),
            "POST /api/v1/networks/trust": (post("/api/v1/networks/trust", #"{"interfaces":["en0"],"subnets":["10.20.30.0/23"]}"#), "Action"),
            "POST /api/v1/networks/{network}/remove": (post("/api/v1/networks/office-wifi/remove"), "Action"),
            "POST /api/v1/networks/{network}/rename": (post("/api/v1/networks/office-wifi/rename", #"{"id":"floor-3-wifi"}"#), "Action"),
            "POST /api/v1/networks/{network}/sll": (post("/api/v1/networks/office-wifi/sll", #"{"interface":"en0","on":false}"#), "Action"),
            "POST /api/v1/cas/replace": (post("/api/v1/cas/replace", #"{"subnets":["10.20.30.0/23","10.20.40.0/23"]}"#), "Action"),
            "POST /api/v1/cas/{ca}/remove": (post("/api/v1/cas/1/remove"), "Action"),
            "POST /api/v1/services": (post("/api/v1/services", #"{"name":"Dashboard","port":5173}"#), "ServiceRecord"),
            "POST /api/v1/services/{service}": (post("/api/v1/services/notes", #"{"enabled":false}"#), "ServiceRecord"),
            "POST /api/v1/services/{service}/remove": (post("/api/v1/services/notes/remove", ""), "ServiceRecord"),
            "POST /api/v1/setup": (post("/api/v1/setup", "{}"), "SetupAnswer"),
            "POST /api/v1/setup/cancel": (post("/api/v1/setup/cancel"), "SetupAnswer"),
            "POST /api/v1/devices/{device}/remove": (post("/api/v1/devices/\(device)/remove"), "Device"),
            "POST /api/v1/devices/{device}/name": (post("/api/v1/devices/\(device)/name", #"{"name":"Kitchen iPad"}"#), "Device"),
            "POST /api/v1/location/request": (post("/api/v1/location/request"), "LocationAnswer"),
        ]
        for route in routes {
            let key = "\(route["method"] as? String ?? "") \(route["path"] as? String ?? "")"
            let statuses = route["statuses"] as? [Int] ?? []
            guard key != "GET /", key != "GET /ui/{file}" else { continue }
            let (r, definition) = try XCTUnwrap(calls[key], "no call for \(key)")
            XCTAssertEqual(definition, (route["answer"] as? String).flatMap { $0.contains(" ") || $0.contains("/") ? nil : $0 }, key)
            let g = FakeGateway()
            let answer = await api(g).handle(r)
            XCTAssertEqual(answer.code, 200, "\(key): \(answer.text)")
            XCTAssertTrue(statuses.contains(200), key)
            if let definition {
                XCTAssertEqual(schema.check(try JSONSerialization.jsonObject(with: answer.body), against: definition), [], key)
            } else {
                XCTAssertEqual(answer.headers["Content-Type"], ["application/x-pem-file"])
                XCTAssertEqual(answer.headers["Content-Disposition"], ["attachment; filename=\"sll-ca-1.pem\""])
                XCTAssertTrue(answer.text.hasPrefix("-----BEGIN CERTIFICATE-----"))
            }
            if r.method == .POST {
                // Refused with each status the route documents beyond the guards': answered with it, as an Error.
                for status in statuses where status >= 404 {
                    g.refusal = AdminRefusal(status, "refused", "refused as asked", issues: ["one", "two"])
                    let refused = await api(g).handle(r)
                    XCTAssertEqual(refused.code, status, key)
                    XCTAssertEqual(schema.check(try JSONSerialization.jsonObject(with: refused.body), against: "Error"), [], key)
                    XCTAssertEqual(refused.json["issues"] as? [String], ["one", "two"])
                }
            }
        }
    }

    // MARK: Bodies

    func testBodiesAreReadStrictly() async {
        let g = FakeGateway()
        let u = api(g)
        let bad: [(String, String)] = [
            ("/api/v1/networks/trust", #"{"interfaces":["en0"]}"#),
            ("/api/v1/networks/trust", #"{"interfaces":["en0"],"subnets":["10.20.30.0/33"]}"#),
            ("/api/v1/networks/trust", #"{"interfaces":["../x"],"subnets":[]}"#),
            ("/api/v1/networks/trust", #"{"interfaces":["en0"],"subnets":[],"extra":1}"#),
            ("/api/v1/networks/trust", #"["en0"]"#),
            ("/api/v1/cas/replace", #"{"subnets":[]}"#),
            ("/api/v1/services", #"{"name":"X"}"#),
            ("/api/v1/services", #"{"name":"X","port":"4280"}"#),
            ("/api/v1/services", #"{"name":"X","port":4280.5}"#),
            ("/api/v1/services", #"{"name":"X","port":true}"#),
            ("/api/v1/services", #"{"name":"X","port":4280,"enabled":1}"#),
            ("/api/v1/services", #"{"name":"X","port":4280,"upstream":4281}"#),
            ("/api/v1/services/notes", "{}"),
            ("/api/v1/services/Notes", #"{"enabled":true}"#),
            ("/api/v1/services/notes/remove", #"{"really":true}"#),
            ("/api/v1/setup", #"{"address":"10.20.30"}"#),
            ("/api/v1/setup", #"{"name":"My iPad"}"#),
            ("/api/v1/devices/xyz/remove", "{}"),
            ("/api/v1/devices/\(Samples.iPad.id)/name", "{}"),
            ("/api/v1/cas/01/remove", "{}"),
            ("/api/v1/cas/one/remove", "{}"),
            ("/api/v1/networks/Office_WiFi/remove", "{}"),
            ("/api/v1/networks/office-wifi/rename", "{}"),
            ("/api/v1/networks/office-wifi/rename", ""),
            ("/api/v1/networks/office-wifi/rename", #"{"id":5}"#),
            ("/api/v1/networks/office-wifi/rename", #"{"id":null}"#),
            ("/api/v1/networks/office-wifi/rename", #"{"id":"x","name":"y"}"#),
            ("/api/v1/networks/office-wifi/rename", #"{"name":"floor-3-wifi"}"#),
            ("/api/v1/networks/Office_WiFi/rename", #"{"id":"floor-3-wifi"}"#),
            ("/api/v1/networks/trust", #"{"interfaces":["en0"],"subnets":["10.20.30.0/23"],"ids":["office-wifi"]}"#),
            ("/api/v1/networks/trust", #"{"interfaces":["en0"],"subnets":["10.20.30.0/23"],"ids":{"en8":"office-wifi"}}"#),
            ("/api/v1/networks/trust", #"{"interfaces":["en0"],"subnets":["10.20.30.0/23"],"ids":{"en0":7}}"#),
            ("/api/v1/networks/office-wifi/sll", "{}"),
            ("/api/v1/networks/office-wifi/sll", #"{"interface":"en0"}"#),
            ("/api/v1/networks/office-wifi/sll", #"{"on":false}"#),
            ("/api/v1/networks/office-wifi/sll", #"{"interface":"en0","on":0}"#),
            ("/api/v1/networks/office-wifi/sll", #"{"interface":"en0","on":"off"}"#),
            ("/api/v1/networks/office-wifi/sll", #"{"interface":"en0;rm","on":false}"#),
            ("/api/v1/networks/office-wifi/sll", #"{"interface":"en0","on":false,"rule":"x"}"#),
            ("/api/v1/networks/Office_WiFi/sll", #"{"interface":"en0","on":false}"#),
            ("/api/v1/setup/cancel", "not json"),
            ("/api/v1/location/request", #"{"ask":true}"#),
        ]
        for (path, body) in bad {
            let r = await u.handle(post(path, body))
            XCTAssertEqual(r.code, 400, "\(path) \(body): \(r.text)")
            XCTAssertEqual(r.json["error"] as? String, "malformed")
        }
        XCTAssertEqual(g.calls, [], "the daemon was never asked")
    }

    func testTheRequestFixturesAreWhatTheParsersTake() throws {
        func fixture(_ name: String) throws -> Data { try Data(contentsOf: Contract.fixtures.appendingPathComponent("requests/\(name).json")) }
        XCTAssertEqual(
            try TrustBody.parse(try fixture("trust")),
            TrustRequest(
                interfaces: ["en0", "en8"], subnets: [Samples.cidr("10.20.30.0/23"), Samples.cidr("10.20.40.0/23")],
                ids: ["en0": "office-wifi", "en8": "office-ethernet"]))
        XCTAssertEqual(try ReplaceBody.parse(try fixture("replace")).count, 3)
        XCTAssertEqual(
            try AddServiceBody.parse(try fixture("add-service")),
            AddServiceBody(id: nil, name: "Dashboard", port: 5173, enabled: true, websocket: false))
        XCTAssertEqual(
            try AddServiceBody.parse(try fixture("add-service-full")),
            AddServiceBody(id: "dashboard", name: "Dashboard", port: 5173, enabled: false, websocket: true))
        XCTAssertEqual(try ChangeServiceBody.parse(try fixture("change-service")), ServiceChange(enabled: false))
        XCTAssertEqual(try ChangeServiceBody.parse(try fixture("change-service-websocket")), ServiceChange(name: "Build Logs", websocket: true))
        XCTAssertEqual(try SetupBody.parse(try fixture("setup")), Samples.ip("10.20.30.15"))
        XCTAssertNil(try SetupBody.parse(try fixture("setup-default")))
        XCTAssertEqual(try NameBody.parse(try fixture("name")), "Kitchen iPad")
        XCTAssertEqual(try RenameBody.parse(try fixture("rename")), "floor-3-wifi")
        XCTAssertEqual(try SLLBody.parse(try fixture("sll")), SLLBody(interface: "en8", on: false))
        XCTAssertNoThrow(try EmptyBody.parse(try fixture("empty")))
        XCTAssertNoThrow(try EmptyBody.parse(Data()))
    }

    func testAServicesIDIsMadeFromItsNameUnlessGiven() async {
        let g = FakeGateway()
        let u = api(g)
        _ = await u.handle(post("/api/v1/services", #"{"name":"Notes","port":4281}"#))
        _ = await u.handle(post("/api/v1/services", #"{"name":"Café Logs!","port":4291,"websocket":true}"#))
        _ = await u.handle(post("/api/v1/services", #"{"name":"日本","port":4292,"enabled":false}"#))
        _ = await u.handle(post("/api/v1/services", #"{"id":"mine","name":"Mine","port":4293}"#))
        XCTAssertEqual(g.calls.filter { $0.hasPrefix("add") }, [
            "add notes-2 Notes 4281 true false", "add cafe-logs Café Logs! 4291 true true", "add service-4292 日本 4292 false false",
            "add mine Mine 4293 true false",
        ])
        XCTAssertEqual(AddServiceBody.suggestID(name: "Build Logs", port: 1, taken: []), "build-logs")
        XCTAssertEqual(AddServiceBody.suggestID(name: "  -- ", port: 7000, taken: ["service-7000"]), "service-7000-2")
    }

    func testTheActionsReachTheDaemonAsAsked() async {
        let g = FakeGateway()
        let u = api(g)
        let device = Samples.iPad.id.rawValue
        _ = await u.handle(post("/api/v1/networks/trust", #"{"interfaces":["en0","en8"],"subnets":["10.20.30.0/23","10.20.40.0/23"]}"#))
        _ = await u.handle(post("/api/v1/networks/office-wifi/remove"))
        _ = await u.handle(post("/api/v1/networks/office-wifi/rename", #"{"id":"floor-3-wifi"}"#))
        // An id that can't be one still reaches the daemon, which says why (422): the body is well formed.
        _ = await u.handle(post("/api/v1/networks/office-wifi/rename", #"{"id":"Floor 3"}"#))
        _ = await u.handle(post("/api/v1/networks/office-wifi/sll", #"{"interface":"en0","on":false}"#))
        _ = await u.handle(post("/api/v1/networks/office-ethernet/sll", #"{"interface":"en8","on":true}"#))
        _ = await u.handle(post("/api/v1/cas/replace", #"{"subnets":["10.20.30.0/23"]}"#))
        _ = await u.handle(post("/api/v1/cas/12/remove", ""))
        _ = await u.handle(post("/api/v1/services/notes", #"{"websocket":true}"#))
        _ = await u.handle(post("/api/v1/services/notes/remove"))
        _ = await u.handle(post("/api/v1/setup", #"{"address":"10.20.40.15"}"#))
        _ = await u.handle(post("/api/v1/setup", ""))
        _ = await u.handle(post("/api/v1/setup/cancel"))
        _ = await u.handle(post("/api/v1/devices/\(device)/remove"))
        _ = await u.handle(post("/api/v1/devices/\(device)/name", #"{"name":"Kitchen iPad"}"#))
        _ = await u.handle(post("/api/v1/location/request", ""))
        _ = await u.handle(request(.GET, "/api/v1/networks/proposal"))
        _ = await u.handle(request(.GET, "/api/v1/networks/proposal?interfaces=en8"))
        _ = await u.handle(request(.GET, "/api/v1/log?n=5000"))
        XCTAssertEqual(g.calls, [
            "trust en0,en8 10.20.30.0/23,10.20.40.0/23", "remove rule office-wifi", "rename rule office-wifi floor-3-wifi",
            "rename rule office-wifi Floor 3", "sll office-wifi en0 off", "sll office-ethernet en8 on",
            "replace 10.20.30.0/23", "remove ca 12",
            "change notes - true -", "remove service notes", "setup 10.20.40.15", "setup -", "cancel", "remove device \(device)",
            "rename \(device) Kitchen iPad", "location", "proposal all", "proposal en8", "log 1000",
        ])
        let bad = await u.handle(request(.GET, "/api/v1/networks/proposal?interfaces=en0,;rm"))
        XCTAssertEqual(bad.code, 400)
    }

    // MARK: Certificates

    func testCertificatesByTheirID() async throws {
        let g = FakeGateway()
        let u = api(g)
        for id in ["ca-xyz", "root-\(Samples.caSHA.hex)", "ca-\(Samples.caSHA.hex.uppercased())", "ca-\(Samples.caSHA.hex)0", "ca"] {
            let r = await u.handle(request(.GET, "/api/v1/certificates/\(id)"))
            XCTAssertEqual(r.code, 400, id)
        }
        let missing = await u.handle(request(.GET, "/api/v1/certificates/device-\(Samples.iPad.sha256.hex)"))
        XCTAssertEqual(missing.code, 404)
        let found = await u.handle(request(.GET, "/api/v1/certificates/ca-\(Samples.caSHA.hex)"))
        XCTAssertEqual(found.status, .ok)
        XCTAssertEqual(found.json["kind"] as? String, "ca")
        XCTAssertEqual(found.json["label"] as? String, "CA 1")
        XCTAssertEqual(g.calls, ["certificate device", "certificate ca"])
    }
}

extension AdminRequest {
    func with(host: String) -> AdminRequest {
        var r = self
        r.headers.replaceOrAdd(name: "Host", value: host)
        return r
    }
}

extension AdminResponse {
    var code: Int { Int(status.code) }
}
