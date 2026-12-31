// The admin page and its API on 127.0.0.1:9171 and [::1]:9171 (docs/DESIGN.md 8): routes, guards and answers. Adapted
// from smgw's SMGLocalAPI/LocalUI.swift: SLL's routes; the peer rule on every request, reads included; no dev mode,
// no 9173, no approver.
//
//   every request   Host exactly localhost:9171, 127.0.0.1:9171 or [::1]:9171 (DNS rebinding), else 421
//                   the peer a process of this user (the lookup started at the request's head), else 403
//                   `unidentified-peer`; only the page's static files under /ui/ are exempt: they hold nothing
//   every answer    Cache-Control: no-store; CSP default-src 'self', frame-ancestors 'none'; X-Frame-Options: DENY;
//                   nosniff; no CORS answer, ever
//   every API GET   Origin, when sent, the page's own; Sec-Fetch-Site, when sent, same-origin or none
//   every POST      application/json; X-SLL-CSRF: the page's token; Origin, when sent, the page's own;
//                   Sec-Fetch-Site, when sent, same-origin; at most 64 KiB
//   the state       ETag "<run>-<generation>": If-None-Match gets a 304 until the generation moves
//
// The CSRF token protects against other web pages in the browser, not against local processes, which can read the
// page: the peer rule keeps out other users' processes, and this user's own are out of scope (docs/DESIGN.md 1).

import Crypto
import Foundation
import NIOCore
import NIOHTTP1
import SLLCerts
import SLLCore
import SLLNet

public struct AdminRequest: Sendable {
    public var method: HTTPMethod
    public var uri: String
    public var headers: HTTPHeaders
    public var body: Data
    /// The process on the other end, looked up once per request, from its head on (PeerLookup).
    public var peer: @Sendable () async -> PeerIdentity

    public init(
        method: HTTPMethod, uri: String, headers: HTTPHeaders, body: Data = Data(),
        peer: @escaping @Sendable () async -> PeerIdentity
    ) {
        self.method = method
        self.uri = uri
        self.headers = headers
        self.body = body
        self.peer = peer
    }
}

public struct AdminResponse: Sendable {
    public var status: HTTPResponseStatus
    public var headers: HTTPHeaders
    public var body: Data

    public init(status: HTTPResponseStatus, headers: HTTPHeaders, body: Data) {
        self.status = status
        self.headers = headers
        self.body = body
    }

    public var text: String { String(decoding: body, as: UTF8.self) }
    public var json: [String: Any] { (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:] }
}

/// What answers the 9171 listeners' requests.
public protocol AdminRouter: Sendable {
    func handle(_ request: AdminRequest) async -> AdminResponse
    /// Whether the request's peer will be looked up: the server starts the lookup at its head.
    func needsPeer(_ method: HTTPMethod, _ uri: String) -> Bool
}

/// The admin page's files: `<web root>/ui/`, read when the daemon starts (an install restarts it).
public struct AdminPage: Sendable {
    /// index.html with the token in, or the compiled-in page that says why there's none.
    public let page: Data
    /// What the page loads from `/ui/…`, by its path under ui/.
    public let files: [String: Data]

    static let types = ["js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8", "svg": "image/svg+xml"]
    static let maxFiles = 200
    static let maxBytes = 1 << 20

    public static func contentType(_ name: String) -> String? {
        guard let dot = name.lastIndex(of: ".") else { return nil }
        return types[String(name[name.index(after: dot)...]).lowercased()]
    }

    /// From the files' bytes by path (`index.html`, `lib/api.js`, …). Nil files: the fallback page, saying `problem`.
    public init(files: [String: Data]?, problem: String?, csrf: String) {
        guard let files, let html = files["index.html"] else {
            page = Self.fallback(problem ?? "there are no page files")
            self.files = [:]
            return
        }
        page = Data(String(decoding: html, as: UTF8.self).replacingOccurrences(of: "{{csrf}}", with: csrf).utf8)
        self.files = files.filter { $0.key != "index.html" && Self.contentType($0.key) != nil }
    }

    /// Reads `directory` (the installed `web/ui`, or the working tree's): regular files only, no symlinks, no hidden
    /// files, at most 200 of at most 1 MiB, index.html among them.
    public static func load(_ directory: URL) throws -> [String: Data] {
        var out: [String: Data] = [:]
        func walk(_ dir: URL, _ prefix: String) throws {
            let names = try FileManager.default.contentsOfDirectory(atPath: dir.path).sorted()
            for name in names where !name.hasPrefix(".") {
                let url = dir.appendingPathComponent(name)
                guard let facts = lstatKind(url.path) else { continue }
                let rel = prefix.isEmpty ? name : prefix + "/" + name
                switch facts {
                case S_IFDIR: try walk(url, rel)
                case S_IFREG:
                    guard rel == "index.html" || contentType(rel) != nil else { continue }
                    guard out.count < maxFiles else { throw PageFailure("more than \(maxFiles) files in ui/") }
                    let data = try Data(contentsOf: url)
                    guard data.count <= maxBytes else { throw PageFailure("ui/\(rel) is larger than 1 MiB") }
                    out[rel] = data
                default:
                    throw PageFailure("ui/\(rel) isn't a plain file or folder")
                }
            }
        }
        try walk(directory, "")
        guard out["index.html"] != nil else { throw PageFailure("ui/index.html is missing") }
        return out
    }

    struct PageFailure: Error, CustomStringConvertible {
        let description: String
        init(_ d: String) { description = d }
    }

    static func lstatKind(_ path: String) -> mode_t? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        return st.st_mode & S_IFMT
    }

    /// The compiled-in page, when the installed web folder can't be used: what's wrong, and what to run. No script,
    /// no style (the CSP allows neither inline), nothing that can post.
    static func fallback(_ problem: String) -> Data {
        Data("""
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8"><title>Secure Localhost Loophole</title></head>
            <body><main><h1>Secure Localhost Loophole: the page can't be shown</h1>
            <p>The daemon is running, but its page files can't be used: \(escape(problem)).</p>
            <p>Install again from the checkout: <code>scripts/install.sh</code>. Until then <code>loophole status</code>
            works.</p>
            </main></body></html>

            """.utf8)
    }

    static func escape(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;").replacingOccurrences(of: "\"", with: "&quot;")
    }
}

public final class AdminAPI: AdminRouter {
    public static let port = Ports.ui
    public static let allowedHosts: Set<String> = ["localhost:9171", "127.0.0.1:9171", "[::1]:9171"]
    public static let maxBody = 64 * 1024
    static let csp = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    static let csrfHeader = "x-sll-csrf"

    let gateway: any AdminGateway
    let version: String
    /// The page's CSRF token: one per daemon run.
    public let csrf: String
    /// One per daemon run, in every ETag: a generation counted again from 1 after a restart never matches an old one.
    let run: String
    let page: AdminPage
    /// This user: every request's peer must be one of its processes.
    let user: uid_t
    let now: @Sendable () -> Date

    public init(
        gateway: any AdminGateway, version: String, files: [String: Data]?, problem: String? = nil,
        csrf: String = AdminAPI.newToken(), user: uid_t = getuid(), now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.gateway = gateway
        self.version = version
        self.csrf = csrf
        run = String(Self.newToken().prefix(8))
        page = AdminPage(files: files, problem: problem, csrf: csrf)
        self.user = user
        self.now = now
    }

    /// 32 random bytes, base64url.
    public static func newToken() -> String {
        var g = SystemRandomNumberGenerator()
        let bytes = (0..<32).map { _ in UInt8.random(in: 0...255, using: &g) }
        return Data(bytes).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    // MARK: The routes

    /// Every route: its method and its path, `{name}` standing for one path segment. web/api/v1/routes.json lists
    /// exactly these (ContractTests).
    public static let routes: [(method: HTTPMethod, path: String)] = [
        (.GET, "/"),
        (.GET, "/ui/{file}"),
        (.GET, "/api/v1/state"),
        (.GET, "/api/v1/log"),
        (.GET, "/api/v1/sockets"),
        (.GET, "/api/v1/networks/proposal"),
        (.GET, "/api/v1/certificates/{certificate}"),
        (.GET, "/api/v1/certificates/{certificate}/pem"),
        (.POST, "/api/v1/networks/trust"),
        (.POST, "/api/v1/networks/{network}/remove"),
        (.POST, "/api/v1/networks/{network}/rename"),
        (.POST, "/api/v1/networks/{network}/sll"),
        (.POST, "/api/v1/cas/replace"),
        (.POST, "/api/v1/cas/{ca}/remove"),
        (.POST, "/api/v1/services"),
        (.POST, "/api/v1/services/{service}"),
        (.POST, "/api/v1/services/{service}/remove"),
        (.POST, "/api/v1/setup"),
        (.POST, "/api/v1/setup/cancel"),
        (.POST, "/api/v1/devices/{device}/remove"),
        (.POST, "/api/v1/devices/{device}/name"),
        (.POST, "/api/v1/location/request"),
    ]

    /// The route `path` matches, with its parameters; `/ui/{file}` takes the rest of the path.
    static func match(_ path: String) -> [(method: HTTPMethod, pattern: String, params: [String: String])] {
        let given = path.split(separator: "/", omittingEmptySubsequences: false).dropFirst()
        var out: [(HTTPMethod, String, [String: String])] = []
        for r in routes {
            if r.path == "/ui/{file}" {
                if path.hasPrefix("/ui/"), path.count > 4 { out.append((r.method, r.path, ["file": String(path.dropFirst(4))])) }
                continue
            }
            let want = r.path.split(separator: "/", omittingEmptySubsequences: false).dropFirst()
            guard want.count == given.count else { continue }
            var params: [String: String] = [:]
            var ok = true
            for (w, g) in zip(want, given) {
                if w.hasPrefix("{"), w.hasSuffix("}") {
                    guard !g.isEmpty else { ok = false; break }
                    params[String(w.dropFirst().dropLast())] = String(g)
                } else if w != g {
                    ok = false
                    break
                }
            }
            if ok { out.append((r.method, r.path, params)) }
        }
        // A literal route wins over a pattern of the same shape (`/services/x` vs `/services/{service}`): none overlap
        // today, but if one did, the literal one's methods would answer.
        return out
    }

    // MARK: Answers

    static func headers(_ contentType: String) -> HTTPHeaders {
        [
            "Content-Type": contentType,
            "Cache-Control": "no-store",
            "Content-Security-Policy": csp,
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cross-Origin-Opener-Policy": "same-origin",
        ]
    }

    static func reply(_ status: HTTPResponseStatus, _ contentType: String, _ body: Data) -> AdminResponse {
        AdminResponse(status: status, headers: headers(contentType), body: body)
    }

    static func json(_ status: HTTPResponseStatus, _ value: some Encodable) -> AdminResponse {
        reply(status, "application/json", Wire.encode(value))
    }

    public static func error(_ status: Int, _ code: String, _ message: String, issues: [String] = []) -> AdminResponse {
        json(HTTPResponseStatus(statusCode: status), Wire.Failure(error: code, message: message, issues: issues))
    }

    static func refusal(_ r: AdminRefusal) -> AdminResponse {
        json(HTTPResponseStatus(statusCode: r.status), Wire.Failure(r))
    }

    static func notAllowed(_ allow: [HTTPMethod]) -> AdminResponse {
        var r = error(405, "method", "not allowed here")
        let methods = allow.contains(.GET) ? allow.map(\.rawValue) + ["HEAD"] : allow.map(\.rawValue)
        r.headers.add(name: "Allow", value: methods.joined(separator: ", "))
        return r
    }

    static let notFound = error(404, "not-found", "there's nothing here")

    // MARK: Handling

    public func needsPeer(_ method: HTTPMethod, _ uri: String) -> Bool {
        !Self.split(uri).0.hasPrefix("/ui/")
    }

    public func handle(_ request: AdminRequest) async -> AdminResponse {
        var response = await route(request)
        response.headers.replaceOrAdd(name: "Date", value: Self.httpDate(now()))
        return response
    }

    func route(_ request: AdminRequest) async -> AdminResponse {
        // DNS rebinding: a page whose own name now points at 127.0.0.1 still sends its own name as Host.
        let hosts = request.headers["host"]
        guard hosts.count == 1, Self.allowedHosts.contains(hosts[0].lowercased()) else {
            return Self.error(421, "misdirected", "this is Secure Localhost Loophole's page: open http://localhost:9171/")
        }
        let origin = "http://" + hosts[0].lowercased()
        let (path, query) = Self.split(request.uri)
        let matches = Self.match(path)
        guard !matches.isEmpty else {
            if let refusal = await peerRefusal(request) { return refusal }
            return Self.notFound
        }
        let method = request.method == .HEAD ? HTTPMethod.GET : request.method
        guard let route = matches.first(where: { $0.method == method }) else {
            if let refusal = await peerRefusal(request) { return refusal }
            return Self.notAllowed(matches.map(\.method))
        }

        // The page's static files: nothing in them is the user's, so no peer lookup.
        if route.pattern == "/ui/{file}" {
            let name = route.params["file"] ?? ""
            guard !name.split(separator: "/").contains(where: { $0 == ".." || $0 == "." || $0.isEmpty }),
                let data = page.files[name], let type = AdminPage.contentType(name)
            else { return Self.notFound }
            return Self.reply(.ok, type, data)
        }

        if let refusal = await peerRefusal(request) { return refusal }

        if method == .GET {
            if route.pattern == "/" { return Self.reply(.ok, "text/html; charset=utf-8", page.page) }
            if let refusal = getRefusal(request, origin: origin) { return refusal }
            return await get(route.pattern, route.params, query: query, request: request)
        }
        if let refusal = postRefusal(request, origin: origin) { return refusal }
        do {
            return try await post(route.pattern, route.params, body: request.body)
        } catch {
            return Self.error(400, "malformed", error.description)
        }
    }

    /// 403 unless the peer is a process of this user.
    func peerRefusal(_ request: AdminRequest) async -> AdminResponse? {
        let peer = await request.peer()
        guard peer.isProcess(of: user) else {
            return Self.error(
                403, "unidentified-peer",
                "only this user's processes may use this page, and the process that asked can't be identified as one"
                    + (peer.unresolved.map { " (\($0))" } ?? ""))
        }
        return nil
    }

    // MARK: GETs

    func get(_ pattern: String, _ params: [String: String], query: [String: String], request: AdminRequest) async -> AdminResponse {
        switch pattern {
        case "/api/v1/state":
            let state = await gateway.state()
            let tag = "\"\(run)-\(state.generation)\""
            if Self.notModified(request, tag) {
                var r = Self.reply(.notModified, "application/json", Data())
                r.headers.replaceOrAdd(name: "ETag", value: tag)
                return r
            }
            var r = Self.json(.ok, StateWire(state, version: version))
            r.headers.replaceOrAdd(name: "ETag", value: tag)
            return r
        case "/api/v1/log":
            let n = query["n"].flatMap { Int($0) }.map { min(max($0, 1), 1000) } ?? 200
            return Self.json(.ok, LogWire(lines: await gateway.logTail(n)))
        case "/api/v1/sockets":
            switch await gateway.sockets() {
            case .failure(let r): return Self.refusal(r)
            case .success(let table):
                return Self.json(.ok, SocketsView(table: table, state: await gateway.state()).build())
            }
        case "/api/v1/networks/proposal":
            var interfaces: [String]?
            if let text = query["interfaces"] {
                let names = text.split(separator: ",", omittingEmptySubsequences: true).map(String.init)
                guard names.count <= 16, names.allSatisfy(TrustBody.isInterfaceName) else {
                    return Self.error(400, "malformed", "interfaces is a comma-separated list of interface names, such as en0,en8")
                }
                interfaces = names
            }
            return Self.json(.ok, ProposalWire(await gateway.networksProposal(interfaces: interfaces)))
        case "/api/v1/certificates/{certificate}", "/api/v1/certificates/{certificate}/pem":
            guard let id = CertificateID(params["certificate"] ?? "") else {
                return Self.error(400, "malformed", "a certificate's id is ca-, server-, signer- or device-, then 64 hex digits")
            }
            guard let held = await gateway.certificate(id) else {
                return Self.error(404, "not-found", "no such certificate here")
            }
            if pattern.hasSuffix("/pem") {
                var r = Self.reply(.ok, "application/x-pem-file", Data(held.pem.utf8))
                r.headers.add(name: "Content-Disposition", value: "attachment; filename=\"\(held.filename)\"")
                return r
            }
            guard let der = PEMText.der(held.pem), let details = try? CertificateDetails(der: der, now: now()) else {
                return Self.error(500, "internal", "the certificate can't be read")
            }
            return Self.json(.ok, CertificateWire(held, details: details))
        default:
            return Self.notFound
        }
    }

    static func notModified(_ request: AdminRequest, _ etag: String) -> Bool {
        let weak = "W/" + etag
        let given: [String] = request.headers["if-none-match"].flatMap { $0.split(separator: ",") }
            .map { $0.trimmingCharacters(in: .whitespaces) }
        return given.contains { $0 == etag || $0 == weak || $0 == "*" }
    }

    // MARK: POSTs

    func post(_ pattern: String, _ params: [String: String], body: Data) async throws(MalformedRequest) -> AdminResponse {
        func answer<T: Sendable, W: Encodable>(_ result: AdminResult<T>, _ wire: (T) -> W) -> AdminResponse {
            switch result {
            case .success(let v): return Self.json(.ok, wire(v))
            case .failure(let r): return Self.refusal(r)
            }
        }
        switch pattern {
        case "/api/v1/networks/trust":
            let request = try TrustBody.parse(body)
            return answer(await gateway.trustNetworks(request), ActionWire.init)
        case "/api/v1/networks/{network}/remove":
            try EmptyBody.parse(body)
            let id = params["network"] ?? ""
            guard Identifier.isValid(id) else { throw MalformedRequest("a network rule's id is lowercase letters, digits and -") }
            return answer(await gateway.removeRule(id: id), ActionWire.init)
        case "/api/v1/networks/{network}/rename":
            let newID = try RenameBody.parse(body)
            let id = params["network"] ?? ""
            guard Identifier.isValid(id) else { throw MalformedRequest("a network rule's id is lowercase letters, digits and -") }
            return answer(await gateway.renameRule(id: id, to: newID), ActionWire.init)
        case "/api/v1/networks/{network}/sll":
            let change = try SLLBody.parse(body)
            let id = params["network"] ?? ""
            guard Identifier.isValid(id) else { throw MalformedRequest("a network rule's id is lowercase letters, digits and -") }
            return answer(await gateway.switchSLL(network: id, interface: change.interface, on: change.on), ActionWire.init)
        case "/api/v1/cas/replace":
            let subnets = try ReplaceBody.parse(body)
            return answer(await gateway.replaceCAs(subnets: subnets), ActionWire.init)
        case "/api/v1/cas/{ca}/remove":
            try EmptyBody.parse(body)
            let text = params["ca"] ?? ""
            guard text.count <= 6, text.allSatisfy({ $0.isASCII && $0.isNumber }), !text.hasPrefix("0"), let n = Int(text) else {
                throw MalformedRequest("a CA's number is 1 or more")
            }
            return answer(await gateway.removeCA(number: n), ActionWire.init)
        case "/api/v1/services":
            let b = try AddServiceBody.parse(body)
            let id: String
            if let given = b.id {
                id = given
            } else {
                let taken = Set(await gateway.state().services.map(\.service.id))
                id = AddServiceBody.suggestID(name: b.name, port: b.port, taken: taken)
            }
            let service = Service(id: id, name: b.name, port: b.port, enabled: b.enabled, websocket: b.websocket)
            return answer(await gateway.addService(service), ServiceRecord.init)
        case "/api/v1/services/{service}":
            let change = try ChangeServiceBody.parse(body)
            return answer(await gateway.changeService(id: try Self.serviceID(params), change), ServiceRecord.init)
        case "/api/v1/services/{service}/remove":
            try EmptyBody.parse(body)
            return answer(await gateway.removeService(id: try Self.serviceID(params)), ServiceRecord.init)
        case "/api/v1/setup":
            let address = try SetupBody.parse(body)
            return answer(await gateway.startSetup(address: address), SetupWire.init)
        case "/api/v1/setup/cancel":
            try EmptyBody.parse(body)
            return answer(await gateway.cancelSetup(), SetupWire.init)
        case "/api/v1/devices/{device}/remove":
            try EmptyBody.parse(body)
            return answer(await gateway.removeDevice(id: try Self.deviceID(params)), StateWire.Device.init)
        case "/api/v1/devices/{device}/name":
            let name = try NameBody.parse(body)
            return answer(await gateway.renameDevice(id: try Self.deviceID(params), to: name), StateWire.Device.init)
        case "/api/v1/location/request":
            try EmptyBody.parse(body)
            return answer(await gateway.requestLocation(), LocationWire.init)
        default:
            return Self.notFound
        }
    }

    static func serviceID(_ params: [String: String]) throws(MalformedRequest) -> String {
        let id = params["service"] ?? ""
        guard Identifier.isValid(id) else { throw MalformedRequest("a service's id is lowercase letters, digits and -") }
        return id
    }

    static func deviceID(_ params: [String: String]) throws(MalformedRequest) -> DeviceID {
        guard let id = try? DeviceID(params["device"] ?? "") else { throw MalformedRequest("a device's id is 32 lowercase hex digits") }
        return id
    }

    // MARK: Guards

    /// Why an API GET isn't the page's own, or nil: a browser's Origin must be the page's, and its Sec-Fetch-Site
    /// same-origin (the page's fetch, its link) or none (typed in the address bar).
    func getRefusal(_ request: AdminRequest, origin: String) -> AdminResponse? {
        let origins = request.headers["origin"]
        if !origins.isEmpty {
            guard origins.count == 1, origins[0].lowercased() == origin else {
                return Self.error(403, "origin", "a request from another origin")
            }
        }
        let sites = request.headers["sec-fetch-site"]
        if !sites.isEmpty {
            guard sites.count == 1, ["same-origin", "none"].contains(sites[0].lowercased()) else {
                return Self.error(403, "origin", "a request from another site")
            }
        }
        return nil
    }

    /// Why a POST isn't the page's own, or nil.
    func postRefusal(_ request: AdminRequest, origin: String) -> AdminResponse? {
        let types = request.headers["content-type"]
        guard types.count == 1,
            types[0].split(separator: ";").first?.trimmingCharacters(in: .whitespaces).lowercased() == "application/json"
        else { return Self.error(415, "content-type", "send application/json") }
        let origins = request.headers["origin"]
        if !origins.isEmpty {
            guard origins.count == 1, origins[0].lowercased() == origin else {
                return Self.error(403, "origin", "a request from another origin")
            }
        }
        let sites = request.headers["sec-fetch-site"]
        if !sites.isEmpty {
            guard sites.count == 1, sites[0].lowercased() == "same-origin" else {
                return Self.error(403, "origin", "a request from another site")
            }
        }
        let tokens = request.headers[Self.csrfHeader]
        guard tokens.count == 1, Self.equal(tokens[0], csrf) else {
            return Self.error(403, "csrf", "the page's token is missing or wrong: reload the page")
        }
        guard request.body.count <= Self.maxBody else { return Self.error(413, "too-large", "the request is too large") }
        return nil
    }

    /// Constant time in the token's length.
    static func equal(_ a: String, _ b: String) -> Bool {
        let x = Array(a.utf8), y = Array(b.utf8)
        guard x.count == y.count else { return false }
        return zip(x, y).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    static func split(_ uri: String) -> (String, [String: String]) {
        guard let q = uri.firstIndex(of: "?") else { return (uri, [:]) }
        var query: [String: String] = [:]
        for pair in uri[uri.index(after: q)...].split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1)
            guard let k = kv.first else { continue }
            let value = kv.count > 1 ? String(kv[1]).removingPercentEncoding ?? "" : ""
            // A repeated key is ambiguous: keep neither.
            if query[String(k)] != nil { query[String(k)] = "" } else { query[String(k)] = value }
        }
        return (String(uri[..<q]), query)
    }

    /// `Wed, 23 Dec 2026 14:02:05 GMT` (RFC 9110).
    static func httpDate(_ date: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "GMT")
        f.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
        return f.string(from: date)
    }
}

/// A PEM certificate's DER bytes.
enum PEMText {
    static func der(_ pem: String) -> [UInt8]? {
        let lines = pem.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard let begin = lines.firstIndex(of: "-----BEGIN CERTIFICATE-----"),
            let end = lines[begin...].firstIndex(of: "-----END CERTIFICATE-----")
        else { return nil }
        return Data(base64Encoded: lines[(begin + 1)..<end].joined()).map(Array.init)
    }
}
