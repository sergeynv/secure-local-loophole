// The setup listener, 9171 on the QR's address (docs/DESIGN.md 6, 10): one responder for its plain-http and https
// halves. It's a listener of its own, never the admin page's (127.0.0.1:9171): nothing here is chosen by Host. Adapted
// from smgw's SMGWeb/SetupResponder.swift: the CA covering the setup's address, the other CAs offered over https, the
// issuer instead of a signer and a store, and SLL's wording.
//
//   http    GET /setup/                     the setup page: the covering CA's name, ranges and fingerprint, the steps
//           GET /setup/setup.js             the trust probe's script
//           GET /setup/ca.mobileconfig      the covering CA's profile               (event: ca-downloaded; notes who)
//   https   GET /setup/probe                200 {"ca_sha256"}, CORS for the http page only
//           any request                     from an address that downloaded the CA profile:   (event: ca-trusted)
//           GET /enroll/                    the enroll page, with its CSRF token and the other CAs
//           GET /enroll/enroll.js           its script
//           GET /enroll/ca/<n>.mobileconfig a CA's profile, under the CA the device already trusts
//           POST /enroll/redeem             {code, name, model} ─► {ticket, profile, status, profile_name} or {error};
//                                           nothing issued yet: the Mac's setup window asks Approve or Reject
//           GET /enroll/profile?t=          the identity profile, once, to the address that redeemed, once approved;
//                                           409 before, 410 after
//           GET /enroll/status?t=           {approved, ready, fetched, installed}; 410 {"error":"rejected"} or
//                                           {"error":"not_approved"} when the Mac said no or didn't answer
//   both    anything else                   404
//
// The engine has checked the Host and the target, and the certificate if one was presented (the setup listener asks
// for one without requiring it). It doesn't apply Fetch Metadata here, since the http page's probe is cross-origin by
// design, so the POST is checked here: JSON, the page's CSRF token, `Origin` equal to this origin, and
// `Sec-Fetch-Site: same-origin` when sent. The ticket travels in the query, which the engine's log never records; the
// code travels only in the POST's body, and no answer repeats it.

import Foundation
import NIOCore
import NIOHTTP1
import SLLCerts
import SLLCore
import SLLProxy

public struct SetupResponder: LocalResponder {
    public let setup: EnrollmentSetup
    /// The device list, to name an old certificate a re-enrolling device presents. Nil: such a device is still told to
    /// remove its old profile, without a name.
    let authorizer: (any DeviceAuthorizer)?
    let assets: WebAssets

    /// Redemption bodies are tiny: `{"code": 22 characters, "name": at most 40, "model"}`.
    static let maxRedeemBody = 1024

    public init(setup: EnrollmentSetup, authorizer: (any DeviceAuthorizer)?, assets: WebAssets) throws {
        self.setup = setup
        self.authorizer = authorizer
        self.assets = assets
    }

    /// The setup listener: a client certificate asked for, not required; plain http answered here too; small bodies.
    /// `tls` is the server certificate of the CA covering the setup's address.
    public func listenerConfiguration(tls: GatewayTLSIdentity, port: Int = Ports.setup) -> ListenerConfiguration {
        var service = ServiceOptions(name: "setup", listenPort: port, target: .local(self))
        service.maxBodyBytes = 4096
        return ListenerConfiguration(service: service, clientCertificates: .optional, plainHTTP: .local(self), tls: tls)
    }

    public func respond(to request: LocalRequest, on eventLoop: any EventLoop) -> EventLoopFuture<LocalResponse> {
        let target = RequestTarget(request.head.uri)
        // Only the setup's current address answers: a listener left elsewhere (the setup moved) serves nothing useful.
        guard let view = setup.view(), request.localIP == view.address.description else {
            return eventLoop.makeSucceededFuture(page(.notFound, title: "No setup is running", Pages.noSetup, nil))
        }
        if request.isTLS {
            setup.noteTrusted(from: request.remoteIP ?? "?")
            // The new certificate, back on this listener: a sign-in like any other.
            if request.device != nil, let fingerprint = request.client.fingerprint,
                let sha = try? SHA256Fingerprint(bytes: fingerprint.bytes)
            {
                setup.certificateSeen(sha, port: request.localAddress?.port ?? Ports.setup)
            }
            return secure(request, target, view, on: eventLoop)
        }
        return eventLoop.makeSucceededFuture(plain(request, target, view))
    }

    // MARK: Plain http

    private func plain(_ request: LocalRequest, _ target: RequestTarget, _ view: EnrollmentSetup.View) -> LocalResponse {
        switch target.path {
        case "/setup/", "/setup/setup.js", "/setup/ca.mobileconfig":
            guard request.isGetOrHead else { return Reply.methodNotAllowed("GET, HEAD") }
        default:
            return page(.notFound, title: "Not found", Pages.notFound, view)
        }
        if let closed = view.closed { return closedPage(request, closed, view) }
        switch target.path {
        case "/setup/":
            guard !view.redeemed else { return page(.gone, title: "This code has been used", Pages.used, view) }
            return setupPage(request, view)
        case "/setup/setup.js":
            return Reply.script(assets.setupScript)
        default:
            if request.head.method == .GET { setup.noteCADownloaded(from: request.remoteIP ?? "?") }
            return Reply.profile(view.ca.profile, filename: "sll-ca-\(view.ca.number).mobileconfig")
        }
    }

    private func setupPage(_ request: LocalRequest, _ view: EnrollmentSetup.View) -> LocalResponse {
        let html = assets.setupPage.render([
            "css": Markup(html: assets.css),
            "hostLabel": .text(view.context.hostLabel),
            "caName": .text(view.ca.name),
            "caRanges": .text(view.ca.rangesText),
            "fingerprint": .text(view.ca.fingerprint.grouped),
        ])
        // The probe is the one place the page may connect: this host and port, over https.
        let secureOrigin = "https" + request.origin.drop { $0 != ":" }
        let csp = "default-src 'none'; script-src 'self'; style-src \(assets.cssHashSource); connect-src \(secureOrigin); "
            + "img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        return Reply.html(.ok, html, csp: csp)
    }

    // MARK: https

    private func secure(
        _ request: LocalRequest, _ target: RequestTarget, _ view: EnrollmentSetup.View, on eventLoop: any EventLoop
    ) -> EventLoopFuture<LocalResponse> {
        let done = { (r: LocalResponse) in eventLoop.makeSucceededFuture(r) }
        switch target.path {
        case "/setup/probe":
            guard request.isGetOrHead else { return done(Reply.methodNotAllowed("GET, HEAD")) }
            // Readable by the http page of this same host and port, and by nothing else.
            let plainOrigin = "http" + request.origin.drop { $0 != ":" }
            let cors: HTTPHeaders = ["Access-Control-Allow-Origin": plainOrigin, "Vary": "Origin"]
            var r = view.closed == nil
                ? Reply.json(.ok, ["ca_sha256": view.ca.fingerprint.hex], extra: cors)
                : Reply.json(.gone, ["error": "closed"], extra: cors)
            r.headers.remove(name: "Cross-Origin-Resource-Policy")
            return done(r)
        case "/enroll/":
            guard request.isGetOrHead else { return done(Reply.methodNotAllowed("GET, HEAD")) }
            if let closed = view.closed { return done(closedPage(request, closed, view)) }
            return done(enrollPage(request, view))
        case "/enroll/enroll.js":
            guard request.isGetOrHead else { return done(Reply.methodNotAllowed("GET, HEAD")) }
            return done(Reply.script(assets.enrollScript))
        case "/enroll/redeem":
            guard request.head.method == .POST else { return done(Reply.methodNotAllowed("POST")) }
            return redeem(request, view, on: eventLoop)
        case "/enroll/profile":
            // Only a GET takes the profile: a HEAD mustn't spend the ticket, and nothing else is a download.
            guard request.head.method == .GET else { return done(Reply.methodNotAllowed("GET")) }
            return done(profile(request, target, view))
        case "/enroll/status":
            guard request.isGetOrHead else { return done(Reply.methodNotAllowed("GET, HEAD")) }
            guard Self.sameOriginOrUnmarked(request) else { return done(Reply.error(.forbidden, "origin")) }
            switch setup.ticketStatus(target.query["t"] ?? "") {
            case .status(let status): return done(Reply.json(.ok, status))
            case .ended(.rejected): return done(Reply.error(.gone, "rejected"))
            case .ended(.notApproved): return done(Reply.error(.gone, "not_approved"))
            case .ended, .unknown: return done(Reply.error(.notFound, "closed"))
            }
        default:
            if let number = Self.caNumber(inPath: target.path), let ca = view.context.ca(number: number) {
                guard request.isGetOrHead else { return done(Reply.methodNotAllowed("GET, HEAD")) }
                if let closed = view.closed { return done(closedPage(request, closed, view)) }
                return done(Reply.profile(ca.profile, filename: "sll-ca-\(ca.number).mobileconfig"))
            }
            return done(page(.notFound, title: "Not found", Pages.notFound, view))
        }
    }

    /// `n` of `/enroll/ca/<n>.mobileconfig`: decimal digits, no leading zero.
    static func caNumber(inPath path: String) -> Int? {
        let prefix = "/enroll/ca/", suffix = ".mobileconfig"
        guard path.hasPrefix(prefix), path.hasSuffix(suffix), path.count > prefix.count + suffix.count else { return nil }
        let digits = path.dropFirst(prefix.count).dropLast(suffix.count)
        guard digits.count <= 6, digits.allSatisfy({ $0.isASCII && $0.isNumber }), digits.first != "0" else { return nil }
        return Int(digits)
    }

    private func enrollPage(_ request: LocalRequest, _ view: EnrollmentSetup.View) -> LocalResponse {
        let context = view.context
        let old = oldIdentity(request, view)
        let oldName = old?.name
        let html = assets.enrollPage.render([
            "css": Markup(html: assets.css),
            "csrf": .text(view.csrf),
            "hostLabel": .text(context.hostLabel),
            "oldHidden": old == nil ? " hidden" : .empty,
            "oldAs": oldName.map { " (as \($0))" as Markup } ?? .empty,
            "oldProfileName": .text(context.identityProfileName(deviceName: oldName)),
            "profileName": .text(context.identityProfileName(deviceName: nil)),
            "homeURL": .text(homeURL(request, view)),
            "otherCAs": otherCAs(view),
        ])
        let csp = "default-src 'none'; script-src 'self'; style-src \(assets.cssHashSource); connect-src 'self'; "
            + "img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        return Reply.html(.ok, html, csp: csp)
    }

    /// The Mac's other CAs, each a download over this https connection: no fingerprint to compare. Empty when the
    /// covering CA is the only one. The script shows the section once the device has its certificate.
    private func otherCAs(_ view: EnrollmentSetup.View) -> Markup {
        let others = view.context.cas.filter { $0.number != view.ca.number }
        guard !others.isEmpty else { return .empty }
        let items = others.map { ca -> Markup in
            """
            <li><a class="button secondary" href="/enroll/ca/\(ca.number).mobileconfig">Download \(ca.name)</a>\
            <span class="note">For the addresses \(ca.rangesText)</span></li>
            """
        }
        return """
            <section id="others" hidden>
            <h2>This Mac's other networks</h2>
            <p>This Mac has \(others.count == 1 ? "another certificate authority" : "other certificate authorities"), \
            for networks it trusts elsewhere. Install \(others.count == 1 ? "it" : "each") now, so the Mac's pages open \
            there too. They come over this secure connection, so there's no fingerprint to compare.</p>
            <ul class="downloads">\(Markup.join(items))</ul>
            <p>For each one: open <span class="path">Settings › General › VPN &amp; Device Management</span> and tap \
            Install, then turn on its trust in <span class="path">Settings › General › About › Certificate Trust \
            Settings</span>.</p>
            </section>
            """
    }

    /// A certificate from this Mac's device signer that the device presented on the setup listener, other than the one
    /// this setup issued: an old identity profile is still installed. Its id and name, when the device list knows it.
    private func oldIdentity(_ request: LocalRequest, _ view: EnrollmentSetup.View) -> (id: String?, name: String?)? {
        guard let fingerprint = request.client.fingerprint else { return nil }
        if let new = view.newDevice, new.bytes == fingerprint.bytes { return nil }
        if let device = request.device { return (device.id, device.name) }
        switch authorizer?.authorization(forCertificateSHA256: fingerprint, at: setup.now()) {
        case .authorized(let d)?, .expired(let d)?: return (d.id, d.name)
        case .unknown?, nil: return (nil, nil)
        }
    }

    /// Home at the host the device used: `https://<that host>:<home port>/`.
    private func homeURL(_ request: LocalRequest, _ view: EnrollmentSetup.View) -> String {
        let host = ClientAuthority(origin: request.origin)?.host ?? request.localIP ?? view.address.description
        return "https://\(host):\(view.context.homePort)/"
    }

    // MARK: Redemption

    private struct RedeemBody: Decodable {
        let code: String
        let name: String?
        let model: String?
    }

    private struct Redeemed: Encodable {
        let ticket: String
        let profile: String
        let status: String
        let profileName: String

        enum CodingKeys: String, CodingKey {
            case ticket, profile, status
            case profileName = "profile_name"
        }
    }

    private func redeem(
        _ request: LocalRequest, _ view: EnrollmentSetup.View, on eventLoop: any EventLoop
    ) -> EventLoopFuture<LocalResponse> {
        let refuse = { (status: HTTPResponseStatus, code: String) in
            eventLoop.makeSucceededFuture(Reply.error(status, code))
        }
        // Cross-origin defences first: nothing below looks at a code until the request is the page's own.
        if let refusal = Self.postRefusal(request, csrf: view.csrf) { return refuse(refusal.0, refusal.1) }
        guard request.body.readableBytes <= Self.maxRedeemBody else { return refuse(.payloadTooLarge, "too-large") }
        guard let body = try? JSONDecoder().decode(RedeemBody.self, from: Data(request.body.readableBytesView)) else {
            return refuse(.badRequest, "malformed")
        }
        let model = body.model ?? "iPad"
        guard model == "iPad" || model == "iPhone" else { return refuse(.badRequest, "model") }
        let cleaned = CertificateName.sanitize(body.name ?? "")
        let name = cleaned.isEmpty ? model : cleaned
        let attempt = EnrollmentSetup.RedeemAttempt(
            code: body.code, name: name, model: model, from: request.remoteIP ?? "?",
            replaces: oldIdentity(request, view)?.id)
        switch setup.redeem(attempt) {
        case .redeemed(let redeemed):
            let query = "?t=\(redeemed.ticket)"
            return eventLoop.makeSucceededFuture(Reply.json(.ok, Redeemed(
                ticket: redeemed.ticket, profile: "/enroll/profile" + query, status: "/enroll/status" + query,
                profileName: redeemed.profileName)))
        case .refused(let refusal):
            switch refusal {
            case .busy: return refuse(.tooManyRequests, refusal.rawValue)
            case .failed: return refuse(.internalServerError, refusal.rawValue)
            case .wrong, .used, .expired, .closed: return refuse(.forbidden, refusal.rawValue)
            }
        }
    }

    /// Why a POST isn't the enroll page's own, or nil: JSON, `Origin` equal to this origin (a browser always sends it
    /// on a POST), Fetch Metadata saying same-origin when present, and the page's CSRF token.
    static func postRefusal(_ request: LocalRequest, csrf: String) -> (HTTPResponseStatus, String)? {
        let types = request.header("content-type")
        guard types.count == 1,
            types[0].split(separator: ";").first?.trimmingCharacters(in: .whitespaces).lowercased() == "application/json"
        else { return (.unsupportedMediaType, "content-type") }
        let origins = request.header("origin")
        guard origins.count == 1, origins[0].lowercased() == request.origin else { return (.forbidden, "origin") }
        guard sameOriginOrUnmarked(request) else { return (.forbidden, "origin") }
        let tokens = request.header("x-sll-csrf")
        guard tokens.count == 1, Token.equal(tokens[0], csrf) else { return (.forbidden, "csrf") }
        return nil
    }

    /// `Sec-Fetch-Site` is absent or `same-origin`.
    static func sameOriginOrUnmarked(_ request: LocalRequest) -> Bool {
        let sites = request.header("sec-fetch-site")
        return sites.isEmpty || (sites.count == 1 && sites[0].lowercased() == "same-origin")
    }

    // MARK: The identity profile

    private func profile(_ request: LocalRequest, _ target: RequestTarget, _ view: EnrollmentSetup.View) -> LocalResponse {
        // A tap on the page's own Download link: same-origin, or a typed URL.
        let sites = request.header("sec-fetch-site").map { $0.lowercased() }
        guard sites.isEmpty || sites == ["same-origin"] || sites == ["none"] else {
            return page(.forbidden, title: "Download refused", Pages.profileNotFound, view)
        }
        switch setup.takeProfile(ticket: target.query["t"] ?? "", from: request.remoteIP ?? "?") {
        case .profile(let data):
            return Reply.profile(data, filename: "sll-device.mobileconfig")
        case .notReady:
            return page(.conflict, title: "Not approved yet", Pages.notReady, view)
        case .gone:
            return page(.gone, title: "Already downloaded", Pages.profileGone, view)
        case .closed:
            return page(.gone, title: "This setup has ended", Pages.closed, view)
        case .notFound:
            return page(.notFound, title: "Download not found", Pages.profileNotFound, view)
        }
    }

    // MARK: Pages

    private func closedPage(_ request: LocalRequest, _ reason: SetupCloseReason, _ view: EnrollmentSetup.View)
        -> LocalResponse
    {
        let ended = "This setup has ended"
        switch reason {
        case .enrolled:
            return page(.gone, title: "This setup is done", Pages.enrolledDone(homeURL(request, view)), view)
        case .expired: return page(.gone, title: "This setup has expired", Pages.expired, view)
        case .tooManyWrongCodes: return page(.gone, title: ended, Pages.tooManyWrong, view)
        case .networkUntrusted: return page(.gone, title: ended, Pages.networkUntrusted, view)
        case .casChanged: return page(.gone, title: ended, Pages.casChanged, view)
        case .enrollmentFailed: return page(.gone, title: ended, Pages.failed, view)
        case .rejected: return page(.gone, title: ended, Pages.rejected, view)
        case .notApproved: return page(.gone, title: ended, Pages.notApproved, view)
        case .cancelled, .windowClosed, .replaced: return page(.gone, title: ended, Pages.cancelled, view)
        case .profileNotFetched, .noSignIn: return page(.gone, title: ended, Pages.timedOut, view)
        }
    }

    private func page(_ status: HTTPResponseStatus, title: String, _ body: Markup, _ view: EnrollmentSetup.View?)
        -> LocalResponse
    {
        Reply.html(status, assets.message(title: title, body: body, hostLabel: view?.context.hostLabel),
                   csp: Reply.staticPageCSP(assets))
    }
}

/// The short texts of the device's pages, in short plain sentences.
enum Pages {
    static let startOnMac: Markup = "<p>Start a new one on the Mac: <b>localhost:9171</b> › Devices › Add a device.</p>"
    static let noSetup: Markup = "<p>No device setup is running on this Mac.</p>" + startOnMac
    static let notFound: Markup = "<p>There's nothing here.</p>"
    static let expired: Markup = "<p>This setup's code was valid for 10 minutes, and that time has passed.</p>" + startOnMac
    static let cancelled: Markup = "<p>This setup was closed on the Mac.</p>" + startOnMac
    static let timedOut: Markup = "<p>This setup waited too long for the next step, and timed out.</p>" + startOnMac
    static let tooManyWrong: Markup = "<p>Too many wrong codes were tried, so the setup closed.</p>" + startOnMac
    static let networkUntrusted: Markup = "<p>The Mac no longer trusts this network, so the setup closed.</p>"
        + startOnMac
    static let casChanged: Markup = "<p>The Mac's certificate authorities changed, so the setup closed.</p>" + startOnMac
    static let failed: Markup = "<p>Something went wrong on the Mac.</p>" + startOnMac
    static let closed: Markup = "<p>This setup was closed on the Mac, or it timed out.</p>" + startOnMac
    static let rejected: Markup = "<p>The Mac rejected this device, so the setup closed.</p>" + startOnMac
    static let notApproved: Markup = "<p>Nobody approved this device on the Mac within 5 minutes, so the setup closed.</p>"
        + startOnMac
    static let notReady: Markup = """
        <p>This device's certificate isn't ready: approve the device in the setup window on the Mac first.</p>\
        <p>Then go back to the setup page on this device and tap Download.</p>
        """
    static let used: Markup = """
        <p>This setup's code has already been used.</p>\
        <p>If that wasn't you, choose Reject in the setup window on the Mac. If it was approved already, remove the \
        device there: <b>localhost:9171</b> › Devices › Remove.</p>
        """
    static let profileGone: Markup = """
        <p>This device's certificate was already downloaded. It can be downloaded only once.</p>\
        <p>If it didn't install, start a new setup on the Mac: <b>localhost:9171</b> › Devices › Add a device.</p>
        """
    static let profileNotFound: Markup = """
        <p>This download link isn't valid here.</p>\
        <p>Open it from the setup page on this device, or start a new setup on the Mac.</p>
        """

    static func enrolledDone(_ homeURL: String) -> Markup {
        "<p>This device is set up.</p><p><a class=\"button\" href=\"\(homeURL)\">Open home</a></p>"
    }
}
