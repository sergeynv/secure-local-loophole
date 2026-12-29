// Home on 8443 (docs/DESIGN.md 9), at each trusted address: what a signed-in device may open, built from the Host it
// used. Adapted from smgw's SMGWeb/HomeResponder.swift: every service that's on answers at every trusted address; the
// page offers every CA's profile over HTTPS, so a device picks up a CA made later without a QR code or a fingerprint
// to compare; no refusal pages (a device the list doesn't take fails the handshake).
//
//   GET /                      the index: this device and its certificate's expiry (a warning 30 days ahead), the
//                              services that are on, linked at the host the device used, every current address, every
//                              CA's profile
//   GET /ca/<n>.mobileconfig   CA n's profile, over this https connection
//   anything else              404
//
// The engine has checked the certificate against the device list, the Host, the target, Origin and Fetch Metadata.
// No script at all: a static page. What it lists comes from the daemon's board, published at every recompute; the
// device's own entry from the device list, read at each request.

import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOHTTP1
import SLLCerts
import SLLCore
import SLLProxy

/// One service the home page lists: on, with the addresses its listeners are open at now.
public struct HomeEntry: Sendable, Equatable {
    public var name: String
    public var port: Int
    public var addresses: [IPv4Address]

    public init(name: String, port: Int, addresses: [IPv4Address]) {
        self.name = name
        self.port = port
        self.addresses = addresses
    }
}

/// What the home page lists, as the daemon knows it now.
public struct HomeSnapshot: Sendable {
    public var hostLabel: String
    public var port: Int
    /// The services that are on.
    public var services: [HomeEntry]
    /// Where home answers now: every trusted address with a listener open.
    public var addresses: [IPv4Address]
    /// Every active CA, with its profile.
    public var cas: [SetupCA]

    public init(hostLabel: String, port: Int = Ports.home, services: [HomeEntry], addresses: [IPv4Address], cas: [SetupCA]) {
        self.hostLabel = hostLabel
        self.port = port
        self.services = services
        self.addresses = addresses
        self.cas = cas
    }
}

/// The daemon publishes the snapshot here; the responder reads it on the event loops, under a lock, never blocking.
public final class HomeBoard: Sendable {
    private let box = NIOLockedValueBox<HomeSnapshot?>(nil)

    public init() {}

    public func publish(_ snapshot: HomeSnapshot?) { box.withLockedValue { $0 = snapshot } }

    public var snapshot: HomeSnapshot? { box.withLockedValue { $0 } }
}

/// A device as its home page describes it.
public struct HomeDevice: Sendable, Equatable {
    public var name: String
    public var model: String
    /// The certificate's notAfter.
    public var notAfter: Date

    public init(name: String, model: String, notAfter: Date) {
        self.name = name
        self.model = model
        self.notAfter = notAfter
    }
}

/// The device list's side: a device by its id, from memory.
public protocol HomeDevices: Sendable {
    func homeDevice(id: String) -> HomeDevice?
}

public struct HomeResponder: LocalResponder {
    let board: HomeBoard
    let devices: any HomeDevices
    let assets: WebAssets
    let now: @Sendable () -> Date
    /// The time zone its dates are written in: the Mac's, which a device on its network shares. The page has no script,
    /// so it can't use the device's own.
    let timeZone: TimeZone

    /// How far ahead the page warns of the certificate's expiry (docs/DESIGN.md 7).
    public static let expiryWarning: TimeInterval = 30 * 86400

    public init(
        board: HomeBoard, devices: any HomeDevices, assets: WebAssets, now: @escaping @Sendable () -> Date = { Date() },
        timeZone: TimeZone = .current
    ) {
        self.board = board
        self.devices = devices
        self.assets = assets
        self.now = now
        self.timeZone = timeZone
    }

    public func respond(to request: LocalRequest, on eventLoop: any EventLoop) -> EventLoopFuture<LocalResponse> {
        eventLoop.makeSucceededFuture(answer(request))
    }

    func answer(_ request: LocalRequest) -> LocalResponse {
        let snapshot = board.snapshot
        // The engine admits only enrolled devices here; anything else is refused all the same.
        guard request.isTLS, let device = request.device else {
            return message(.forbidden, title: "Not signed in", "<p>This page needs this device's certificate.</p>", snapshot)
        }
        guard let snapshot else {
            return message(.serviceUnavailable, title: "Not ready", "<p>The Mac isn't serving right now. Try again soon.</p>", nil)
        }
        let path = RequestTarget(request.head.uri).path
        if path == "/" {
            guard request.isGetOrHead else { return Reply.methodNotAllowed("GET, HEAD") }
            return Reply.html(.ok, page(request, device, snapshot), csp: Reply.staticPageCSP(assets))
        }
        if let n = Self.caNumber(inPath: path), let ca = snapshot.cas.first(where: { $0.number == n }) {
            guard request.isGetOrHead else { return Reply.methodNotAllowed("GET, HEAD") }
            return Reply.profile(ca.profile, filename: "sll-ca-\(ca.number).mobileconfig")
        }
        return message(.notFound, title: "Not found", Pages.notFound, snapshot)
    }

    /// `n` of `/ca/<n>.mobileconfig`: decimal digits, no leading zero.
    static func caNumber(inPath path: String) -> Int? {
        let prefix = "/ca/", suffix = ".mobileconfig"
        guard path.hasPrefix(prefix), path.hasSuffix(suffix), path.count > prefix.count + suffix.count else { return nil }
        let digits = path.dropFirst(prefix.count).dropLast(suffix.count)
        guard digits.count <= 6, digits.allSatisfy({ $0.isASCII && $0.isNumber }), digits.first != "0" else { return nil }
        return Int(digits)
    }

    // MARK: The index

    func page(_ request: LocalRequest, _ identity: DeviceIdentity, _ snapshot: HomeSnapshot) -> String {
        let now = self.now()
        let host = ClientAuthority(origin: request.origin)?.host ?? request.localIP ?? "localhost"
        let here = request.localIP.flatMap { try? IPv4Address($0) }
        let details = devices.homeDevice(id: identity.id)

        func link(_ port: Int) -> String { "https://\(host):\(port)/" }
        func row(_ e: HomeEntry) -> Markup {
            if let here, e.addresses.contains(here) {
                return "<li><a href=\"\(link(e.port))\">\(e.name) <span class=\"off\">:\(e.port)</span></a></li>"
            }
            let elsewhere = e.addresses.isEmpty ? "not open now" : "open at " + e.addresses.map(\.description).joined(separator: ", ")
            return "<li><span class=\"item off\">\(e.name) :\(e.port), \(elsewhere)</span></li>"
        }
        let services: Markup = snapshot.services.isEmpty
            ? "<p class=\"off\">No service is on. Switch one on from the Mac: <b>localhost:9171</b>.</p>"
            : "<ul class=\"links\">\(Markup.join(snapshot.services.map(row)))</ul>"

        var expiry = Markup.empty
        var warning = Markup.empty
        if let details {
            expiry = " Its certificate expires \(Self.day(details.notAfter, in: timeZone))."
            let left = details.notAfter.timeIntervalSince(now)
            if left < Self.expiryWarning {
                let days = max(0, Int((left / 86400).rounded(.down)))
                warning = """
                    <p class="card warn">It expires in \(days) \(days == 1 ? "day" : "days"). Before then, set this device \
                    up again from the Mac: <b>localhost:9171</b> › Devices › Add a device.</p>
                    """
            }
        }

        let addresses: Markup = snapshot.addresses.isEmpty
            ? "<p class=\"off\">None right now.</p>"
            : "<ul class=\"links\">" + Markup.join(snapshot.addresses.map { a in
                a == here
                    ? "<li><span class=\"item\">\(a.description) <span class=\"off\">(this one)</span></span></li>"
                    : "<li><a href=\"https://\(a.description):\(snapshot.port)/\">\(a.description)</a></li>"
            }) + "</ul>"

        return assets.homePage.render([
            "css": Markup(html: assets.css),
            "hostLabel": .text(snapshot.hostLabel),
            "deviceName": .text(details?.name ?? identity.name),
            "expiry": expiry,
            "expiryWarning": warning,
            "services": services,
            "addresses": addresses,
            "cas": cas(snapshot, here: here),
        ])
    }

    /// Every CA's profile, as a download over this connection. The one this address is under is installed already;
    /// the others are for the Mac's other networks.
    func cas(_ snapshot: HomeSnapshot, here: IPv4Address?) -> Markup {
        guard !snapshot.cas.isEmpty else { return .empty }
        let items = snapshot.cas.map { ca -> Markup in
            let mine = here.map(ca.covers) ?? false
            return """
                <li><a class="button secondary" href="/ca/\(ca.number).mobileconfig">Download \(ca.name)</a>\
                <span class="note">For the addresses \(ca.rangesText)\(mine ? Markup(stringLiteral: ": this address's, installed already") : .empty)</span></li>
                """
        }
        return """
            <h2>Certificate authorities</h2>
            <p>Each network the Mac trusts is under one of these. A device needs each one it uses: install any it's \
            missing, then turn on its trust in <span class="path">Settings › General › About › Certificate Trust \
            Settings</span>. They come over this secure connection, so there's no fingerprint to compare.</p>
            <ul class="downloads">\(Markup.join(items))</ul>
            """
    }

    /// A day as the admin page writes one, DD/MM/YYYY ("25/12/2026"), in `zone`: written out here, so no locale can
    /// change it.
    static func day(_ date: Date, in zone: TimeZone) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        let c = calendar.dateComponents([.year, .month, .day], from: date)
        func digits(_ n: Int?, _ width: Int) -> String {
            let s = String(n ?? 0)
            return String(repeating: "0", count: max(0, width - s.count)) + s
        }
        return "\(digits(c.day, 2))/\(digits(c.month, 2))/\(digits(c.year, 4))"
    }

    private func message(_ status: HTTPResponseStatus, title: String, _ body: Markup, _ snapshot: HomeSnapshot?) -> LocalResponse {
        Reply.html(
            status, assets.message(title: title, body: body, hostLabel: snapshot?.hostLabel), csp: Reply.staticPageCSP(assets))
    }
}
