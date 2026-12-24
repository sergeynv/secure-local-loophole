// The checks every request passes before it goes anywhere (docs/DESIGN.md 10), as a pure function. Adapted from smgw's
// SMGProxy/RequestGate.swift: no path blocklist, no read-only services, and `Host` names only the connection's own
// address.
//
// Order: the device (a removal takes effect at once), the request target (origin-form only: the engine is never a
// forward proxy), the Host, upgrades, Fetch Metadata and `Origin`, and the body.

import NIOHTTP1

/// What the gate decided about one request.
enum GateDecision: Equatable {
    /// Answered by the engine with an error page; the connection then closes.
    case refuse(HTTPResponseStatus, reason: String)
    /// Plain http on a service port: 301 to this URL; the connection then closes.
    case redirect(location: String)
    /// Let through.
    case admit(Admission)
}

/// What the rest of the exchange needs to know about an admitted request.
struct Admission: Equatable {
    /// `host:port` as the client addressed the listener, validated: for `X-Forwarded-Host` and the origin.
    let authority: String
    /// `https://<authority>` (`http://` on plain http).
    let origin: String
    /// A WebSocket upgrade the service allows.
    let isWebSocket: Bool
}

/// Everything the gate looks at besides the request head.
struct GateContext {
    let isTLS: Bool
    let mode: ClientCertificateMode
    let service: ServiceOptions
    /// Whether Fetch Metadata is enforced: on every required port; off on the setup port, whose plain-http page
    /// fetches its https probe cross-origin by design (docs/DESIGN.md 6) and whose responder checks its own POSTs.
    let enforceFetchMetadata: Bool
    let plainHTTP: PlainHTTPHandling
    /// The connection's local IP, as text: the one address `Host` may name.
    let localIP: String?
    /// The device list's answer for the connection's certificate, asked now; nil when there's no certificate.
    let authorization: DeviceAuthorization?
}

enum RequestGate {
    static func evaluate(_ head: HTTPRequestHead, _ c: GateContext) -> GateDecision {
        // 1. The device, on every request.
        if c.isTLS, c.mode == .required {
            switch c.authorization {
            case .authorized: break
            case .expired: return .refuse(.forbidden, reason: "device expired")
            case .unknown: return .refuse(.forbidden, reason: "device not enrolled")
            case nil: return .refuse(.forbidden, reason: "no client certificate")
            }
        }

        // 2. Origin-form targets only: no CONNECT, no absolute-form, no asterisk-form.
        if head.method == .CONNECT { return .refuse(.badRequest, reason: "CONNECT refused") }
        guard RequestTarget.checkedPath(head.uri) != nil else {
            return .refuse(.badRequest, reason: "not an origin-form target")
        }

        // 3. The Host must name this listener: its local address, and this port.
        let host = HostHeader.validated(head.headers, localIP: c.localIP, port: c.service.listenPort, isTLS: c.isTLS)

        if !c.isTLS {
            switch c.plainHTTP {
            case .redirectToHTTPS:
                // A foreign Host still gets a redirect, to the address the client actually reached.
                let authority = host ?? "\(c.localIP ?? "localhost"):\(c.service.listenPort)"
                return .redirect(location: "https://\(authority)\(head.uri)")
            case .refuse:
                return .refuse(.badRequest, reason: "plain http refused")
            case .local:
                break
            }
        }
        guard let authority = host else { return .refuse(.misdirectedRequest, reason: "Host names another server") }
        let origin = (c.isTLS ? "https://" : "http://") + authority

        // 4. Upgrades: WebSocket only, where the service allows it, over TLS, a GET, same-origin.
        let connectionTokens = HeaderRewriter.tokens(head.headers[canonicalForm: "connection"])
        let upgradeTokens = HeaderRewriter.tokens(head.headers[canonicalForm: "upgrade"])
        let isUpgrade = connectionTokens.contains("upgrade") && !upgradeTokens.isEmpty
        var isWebSocket = false
        if isUpgrade {
            guard upgradeTokens == ["websocket"] else { return .refuse(.badRequest, reason: "unsupported upgrade") }
            guard c.service.websocket, c.isTLS else {
                return .refuse(.forbidden, reason: "WebSocket not allowed for this service")
            }
            guard head.method == .GET else { return .refuse(.badRequest, reason: "WebSocket upgrade must be a GET") }
            guard head.headers["origin"].count == 1, head.headers.first(name: "origin")?.lowercased() == origin else {
                return .refuse(.forbidden, reason: "WebSocket from another origin")
            }
            isWebSocket = true
        }

        // 5. Fetch Metadata and `Origin`: cross-origin only as top-level GET navigations; everything else
        // same-origin.
        if c.enforceFetchMetadata, !isWebSocket, let refusal = FetchMetadata.refusal(head, origin: origin) {
            return .refuse(.forbidden, reason: refusal)
        }

        // 6. Framing and size.
        let transferEncodings = HeaderRewriter.tokens(head.headers[canonicalForm: "transfer-encoding"])
        if !transferEncodings.isEmpty, transferEncodings != ["chunked"] {
            return .refuse(.badRequest, reason: "unsupported transfer coding")
        }
        if let length = head.headers.first(name: "content-length").flatMap(Int.init), length > c.service.maxBodyBytes
        {
            return .refuse(.payloadTooLarge, reason: "request body too large")
        }

        return .admit(Admission(authority: authority, origin: origin, isWebSocket: isWebSocket))
    }
}

// MARK: The request target

enum RequestTarget {
    /// The path of an origin-form target, percent-decoded, or nil if the target must be refused: not origin-form
    /// (`//`, `*`, `http://…`), a `#`, a bad `%` escape, a backslash or control character, or a `.` or `..` segment
    /// (browsers resolve those before sending, so only something trying to confuse a path match sends them).
    static func checkedPath(_ target: String) -> String? {
        guard target.hasPrefix("/"), !target.hasPrefix("//"), !target.contains("#") else { return nil }
        let rawPath = target.prefix { $0 != "?" }
        guard let decoded = percentDecode(rawPath) else { return nil }
        for byte in decoded.utf8 where byte < 0x20 || byte == 0x7f || byte == UInt8(ascii: "\\") {
            return nil
        }
        let segments = decoded.split(separator: "/", omittingEmptySubsequences: false)
        if segments.contains(where: { $0 == "." || $0 == ".." }) { return nil }
        return decoded
    }

    /// Decodes every `%XX` once; nil on a malformed escape or bytes that aren't UTF-8.
    static func percentDecode(_ s: Substring) -> String? {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(s.utf8.count)
        var it = s.utf8.makeIterator()
        while let b = it.next() {
            if b == UInt8(ascii: "%") {
                guard let h = it.next(), let l = it.next(), let hi = hexValue(h), let lo = hexValue(l) else { return nil }
                bytes.append(hi << 4 | lo)
            } else {
                bytes.append(b)
            }
        }
        return String(validating: bytes, as: UTF8.self)
    }

    private static func hexValue(_ c: UInt8) -> UInt8? {
        switch c {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return c - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return c - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return c - UInt8(ascii: "A") + 10
        default: return nil
        }
    }
}

// MARK: Host

enum HostHeader {
    /// The request's `Host` as `host:port`, lowercase, if it names the connection's local address on this port; nil
    /// otherwise (missing, repeated, another host, another port). SLL has no host names: its certificates name
    /// addresses only. A `Host` without a port means 443 (80 on plain http), where SLL never listens, so it's refused.
    static func validated(_ headers: HTTPHeaders, localIP: String?, port: Int, isTLS: Bool) -> String? {
        let values = headers["host"]
        guard values.count == 1 else { return nil }
        let value = values[0].lowercased()
        let host: Substring
        let portText: Substring?
        if value.hasPrefix("[") {
            guard let close = value.firstIndex(of: "]") else { return nil }
            host = value[value.index(after: value.startIndex)..<close]
            let rest = value[value.index(after: close)...]
            if rest.isEmpty {
                portText = nil
            } else {
                guard rest.first == ":" else { return nil }
                portText = rest.dropFirst()
            }
        } else if let colon = value.lastIndex(of: ":") {
            host = value[..<colon]
            portText = value[value.index(after: colon)...]
        } else {
            host = value[...]
            portText = nil
        }
        let defaultPort = isTLS ? 443 : 80
        let givenPort: Int
        if let portText {
            guard let p = Int(portText), String(p) == portText else { return nil }
            givenPort = p
        } else {
            givenPort = defaultPort
        }
        guard givenPort == port else { return nil }
        let hostString = String(host)
        guard let localIP, hostString == localIP.lowercased() else { return nil }
        return value.hasPrefix("[") ? "[\(hostString)]:\(port)" : "\(hostString):\(port)"
    }
}

// MARK: Fetch Metadata

enum FetchMetadata {
    /// Why a request fails the Fetch Metadata rules (docs/DESIGN.md 10), or nil if it passes.
    ///
    /// - GET or HEAD with `Sec-Fetch-Mode: navigate` to a document: any `Sec-Fetch-Site` (links from other sites and
    ///   apps work). A navigation into a frame from another site doesn't count as top-level.
    /// - Anything else: `Sec-Fetch-Site` must be `same-origin` or `none`, or absent (not a browser); and `Origin`,
    ///   when present, must be this origin.
    static func refusal(_ head: HTTPRequestHead, origin: String) -> String? {
        let site = head.headers.first(name: "sec-fetch-site")?.lowercased()
        let mode = head.headers.first(name: "sec-fetch-mode")?.lowercased()
        let dest = head.headers.first(name: "sec-fetch-dest")?.lowercased()
        let sameOrigin = site == nil || site == "same-origin" || site == "none"

        if head.method == .GET || head.method == .HEAD, mode == "navigate" {
            if sameOrigin || dest == nil || dest == "document" { return nil }
            return "navigation into a frame from another origin"
        }
        // The log gets the header's value only when it's one of the four the standard defines.
        guard sameOrigin else { return site == "same-site" ? "same-site request" : "cross-site request" }
        let origins = head.headers["origin"]
        if origins.count > 1 { return "repeated Origin" }
        if let given = origins.first, given.lowercased() != origin { return "foreign Origin" }
        return nil
    }
}
