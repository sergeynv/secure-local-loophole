// Header rewriting between the device and the upstream (docs/DESIGN.md 5, 10). Copied from smgw's
// SMGProxy/HeaderRewriter.swift, with the rewriting always on: SLL has no switch for it.
//
// Upstream-bound: hop-by-hop headers out (and every name `Connection` lists), the client's X-Forwarded-*, Forwarded
// and X-SLL-* out, then `Host: localhost:<upstream>`, `Origin` and a same-origin `Referer` rewritten to
// `http://localhost:<upstream>` (a foreign `Referer` is dropped rather than made to look same-origin), and
// X-Forwarded-Proto/For/Host added. Cookies pass through untouched. An admitted top-level navigation (GET or HEAD,
// `Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: document`) goes up with `Sec-Fetch-Site: none`, as a bookmark's would:
// the gate has already decided which sites may navigate here, and the upstream only ever sees its own origin, so a
// link from the home page on 8443 (same-site to the browser) isn't refused by a service that takes only `none` or
// `same-origin`. Every other request's Fetch Metadata goes up as it came.
// Client-bound: hop-by-hop out, framing left to NIO's encoder, and `Location` rewritten when it points at the
// upstream's own loopback origin. Nothing else is added, ever; in particular no cookie.

import NIOHTTP1

enum HeaderRewriter {
    /// Stripped both ways. `Upgrade` and `Connection` are put back for a WebSocket upgrade.
    static let hopByHop: Set<String> = [
        "connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
        "proxy-authorization", "proxy-authenticate",
    ]

    /// Lowercased, trimmed tokens of a comma-separated header (as `HTTPHeaders[canonicalForm:]` splits it).
    static func tokens(_ values: [Substring]) -> [String] {
        values.map { $0.trimmingASCIISpaces().lowercased() }.filter { !$0.isEmpty }
    }

    /// The request head as the upstream gets it.
    static func upstreamRequest(
        _ head: HTTPRequestHead, upstreamPort: Int, admission: Admission, clientIP: String?
    ) -> HTTPRequestHead {
        let upstreamOrigin = "http://localhost:\(upstreamPort)"
        let listed = Set(tokens(head.headers[canonicalForm: "connection"]))
        let hadLength = head.headers.first(name: "content-length")
        let wasChunked = tokens(head.headers[canonicalForm: "transfer-encoding"]) == ["chunked"]
        let navigation = isTopLevelNavigation(head) && !admission.isWebSocket

        var out = HTTPHeaders()
        for (name, value) in head.headers {
            let lower = name.lowercased()
            if hopByHop.contains(lower) || listed.contains(lower) { continue }
            if lower == "host" || lower == "content-length" || lower == "forwarded" { continue }
            if navigation, lower == "sec-fetch-site" { continue }
            if lower.hasPrefix("x-forwarded-") || lower.hasPrefix("x-sll-") { continue }
            if lower == "origin" {
                out.add(name: name, value: value.lowercased() == admission.origin ? upstreamOrigin : value)
                continue
            }
            if lower == "referer" {
                if let rewritten = rebase(referer: value, from: admission.origin, to: upstreamOrigin) {
                    out.add(name: name, value: rewritten)
                }
                continue
            }
            out.add(name: name, value: value)
        }
        out.replaceOrAdd(name: "Host", value: "localhost:\(upstreamPort)")
        if navigation { out.add(name: "Sec-Fetch-Site", value: "none") }

        // Framing: the decoder has already de-chunked the body; say how it's sent on.
        if let hadLength {
            out.add(name: "Content-Length", value: hadLength)
        } else if wasChunked {
            out.add(name: "Transfer-Encoding", value: "chunked")
        } else if [.POST, .PUT, .PATCH].contains(head.method) {
            out.add(name: "Content-Length", value: "0")
        }

        if admission.isWebSocket {
            out.add(name: "Connection", value: "Upgrade")
            out.add(name: "Upgrade", value: "websocket")
        } else {
            // One upstream connection per request (loopback, so it's cheap and simpler).
            out.add(name: "Connection", value: "close")
        }
        out.add(name: "X-Forwarded-Proto", value: admission.origin.hasPrefix("https:") ? "https" : "http")
        if let clientIP { out.add(name: "X-Forwarded-For", value: clientIP) }
        out.add(name: "X-Forwarded-Host", value: admission.authority)

        return HTTPRequestHead(version: .http1_1, method: head.method, uri: head.uri, headers: out)
    }

    /// A GET or HEAD that loads a document into a tab: `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`. A
    /// navigation into a frame (`iframe`, `embed`, …) isn't one.
    static func isTopLevelNavigation(_ head: HTTPRequestHead) -> Bool {
        guard head.method == .GET || head.method == .HEAD else { return false }
        return head.headers.first(name: "sec-fetch-mode")?.lowercased() == "navigate"
            && head.headers.first(name: "sec-fetch-dest")?.lowercased() == "document"
    }

    /// The response head as the client gets it. For a 101, `Upgrade` and `Connection` are kept.
    static func clientResponse(
        _ head: HTTPResponseHead, upstreamPort: Int, origin: String, closeAfter: Bool
    ) -> HTTPResponseHead {
        let isSwitch = head.status == .switchingProtocols
        let listed = Set(tokens(head.headers[canonicalForm: "connection"]))
        let chunked = !tokens(head.headers[canonicalForm: "transfer-encoding"]).isEmpty
        var out = HTTPHeaders()
        for (name, value) in head.headers {
            let lower = name.lowercased()
            if isSwitch, lower == "upgrade" || lower == "connection" { continue }  // re-added below
            if hopByHop.contains(lower) || listed.contains(lower) { continue }
            // A response with both is framed by Transfer-Encoding (RFC 9112 6.3): the length is wrong, drop it.
            if lower == "content-length", chunked { continue }
            if lower == "location" {
                out.add(name: name, value: rewriteLocation(value, upstreamPort: upstreamPort, origin: origin))
                continue
            }
            out.add(name: name, value: value)
        }
        if isSwitch {
            out.add(name: "Connection", value: "Upgrade")
            out.add(name: "Upgrade", value: head.headers.first(name: "upgrade") ?? "websocket")
        } else if closeAfter {
            out.add(name: "Connection", value: "close")
        }
        return HTTPResponseHead(version: .http1_1, status: head.status, headers: out)
    }

    /// `http://localhost:<up>/x` (or 127.0.0.1, [::1], or protocol-relative) becomes `<origin>/x`. Anything else,
    /// relative locations included, is left alone.
    static func rewriteLocation(_ value: String, upstreamPort: Int, origin: String) -> String {
        let lower = value.lowercased()
        for base in ["http://localhost", "http://127.0.0.1", "http://[::1]", "//localhost", "//127.0.0.1", "//[::1]"] {
            let prefix = "\(base):\(upstreamPort)"
            guard lower.hasPrefix(prefix) else { continue }
            let rest = value.dropFirst(prefix.count)
            if rest.isEmpty || rest.first == "/" || rest.first == "?" || rest.first == "#" {
                return origin + rest
            }
        }
        return value
    }

    /// A `Referer` from the gateway's own origin, moved onto `to` (path and query kept, fragment dropped); nil for one
    /// from anywhere else.
    static func rebase(referer: String, from origin: String, to newOrigin: String) -> String? {
        let lower = referer.lowercased()
        guard lower.hasPrefix(origin) else { return nil }
        let rest = referer.dropFirst(origin.count)
        guard rest.isEmpty || rest.first == "/" || rest.first == "?" || rest.first == "#" else { return nil }
        let withoutFragment = rest.prefix { $0 != "#" }
        return newOrigin + (withoutFragment.isEmpty ? "/" : withoutFragment)
    }
}

extension Substring {
    func trimmingASCIISpaces() -> Substring {
        var s = self
        while let f = s.first, f == " " || f == "\t" { s.removeFirst() }
        while let l = s.last, l == " " || l == "\t" { s.removeLast() }
        return s
    }
}
