// How the device pages answer: the headers every response carries, and small helpers for the request target, tokens
// and comparisons. Copied from smgw's SMGWeb/Replies.swift.
//
// Every response: `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
// `X-Frame-Options: DENY`, and a CSP that allows only what that page needs (no inline script, no framing, no forms
// posting elsewhere). The engine adds framing and never lets a responder set a cookie.

import Crypto
import Foundation
import NIOCore
import NIOHTTP1
import SLLCerts
import SLLProxy

enum Reply {
    /// The CSP of a page without scripts.
    static func staticPageCSP(_ assets: WebAssets) -> String {
        "default-src 'none'; style-src \(assets.cssHashSource); img-src 'none'; base-uri 'none'; form-action 'none'; "
            + "frame-ancestors 'none'"
    }

    static func headers(contentType: String, csp: String) -> HTTPHeaders {
        [
            "Content-Type": contentType,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Content-Security-Policy": csp,
        ]
    }

    static func html(_ status: HTTPResponseStatus, _ page: String, csp: String) -> LocalResponse {
        LocalResponse(
            status: status, headers: headers(contentType: "text/html; charset=utf-8", csp: csp),
            body: ByteBuffer(string: page))
    }

    static func script(_ source: String) -> LocalResponse {
        LocalResponse(
            status: .ok, headers: headers(contentType: "text/javascript; charset=utf-8", csp: "default-src 'none'"),
            body: ByteBuffer(string: source))
    }

    static func json(_ status: HTTPResponseStatus, _ value: some Encodable, extra: HTTPHeaders = [:]) -> LocalResponse {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = (try? encoder.encode(value)) ?? Data("{}".utf8)
        var h = headers(contentType: "application/json", csp: "default-src 'none'; frame-ancestors 'none'")
        h.add(contentsOf: extra)
        return LocalResponse(status: status, headers: h, body: ByteBuffer(bytes: data))
    }

    static func error(_ status: HTTPResponseStatus, _ code: String) -> LocalResponse {
        json(status, ["error": code])
    }

    /// A configuration profile, as a download.
    static func profile(_ data: Data, filename: String) -> LocalResponse {
        var h = headers(contentType: Profiles.contentType, csp: "default-src 'none'")
        h.add(name: "Content-Disposition", value: "attachment; filename=\"\(filename)\"")
        return LocalResponse(status: .ok, headers: h, body: ByteBuffer(bytes: data))
    }

    static func methodNotAllowed(_ allow: String) -> LocalResponse {
        var r = error(.methodNotAllowed, "method")
        r.headers.add(name: "Allow", value: allow)
        return r
    }
}

/// A request target split into its path and query. The engine has already refused anything but origin-form, so this
/// only has to cut and look up.
struct RequestTarget {
    let path: String
    let query: [String: String]

    init(_ uri: String) {
        let parts = uri.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        path = String(parts.first ?? "")
        var query: [String: String] = [:]
        if parts.count > 1 {
            for pair in parts[1].split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                let key = String(kv[0])
                // A repeated key is ambiguous: keep neither.
                if query[key] != nil { query[key] = "" } else { query[key] = kv.count > 1 ? String(kv[1]) : "" }
            }
        }
        self.query = query
    }
}

/// The authority and host a client used, from the origin the engine validated (`https://192.168.1.20:9171`).
struct ClientAuthority {
    /// `192.168.1.20:9171`.
    let authority: String
    /// `192.168.1.20`.
    let host: String

    init?(origin: String) {
        guard let range = origin.range(of: "://") else { return nil }
        authority = String(origin[range.upperBound...])
        guard !authority.isEmpty, let colon = authority.lastIndex(of: ":") else { return nil }
        host = String(authority[..<colon])
        guard !host.isEmpty else { return nil }
    }
}

enum Token {
    /// `count` random bytes as unpadded base64url.
    static func random(bytes count: Int = 16) -> String {
        base64url(randomBytes(count))
    }

    /// `count` random bytes as lowercase hex: ids, which must never look like a code or a ticket.
    static func hex(bytes count: Int) -> String {
        randomBytes(count).map { String(format: "%02x", $0) }.joined()
    }

    static func randomBytes(_ count: Int) -> [UInt8] {
        var g = SystemRandomNumberGenerator()
        return (0..<count).map { _ in UInt8.random(in: 0...255, using: &g) }
    }

    static func base64url(_ bytes: [UInt8]) -> String {
        Data(bytes).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// Whether `s` looks like a 16-byte token: 22 base64url characters.
    static func isWellFormed(_ s: String) -> Bool {
        s.utf8.count == 22
            && s.utf8.allSatisfy {
                (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d
                    || $0 == 0x5f
            }
    }

    /// Compares two strings in time that depends only on their lengths: by their SHA-256s, byte for byte.
    static func equal(_ a: String, _ b: String) -> Bool {
        let x = Array(SHA256.hash(data: Data(a.utf8)))
        let y = Array(SHA256.hash(data: Data(b.utf8)))
        return zip(x, y).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }
}

extension LocalRequest {
    /// The remote IPv4 address, as text.
    var remoteIP: String? { remoteAddress?.ipAddress }
    /// The local IP the connection arrived at, as text.
    var localIP: String? { localAddress?.ipAddress }

    func header(_ name: String) -> [String] { head.headers[name] }

    var isGetOrHead: Bool { head.method == .GET || head.method == .HEAD }
}
