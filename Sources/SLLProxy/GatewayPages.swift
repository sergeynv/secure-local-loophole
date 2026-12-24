// The engine's own answers: error pages, redirects. Fixed text only: nothing from the request is echoed. Copied from
// smgw's SMGProxy/GatewayPages.swift, without the refusal pages a renderer could write.

import NIOCore
import NIOHTTP1

enum GatewayPages {
    /// The headers every response the engine makes carries.
    static func baseHeaders(contentType: String = "text/html; charset=utf-8", length: Int) -> HTTPHeaders {
        [
            "Content-Type": contentType,
            "Content-Length": String(length),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ]
    }

    /// A short HTML page for an error status.
    static func errorPage(_ status: HTTPResponseStatus, allocator: ByteBufferAllocator) -> (HTTPHeaders, ByteBuffer) {
        let text = message(for: status)
        let html = """
            <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" \
            content="width=device-width,initial-scale=1"><title>\(status.code) \(status.reasonPhrase)</title>\
            <style>body{font:16px system-ui,sans-serif;margin:24px;max-width:640px}</style></head>\
            <body><h1>\(status.code) \(status.reasonPhrase)</h1><p>\(text)</p>\
            <p>Secure Localhost Loophole</p></body></html>
            """
        let body = allocator.buffer(string: html)
        return (baseHeaders(length: body.readableBytes), body)
    }

    static func redirect(to location: String, allocator: ByteBufferAllocator) -> (HTTPHeaders, ByteBuffer) {
        var headers = baseHeaders(contentType: "text/plain; charset=utf-8", length: 0)
        headers.add(name: "Location", value: location)
        return (headers, allocator.buffer(capacity: 0))
    }

    static func message(for status: HTTPResponseStatus) -> String {
        switch status {
        case .forbidden: return "This request isn't allowed here: the device may have been removed or never enrolled, the service may not allow it, or it came from another site."
        case .badRequest: return "This request can't be accepted here."
        case .misdirectedRequest: return "This address doesn't belong to this Mac."
        case .payloadTooLarge: return "The request body is too large."
        case .requestHeaderFieldsTooLarge: return "The request headers are too large."
        case .badGateway: return "The service on this Mac isn't answering."
        case .gatewayTimeout: return "The service on this Mac took too long to answer."
        case .requestTimeout: return "The request took too long to arrive."
        default: return "This request couldn't be completed."
        }
    }
}
