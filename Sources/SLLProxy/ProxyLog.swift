// What the engine logs, and how (docs/DESIGN.md 10). Copied from smgw's SMGProxy/ProxyLog.swift.
//
// No secrets by construction: a request is logged with its path cut at the first `?` or `#`, never its query,
// headers, cookies or body, and a certificate only by its short fingerprint. Where the lines go (the rotating
// loophole.log) is the daemon's business: it implements `ProxyLogSink`.

import Foundation
import NIOCore

/// One thing worth a log line.
public struct ProxyLogEvent: Sendable {
    public enum Kind: String, Sendable {
        /// A request answered, by the upstream or by the gateway itself.
        case request
        /// Refused at accept or after the handshake: a cap, or plain http where it's refused.
        case connectionRefused = "refused"
        /// The TLS handshake failed: no certificate, a foreign one, one not on the device list.
        case handshakeFailed = "handshake-failed"
        /// No completed handshake within the deadline.
        case handshakeTimedOut = "handshake-timeout"
        /// A connection closed by the engine for a reason worth knowing: a write stall.
        case connectionClosed = "closed"
        /// An upstream couldn't be reached or broke off.
        case upstreamError = "upstream-error"
    }

    public let time: Date
    public let kind: Kind
    /// The device, if the connection has an authorized certificate.
    public let device: DeviceIdentity?
    /// The certificate's short fingerprint, if there was one.
    public let certificate: String?
    public let peer: String
    public let local: String
    public let service: String
    public let method: String?
    /// The request path, without its query: see `ProxyLogEvent.safePath`.
    public let path: String?
    public let status: Int?
    public let bytes: Int?
    public let durationMilliseconds: Int?
    public let reason: String?

    /// One line for loophole.log.
    public var line: String {
        var parts = [Self.timestamp(time), kind.rawValue, device.map { "\($0.id) (\($0.name))" } ?? "unauthenticated"]
        if let certificate, device == nil { parts.append("cert \(certificate)") }
        parts.append("from \(peer)")
        parts.append("on \(local) [\(service)]")
        if let method, let path { parts.append("\(method) \(path)") }
        if let status { parts.append(String(status)) }
        if let bytes { parts.append("\(bytes) B") }
        if let durationMilliseconds { parts.append("\(durationMilliseconds) ms") }
        if let reason { parts.append("(\(reason))") }
        return parts.joined(separator: " ")
    }

    /// A request target as it may be logged: cut at `?` or `#`, at most 200 characters, with anything but printable
    /// ASCII shown as `?` (NIO's parser already refuses control characters; this is the belt to those braces).
    public static func safePath(_ target: String) -> String {
        let path = target.prefix { $0 != "?" && $0 != "#" }
        var out = ""
        for scalar in path.unicodeScalars.prefix(200) {
            out.unicodeScalars.append((0x21...0x7e).contains(scalar.value) ? scalar : "?")
        }
        return path.unicodeScalars.count > 200 ? out + "…" : out
    }

    private static func timestamp(_ date: Date) -> String {
        date.formatted(.iso8601.year().month().day().time(includingFractionalSeconds: true))
    }
}

/// Where the engine's log lines go. Called on event loops: must not block for long.
public protocol ProxyLogSink: Sendable {
    func record(_ event: ProxyLogEvent)
}

/// Drops everything (the default).
public struct DiscardingLogSink: ProxyLogSink {
    public init() {}
    public func record(_ event: ProxyLogEvent) {}
}

/// The log, bound to one connection's addresses and service.
struct ConnectionLog {
    let sink: any ProxyLogSink
    let peer: String
    let local: String
    let service: String

    func event(
        _ kind: ProxyLogEvent.Kind, device: DeviceIdentity? = nil, certificate: CertificateFingerprint? = nil,
        reason: String? = nil
    ) {
        sink.record(
            ProxyLogEvent(
                time: Date(), kind: kind, device: device, certificate: certificate?.short, peer: peer, local: local,
                service: service, method: nil, path: nil, status: nil, bytes: nil, durationMilliseconds: nil,
                reason: reason))
    }

    func request(
        device: DeviceIdentity?, certificate: CertificateFingerprint?, method: String, target: String, status: Int,
        bytes: Int, started: NIODeadline, reason: String? = nil
    ) {
        let elapsed = NIODeadline.now() - started
        sink.record(
            ProxyLogEvent(
                time: Date(), kind: .request, device: device, certificate: certificate?.short, peer: peer,
                local: local, service: service, method: method, path: ProxyLogEvent.safePath(target),
                status: status, bytes: bytes, durationMilliseconds: Int(elapsed.nanoseconds / 1_000_000),
                reason: reason))
    }
}

extension SocketAddress {
    /// "a.b.c.d:port", or "?" when unknown.
    var logText: String {
        guard let ip = ipAddress else { return "?" }
        if case .v6 = self { return "[\(ip)]:\(port ?? 0)" }
        return "\(ip):\(port ?? 0)"
    }
}
