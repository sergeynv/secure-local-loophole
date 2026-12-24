// How a listener is set up (docs/DESIGN.md 3, 5, 10). Adapted from smgw's SMGProxy/Configuration.swift: the client
// trust root is the device signer, each listener presents its own CA's server certificate, and a service has no
// source filter, path blocklist, read-only mode or rewriting switches.

import Foundation
import NIOCore
import NIOHTTP1
import NIOSSL
import X509

/// What a listener asks of the client's certificate (docs/DESIGN.md 2, 6).
public enum ClientCertificateMode: Sendable, Hashable {
    /// Service ports and home on 8443: a certificate is required, and is checked against the device list at the
    /// handshake (a fingerprint not on it is refused there) and before every request.
    case required
    /// The setup listener (9171, on the QR's address): a certificate is asked for (with the device signer named, as
    /// always), but a client without one gets through as anonymous. One that is presented must still pass the
    /// signer's checks.
    case optional
}

/// Where a service's requests go once they pass the gate.
public enum ServiceTarget: Sendable {
    /// Forwarded to `127.0.0.1:<port>`, and only there: the engine is never a general proxy.
    case upstream(port: Int)
    /// Answered in process (home on 8443, the setup pages on 9171): `SLLWeb` implements the responder.
    case local(any LocalResponder)
}

/// What a plain-http request on a TLS port gets (the first byte isn't a TLS handshake).
public enum PlainHTTPHandling: Sendable {
    /// A 301 to the same target over https (service ports: an app's own http:// links land on https).
    case redirectToHTTPS
    /// Answered by a local responder (the setup port's page and CA profile). Never proxied.
    case local(any LocalResponder)
    /// Closed without a reply.
    case refuse
}

/// One service's options (docs/DESIGN.md 5). `Host` and `Origin` are always rewritten to `localhost:<upstream>`, and
/// `Location` back.
public struct ServiceOptions: Sendable {
    /// For the log: "home", "notes".
    public var name: String
    /// The port it listens on: the request's `Host` must name it.
    public var listenPort: Int
    public var target: ServiceTarget
    /// Allow `Upgrade: websocket`, same-origin only. Off by default.
    public var websocket = false
    /// The largest request body; bigger ones get 413.
    public var maxBodyBytes = 16 << 20
    /// How long the upstream may take to start its response, once the request is sent: then 504.
    public var responseTimeout: TimeAmount = .seconds(60)

    public init(name: String, listenPort: Int, target: ServiceTarget) {
        self.name = name
        self.listenPort = listenPort
        self.target = target
    }
}

/// The engine's timeouts (docs/DESIGN.md 10).
public struct ProxyTimeouts: Sendable, Hashable {
    /// From accept to a completed TLS handshake. Long, because Safari holds the handshake while its "Use the
    /// certificate?" sheet is up (a 20 s timeout killed the first one).
    public var handshake: TimeAmount = .seconds(120)
    /// From the first plain-http byte to a complete request head: then 408.
    public var plainRequestHead: TimeAmount = .seconds(15)
    /// Between requests on a kept-alive TLS connection (and from the handshake to the first request): then closed.
    public var keepAliveIdle: TimeAmount = .seconds(120)
    /// Connecting to the upstream on loopback: then 502.
    public var upstreamConnect: TimeAmount = .seconds(5)
    /// How long the client may leave the engine unable to write (not reading a response, an SSE stream or a
    /// WebSocket): then both sides close.
    public var writeStall: TimeAmount = .seconds(60)

    public init() {}
}

/// The engine's size and count limits (docs/DESIGN.md 10); body limits are per service.
public struct ProxyLimits: Sendable, Hashable {
    /// Request heads: total size and header count (`NIOHTTPDecoderLimitConfiguration`): over them, 431.
    public var maxHeaderListSize = 64 * 1024
    public var maxHeaderFieldCount = 100
    /// Requests per client connection: the last gets `Connection: close`.
    public var maxRequestsPerConnection = 1000
    /// A local responder's request body is collected in memory up to this size: over it, 413.
    public var maxLocalBodyBytes = 64 * 1024

    public init() {}

    var decoderLimits: NIOHTTPDecoderLimitConfiguration {
        var c = NIOHTTPDecoderLimitConfiguration()
        c.maxHeaderListSize = maxHeaderListSize
        c.maxHeaderFieldSize = maxHeaderListSize
        c.maxHeaderFieldCount = maxHeaderFieldCount
        return c
    }
}

/// A listener's TLS identity (docs/DESIGN.md 3): the server certificate of the CA covering its address, and the device
/// signer. Two listeners in two CAs' ranges present two certificates, with the same signer.
public struct GatewayTLSIdentity: Sendable {
    /// The server certificate, then any intermediates (none: each server CA signs its certificate itself).
    public var certificateChain: [NIOSSLCertificate]
    public var privateKey: NIOSSLPrivateKey
    /// The device-signing issuer: the only trust root, named in every CertificateRequest, and the only issuer the
    /// verification accepts.
    public var deviceSigner: Certificate

    public init(certificateChain: [NIOSSLCertificate], privateKey: NIOSSLPrivateKey, deviceSigner: Certificate) {
        self.certificateChain = certificateChain
        self.privateKey = privateKey
        self.deviceSigner = deviceSigner
    }
}

/// One listener's configuration: a service on one address and port, as `SLLNet` binds it.
public struct ListenerConfiguration: Sendable {
    public var service: ServiceOptions
    public var clientCertificates: ClientCertificateMode
    public var plainHTTP: PlainHTTPHandling
    public var tls: GatewayTLSIdentity

    public init(
        service: ServiceOptions, clientCertificates: ClientCertificateMode, plainHTTP: PlainHTTPHandling,
        tls: GatewayTLSIdentity
    ) {
        self.service = service
        self.clientCertificates = clientCertificates
        self.plainHTTP = plainHTTP
        self.tls = tls
    }
}

// MARK: Local responders

/// A request the engine answers itself (home, setup), after the same gate as a proxied one.
public struct LocalRequest: Sendable {
    public var head: HTTPRequestHead
    /// The body, collected in full (at most `ProxyLimits.maxLocalBodyBytes`).
    public var body: ByteBuffer
    /// Who sent it: the device on required ports; possibly anonymous on the setup port and on plain http.
    public var client: ClientIdentity
    /// The device, when `client`'s certificate is authorized right now.
    public var device: DeviceIdentity?
    public var isTLS: Bool
    /// `https://<host>:<port>` as the client addressed the listener (`http://` on plain http).
    public var origin: String
    public var remoteAddress: SocketAddress?
    public var localAddress: SocketAddress?
}

/// A local answer. The engine adds framing; it never adds cookies.
public struct LocalResponse: Sendable {
    public var status: HTTPResponseStatus
    public var headers: HTTPHeaders
    public var body: ByteBuffer

    public init(status: HTTPResponseStatus, headers: HTTPHeaders = [:], body: ByteBuffer = ByteBuffer()) {
        self.status = status
        self.headers = headers
        self.body = body
    }
}

/// Answers requests in process: `SLLWeb` implements it for 8443 and the setup listener.
public protocol LocalResponder: Sendable {
    /// Called on the connection's event loop; may complete later. A failed future gets a 500 page.
    func respond(to request: LocalRequest, on eventLoop: any EventLoop) -> EventLoopFuture<LocalResponse>
}
