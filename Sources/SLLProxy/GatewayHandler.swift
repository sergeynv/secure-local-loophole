// Per request: the gate, then a local answer or the upstream (docs/DESIGN.md 5, 10). Copied from smgw's
// SMGProxy/GatewayHandler.swift; the gate's refusals always get the generic page.
//
// Client side: keep-alive, each request checked again (a removal takes effect at once), pipelined requests served
// one at a time in order (NIO's HTTPServerPipelineHandler). Upstream side: one loopback connection per request,
// HTTP/1.1, response parts relayed as they come (so SSE streams), with back-pressure both ways and a write-stall
// limit. After an upstream 101 for an allowed WebSocket, both pipelines drop HTTP and relay raw bytes.
//
// Everything here runs on the client channel's event loop; the upstream channel is opened on the same loop. Each
// connect's outcome, connected or not and when, goes to the engine's UpstreamOutcomes, for the admin page's state.

import NIOCore
import NIOHTTP1

final class GatewayHandler: ChannelDuplexHandler, RemovableChannelHandler {
    typealias InboundIn = HTTPServerRequestPart
    typealias OutboundIn = HTTPServerResponsePart
    typealias OutboundOut = HTTPServerResponsePart

    /// One request and its response.
    final class Exchange {
        let head: HTTPRequestHead
        let started = NIODeadline.now()
        let device: DeviceIdentity?
        let admission: Admission?
        var keepAlive: Bool
        var requestEnded = false
        var requestBodyBytes = 0
        var responseStarted = false
        var responseFinished = false
        var status = 0
        var responseBytes = 0
        var logged = false
        // Proxied:
        var upstreamPort: Int?
        var upstream: (any Channel)?
        var upstreamHandler: UpstreamHandler?
        var pending: [HTTPClientRequestPart] = []
        var responseTimer: Scheduled<Void>?
        var switchingProtocols = false
        // Local:
        var responder: (any LocalResponder)?
        var localBody: ByteBuffer?

        /// What the client is answered in: 1.1, or 1.0 for a 1.0 client (it can't read chunked framing).
        var responseVersion: HTTPVersion { head.version == .http1_0 ? .http1_0 : .http1_1 }

        init(head: HTTPRequestHead, device: DeviceIdentity?, admission: Admission?, keepAlive: Bool) {
            self.head = head
            self.device = device
            self.admission = admission
            self.keepAlive = keepAlive
        }
    }

    private enum State {
        /// Waiting for the next request head.
        case idle
        /// A request in progress.
        case exchange(Exchange)
        /// The gateway has answered and is closing; the rest of the request is dropped.
        case closing
        /// Handed over to the raw relay.
        case upgraded
    }

    private let listener: GatewayListener
    private let connection: ConnectionState
    private let isTLS: Bool
    private var service: ServiceOptions { listener.configuration.service }
    private var timeouts: ProxyTimeouts { listener.engine.timeouts }

    private var context: ChannelHandlerContext!
    private var departureWatcher: ClientDepartureWatcher?
    private var state = State.idle
    private var requestCount = 0
    private var inputClosed = false
    private var readPending = false
    private var idleTimer: Scheduled<Void>?
    private var stallTimer: Scheduled<Void>?

    init(listener: GatewayListener, connection: ConnectionState, isTLS: Bool) {
        self.listener = listener
        self.connection = connection
        self.isTLS = isTLS
    }

    // MARK: Channel events

    func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
        departureWatcher = try? context.pipeline.syncOperations.handler(type: ClientDepartureWatcher.self)
        armIdleTimer()
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        idleTimer?.cancel()
        stallTimer?.cancel()
        if readPending {
            readPending = false
            context.read()
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        switch unwrapInboundIn(data) {
        case .head(let head): requestHead(head)
        case .body(let body): requestBody(body)
        case .end: requestEnd()
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        idleTimer?.cancel()
        stallTimer?.cancel()
        if case .exchange(let exchange) = state {
            exchange.responseTimer?.cancel()
            closeUpstream(exchange)
            if !exchange.logged { log(exchange, reason: "client went away") }
        }
        state = .closing
        context.fireChannelInactive()
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if case .inputClosed? = event as? ChannelEvent {
            // The client is done sending: answer what's in progress, then close.
            inputClosed = true
            switch state {
            case .idle: context.close(promise: nil)
            case .exchange(let exchange): exchange.keepAlive = false
            case .closing, .upgraded: break
            }
            return
        }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        if case .closing = state {
            // Already answering and closing; the close follows that answer's write. Closing now would cut it off: NIO
            // delivers a parse error from behind the answer (bytes after `Connection: close`, say) from inside its write.
            return
        }
        guard let parserError = error as? HTTPParserError else {
            closeNow()
            return
        }
        let status: HTTPResponseStatus = parserError == .headerOverflow ? .requestHeaderFieldsTooLarge : .badRequest
        switch state {
        case .idle:
            let head = HTTPRequestHead(version: .http1_1, method: .GET, uri: "-")
            answer(Exchange(head: head, device: nil, admission: nil, keepAlive: false), status, reason: "\(parserError)")
        case .exchange(let exchange) where !exchange.responseStarted:
            fail(exchange, status, reason: "\(parserError)")
        default:
            closeNow()
        }
    }

    func channelWritabilityChanged(context: ChannelHandlerContext) {
        if context.channel.isWritable {
            stallTimer?.cancel()
            stallTimer = nil
            if case .exchange(let exchange) = state { exchange.upstreamHandler?.resumeReading() }
        } else if stallTimer == nil {
            stallTimer = context.eventLoop.assumeIsolated().scheduleTask(in: timeouts.writeStall) { [weak self] in
                guard let self else { return }
                self.connection.log.event(.connectionClosed, reason: "write stall: the client isn't reading")
                self.closeNow()
            }
        }
        context.fireChannelWritabilityChanged()
    }

    /// Holds the client's reads while its request can't go anywhere: the upstream is still connecting, or can't take
    /// more (back-pressure).
    func read(context: ChannelHandlerContext) {
        if holdingReads {
            readPending = true
        } else {
            context.read()
        }
    }

    private var holdingReads: Bool {
        guard case .exchange(let exchange) = state, exchange.upstreamPort != nil, !exchange.requestEnded else {
            return false
        }
        guard let upstream = exchange.upstream else { return true }
        return !upstream.isWritable
    }

    private func resumeClientReadsIfPossible() {
        if readPending, !holdingReads {
            readPending = false
            context.read()
        }
    }

    // MARK: The request

    private func requestHead(_ head: HTTPRequestHead) {
        idleTimer?.cancel()
        idleTimer = nil
        switch state {
        case .idle:
            break
        case .closing, .upgraded:
            // A pipelined request behind an answer that closes the connection (NIO delivers it from inside that
            // answer's write): dropped, so the answer still goes out before the close.
            return
        case .exchange:
            // NIO's pipeline handler delivers one request at a time; anything else is a bug: fail closed.
            closeNow()
            return
        }
        requestCount += 1
        let configuration = listener.configuration
        let fingerprint = connection.identity?.fingerprint
        let now = listener.engine.now()
        let authorization = fingerprint.map {
            listener.engine.authorizer.authorization(forCertificateSHA256: $0, at: now)
        }
        let gate = GateContext(
            isTLS: isTLS, mode: configuration.clientCertificates, service: service,
            enforceFetchMetadata: configuration.clientCertificates == .required,
            plainHTTP: configuration.plainHTTP, localIP: connection.localAddress?.ipAddress,
            authorization: authorization)
        let device = authorization?.authorizedDevice

        switch RequestGate.evaluate(head, gate) {
        case .refuse(let status, let reason):
            answer(Exchange(head: head, device: device, admission: nil, keepAlive: false), status, reason: reason)
        case .redirect(let location):
            answer(
                Exchange(head: head, device: device, admission: nil, keepAlive: false), .movedPermanently,
                reason: nil, location: location)
        case .admit(let admission):
            // After an upgrade request NIO's request parser stops, so if the upstream declines the upgrade, the
            // connection can't carry another request: it closes after the answer.
            // HTTP/1.0: answered in 1.0, close-delimited when there's no length, so never kept alive.
            let keepAlive = head.isKeepAlive && head.version != .http1_0 && !inputClosed && !admission.isWebSocket
                && requestCount < listener.engine.limits.maxRequestsPerConnection
            let exchange = Exchange(head: head, device: device, admission: admission, keepAlive: keepAlive)
            state = .exchange(exchange)
            if !isTLS, case .local(let responder) = configuration.plainHTTP {
                startLocal(exchange, responder)
            } else {
                switch service.target {
                case .upstream(let port): startProxy(exchange, port: port)
                case .local(let responder): startLocal(exchange, responder)
                }
            }
        }
    }

    private func requestBody(_ body: ByteBuffer) {
        guard case .exchange(let exchange) = state, !exchange.responseFinished else { return }
        exchange.requestBodyBytes += body.readableBytes
        if exchange.responder != nil {
            guard exchange.requestBodyBytes <= min(service.maxBodyBytes, listener.engine.limits.maxLocalBodyBytes)
            else {
                return fail(exchange, .payloadTooLarge, reason: "request body too large")
            }
            exchange.localBody?.writeImmutableBuffer(body)
            return
        }
        guard exchange.requestBodyBytes <= service.maxBodyBytes else {
            return fail(exchange, .payloadTooLarge, reason: "request body too large")
        }
        sendUpstream(exchange, .body(.byteBuffer(body)))
    }

    private func requestEnd() {
        guard case .exchange(let exchange) = state else { return }
        exchange.requestEnded = true
        if let responder = exchange.responder {
            return runLocal(exchange, responder)
        }
        sendUpstream(exchange, .end(nil), flush: true)
        if exchange.upstream != nil { armResponseTimer(exchange) }
        if exchange.responseStarted { departureWatcher?.startWatching() }
        resumeClientReadsIfPossible()
    }

    // MARK: Local answers

    private func startLocal(_ exchange: Exchange, _ responder: any LocalResponder) {
        exchange.responder = responder
        exchange.localBody = context.channel.allocator.buffer(capacity: 0)
    }

    private func runLocal(_ exchange: Exchange, _ responder: any LocalResponder) {
        let request = LocalRequest(
            head: exchange.head, body: exchange.localBody ?? ByteBuffer(), client: connection.identity ?? .anonymous,
            device: exchange.device, isTLS: isTLS, origin: exchange.admission?.origin ?? "",
            remoteAddress: connection.remoteAddress, localAddress: connection.localAddress)
        let loop = context.eventLoop
        responder.respond(to: request, on: loop).hop(to: loop).assumeIsolated().whenComplete { [weak self] result in
            guard let self, case .exchange(let current) = self.state, current === exchange else { return }
            switch result {
            case .success(let response): self.writeLocal(exchange, response)
            case .failure: self.fail(exchange, .internalServerError, reason: "local responder failed")
            }
        }
    }

    /// Headers a local responder may not set: framing is the gateway's, and the gateway never sets cookies.
    private static let localForbidden: Set<String> = HeaderRewriter.hopByHop.union(["content-length", "set-cookie"])

    private func writeLocal(_ exchange: Exchange, _ response: LocalResponse) {
        let mayHaveBody = exchange.head.method != .HEAD && response.status.mayHaveResponseBody
        var headers = HTTPHeaders()
        for (name, value) in response.headers where !Self.localForbidden.contains(name.lowercased()) {
            headers.add(name: name, value: value)
        }
        if response.status.mayHaveResponseBody {
            headers.add(name: "Content-Length", value: String(response.body.readableBytes))
        }
        if !headers.contains(name: "cache-control") { headers.add(name: "Cache-Control", value: "no-store") }
        if !headers.contains(name: "x-content-type-options") {
            headers.add(name: "X-Content-Type-Options", value: "nosniff")
        }
        if !exchange.keepAlive { headers.add(name: "Connection", value: "close") }
        exchange.responseStarted = true
        exchange.responseFinished = true
        exchange.status = Int(response.status.code)
        context.write(wrapOutboundOut(.head(HTTPResponseHead(version: exchange.responseVersion,
                                                              status: response.status, headers: headers))),
                      promise: nil)
        if mayHaveBody, response.body.readableBytes > 0 {
            exchange.responseBytes = response.body.readableBytes
            context.write(wrapOutboundOut(.body(.byteBuffer(response.body))), promise: nil)
        }
        log(exchange)
        endResponse(close: !exchange.keepAlive)
    }

    // MARK: Proxying

    private func startProxy(_ exchange: Exchange, port: Int) {
        guard let admission = exchange.admission else { return fail(exchange, .internalServerError, reason: "no admission") }
        exchange.upstreamPort = port
        exchange.pending.append(.head(HeaderRewriter.upstreamRequest(
            exchange.head, upstreamPort: port, admission: admission,
            clientIP: connection.remoteAddress?.ipAddress)))
        let upstreamHandler = UpstreamHandler(gateway: self)
        exchange.upstreamHandler = upstreamHandler
        let loop = context.eventLoop
        let bound = NIOLoopBound(upstreamHandler, eventLoop: loop)
        let engine = listener.engine, name = service.name
        engine.connector.connect(toPort: port, on: loop, connectTimeout: timeouts.upstreamConnect) { channel in
            channel.eventLoop.makeCompletedFuture {
                let sync = channel.pipeline.syncOperations
                try sync.addHandler(HTTPRequestEncoder())
                // Write-observing: it sees each request head go out, so it knows a HEAD response has no body.
                try sync.addHandler(ByteToMessageHandler(HTTPResponseDecoder(
                    leftOverBytesStrategy: .forwardBytes, informationalResponseStrategy: .forward)))
                try sync.addHandler(bound.value)
            }
        }.hop(to: loop).assumeIsolated().whenComplete { [weak self] result in
            // Noted whatever became of the request: the connect itself says whether anybody listens there.
            engine.upstreams.record(service: name, port: port, connected: (try? result.get()) != nil, at: engine.now())
            self?.upstreamConnected(exchange, result)
        }
    }

    private func upstreamConnected(_ exchange: Exchange, _ result: Result<any Channel, any Error>) {
        guard case .exchange(let current) = state, current === exchange, !exchange.responseFinished else {
            // The client went away, or the gateway already answered: this connection isn't needed.
            if case .success(let channel) = result { channel.close(promise: nil) }
            return
        }
        switch result {
        case .failure:
            exchange.upstreamHandler = nil
            connection.log.event(
                .upstreamError, device: exchange.device,
                reason: "can't connect to 127.0.0.1:\(exchange.upstreamPort ?? 0)")
            fail(exchange, .badGateway, reason: "upstream unreachable")
        case .success(let channel):
            exchange.upstream = channel
            let parts = exchange.pending
            exchange.pending.removeAll()
            for part in parts { exchange.upstreamHandler?.send(part) }
            exchange.upstreamHandler?.flush()
            if exchange.requestEnded { armResponseTimer(exchange) }
            resumeClientReadsIfPossible()
        }
    }

    private func sendUpstream(_ exchange: Exchange, _ part: HTTPClientRequestPart, flush: Bool = false) {
        if exchange.upstream != nil, let handler = exchange.upstreamHandler {
            handler.send(part)
            if flush { handler.flush() }
        } else {
            exchange.pending.append(part)
        }
    }

    private func armResponseTimer(_ exchange: Exchange) {
        guard exchange.responseTimer == nil, !exchange.responseStarted else { return }
        let timeout = service.responseTimeout
        exchange.responseTimer = context.eventLoop.assumeIsolated().scheduleTask(in: timeout) { [weak self] in
            guard let self, case .exchange(let current) = self.state, current === exchange,
                !exchange.responseStarted
            else { return }
            self.connection.log.event(
                .upstreamError, device: exchange.device, reason: "no response within \(timeout.nanoseconds / 1_000_000_000) s")
            self.fail(exchange, .gatewayTimeout, reason: "upstream response timeout")
        }
    }

    // MARK: From the upstream (UpstreamHandler calls these)

    var clientIsWritable: Bool { context?.channel.isWritable ?? false }

    func upstreamWritabilityChanged() {
        resumeClientReadsIfPossible()
    }

    func upstreamResponse(_ part: HTTPClientResponsePart) {
        guard case .exchange(let exchange) = state, !exchange.responseFinished, let admission = exchange.admission,
            let port = exchange.upstreamPort
        else { return }
        switch part {
        case .head(let head):
            if head.status.code < 200, head.status != .switchingProtocols {
                // 100 Continue, 103 Early Hints: passed on as they are.
                let informational = HeaderRewriter.clientResponse(
                    head, upstreamPort: port, origin: admission.origin, closeAfter: false)
                context.write(wrapOutboundOut(.head(informational)), promise: nil)
                return
            }
            guard !exchange.responseStarted else { return fail(exchange, .badGateway, reason: "two responses") }
            exchange.responseTimer?.cancel()
            if head.status == .switchingProtocols {
                guard admission.isWebSocket else { return fail(exchange, .badGateway, reason: "unrequested 101") }
                exchange.switchingProtocols = true
            }
            var rewritten = HeaderRewriter.clientResponse(
                head, upstreamPort: port, origin: admission.origin, closeAfter: !exchange.keepAlive)
            rewritten.version = exchange.responseVersion
            exchange.responseStarted = true
            exchange.status = Int(head.status.code)
            context.write(wrapOutboundOut(.head(rewritten)), promise: nil)
            if exchange.requestEnded, !exchange.switchingProtocols { departureWatcher?.startWatching() }
        case .body(let body):
            guard exchange.responseStarted, !exchange.switchingProtocols else { return }
            exchange.responseBytes += body.readableBytes
            context.write(wrapOutboundOut(.body(.byteBuffer(body))), promise: nil)
        case .end:
            guard exchange.responseStarted else { return fail(exchange, .badGateway, reason: "response without a head") }
            exchange.responseFinished = true
            if exchange.switchingProtocols {
                return switchToRelay(exchange)
            }
            if exchange.requestEnded {
                finishProxied(exchange)
            } else {
                // An early answer (say, a 413 from the upstream mid-upload): send it, then close the connection when the
                // request's end arrives or the client gives up.
                exchange.keepAlive = false
                closeUpstream(exchange)
                log(exchange)
                endResponse(close: true)
            }
        }
    }

    func upstreamReadComplete() {
        context?.flush()
    }

    func upstreamClosed(error: (any Error)?) {
        guard case .exchange(let exchange) = state, !exchange.responseFinished else { return }
        exchange.upstream = nil
        exchange.upstreamHandler = nil
        let reason = error == nil ? "upstream closed early" : "upstream error"
        connection.log.event(.upstreamError, device: exchange.device, reason: reason)
        fail(exchange, .badGateway, reason: reason)
    }

    private func finishProxied(_ exchange: Exchange) {
        closeUpstream(exchange)
        log(exchange)
        endResponse(close: !exchange.keepAlive)
    }

    private func closeUpstream(_ exchange: Exchange) {
        exchange.responseTimer?.cancel()
        exchange.upstreamHandler?.detach()
        exchange.upstreamHandler = nil
        exchange.upstream?.close(promise: nil)
        exchange.upstream = nil
    }

    // MARK: WebSocket

    /// After the upstream's 101: both pipelines drop their HTTP handlers, and raw bytes flow both ways. Frames aren't
    /// parsed: the gateway relays the protocol, it doesn't terminate it.
    private func switchToRelay(_ exchange: Exchange) {
        guard let upstream = exchange.upstream, let upstreamHandler = exchange.upstreamHandler else {
            return closeNow()
        }
        state = .upgraded
        idleTimer?.cancel()
        stallTimer?.cancel()
        exchange.responseTimer?.cancel()
        log(exchange, reason: "WebSocket")
        context.writeAndFlush(wrapOutboundOut(.end(nil)), promise: nil)

        let (clientRelay, upstreamRelay) = RelayHandler.pair(
            stallTimeout: timeouts.writeStall, log: connection.log, device: exchange.device)
        do {
            let client = context.pipeline.syncOperations
            let up = upstream.pipeline.syncOperations
            try client.addHandler(clientRelay)
            try up.addHandler(upstreamRelay)
            // Upstream: the HTTP handler out first, so that bytes the upstream sent right after its 101 (the decoder
            // holds them) go to the relay when the decoder leaves.
            upstreamHandler.detach()
            up.removeHandler(upstreamHandler, promise: nil)
            // The decoder leaves on the next loop tick, handing over its leftovers with no read-complete after them:
            // flush them to the client then.
            let decoder = try up.handler(type: ByteToMessageHandler<HTTPResponseDecoder>.self)
            up.removeHandler(decoder).assumeIsolated().whenComplete { _ in clientRelay.flush() }
            up.removeHandler(try up.handler(type: HTTPRequestEncoder.self), promise: nil)
            // Client: the codec and this handler out.
            client.removeHandler(try client.handler(type: HTTPResponseEncoder.self), promise: nil)
            client.removeHandler(try client.handler(type: ByteToMessageHandler<HTTPRequestDecoder>.self), promise: nil)
            client.removeHandler(try client.handler(type: HTTPServerPipelineHandler.self), promise: nil)
            if let validator = try? client.handler(type: NIOHTTPResponseHeadersValidator.self) {
                client.removeHandler(validator, promise: nil)
            }
            if let watcher = departureWatcher {
                watcher.stopWatching()
                client.removeHandler(watcher, promise: nil)
            }
            client.removeHandler(context: context, promise: nil)
        } catch {
            upstream.close(promise: nil)
            context.close(promise: nil)
        }
    }

    // MARK: Answers and endings

    /// The gateway's own answer (an error page, or a redirect); the connection then closes.
    private func answer(_ exchange: Exchange, _ status: HTTPResponseStatus, reason: String?, location: String? = nil) {
        let allocator = context.channel.allocator
        var (headers, body) = location.map { GatewayPages.redirect(to: $0, allocator: allocator) }
            ?? GatewayPages.errorPage(status, allocator: allocator)
        headers.add(name: "Connection", value: "close")
        exchange.responseStarted = true
        exchange.responseFinished = true
        exchange.status = Int(status.code)
        state = .closing
        context.write(wrapOutboundOut(.head(HTTPResponseHead(
            version: exchange.responseVersion, status: status, headers: headers))), promise: nil)
        if exchange.head.method != .HEAD, body.readableBytes > 0 {
            exchange.responseBytes = body.readableBytes
            context.write(wrapOutboundOut(.body(.byteBuffer(body))), promise: nil)
        }
        log(exchange, reason: reason)
        endResponse(close: true)
    }

    /// An exchange that can't go on: an error page if nothing was sent yet, else just close.
    private func fail(_ exchange: Exchange, _ status: HTTPResponseStatus, reason: String) {
        closeUpstream(exchange)
        if exchange.responseStarted {
            exchange.responseFinished = true
            log(exchange, reason: reason)
            closeNow()
        } else {
            answer(exchange, status, reason: reason)
        }
    }

    /// Writes the response's end; then closes, or waits for the next request.
    private func endResponse(close: Bool) {
        let context = self.context!
        departureWatcher?.stopWatching()
        if close {
            state = .closing
            context.writeAndFlush(wrapOutboundOut(.end(nil))).assumeIsolated().whenComplete { _ in
                context.close(promise: nil)
            }
        } else {
            // Idle before the write: a pipelined request is delivered from inside it, and must find the gateway idle.
            state = .idle
            armIdleTimer()
            context.writeAndFlush(wrapOutboundOut(.end(nil)), promise: nil)
        }
    }

    private func closeNow() {
        if case .exchange(let exchange) = state { closeUpstream(exchange) }
        state = .closing
        context?.close(promise: nil)
    }

    private func armIdleTimer() {
        idleTimer?.cancel()
        let timeout = isTLS ? timeouts.keepAliveIdle : timeouts.plainRequestHead
        idleTimer = context.eventLoop.assumeIsolated().scheduleTask(in: timeout) { [weak self] in
            guard let self, case .idle = self.state else { return }
            self.state = .closing
            if self.isTLS {
                self.context.close(promise: nil)
            } else {
                // No request head after 15 s on plain http: 408, written below the codec, which never saw a request.
                self.context.triggerUserOutboundEvent(RawResponseWriter.Event.requestTimeout, promise: nil)
            }
        }
    }

    private func log(_ exchange: Exchange, reason: String? = nil) {
        guard !exchange.logged else { return }
        exchange.logged = true
        connection.log.request(
            device: exchange.device, certificate: connection.identity?.fingerprint,
            method: exchange.head.method.rawValue, target: exchange.head.uri, status: exchange.status,
            bytes: exchange.responseBytes, started: exchange.started, reason: reason)
    }
}

// MARK: The upstream side

/// On the upstream channel: hands response parts to the gateway, and carries back-pressure from the client.
final class UpstreamHandler: ChannelDuplexHandler, RemovableChannelHandler {
    typealias InboundIn = HTTPClientResponsePart
    typealias OutboundIn = HTTPClientRequestPart
    typealias OutboundOut = HTTPClientRequestPart

    private weak var gateway: GatewayHandler?
    private var context: ChannelHandlerContext?
    private var readPending = false

    init(gateway: GatewayHandler) {
        self.gateway = gateway
    }

    /// Stops talking to the gateway (the exchange is over, or the relay takes over).
    func detach() {
        gateway = nil
    }

    func send(_ part: HTTPClientRequestPart) {
        context?.write(wrapOutboundOut(part), promise: nil)
    }

    func flush() {
        context?.flush()
    }

    func resumeReading() {
        if readPending, let context {
            readPending = false
            context.read()
        }
    }

    func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        self.context = nil
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        gateway?.upstreamResponse(unwrapInboundIn(data))
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        gateway?.upstreamReadComplete()
        context.fireChannelReadComplete()
    }

    func channelInactive(context: ChannelHandlerContext) {
        gateway?.upstreamClosed(error: nil)
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        let gateway = self.gateway
        self.gateway = nil
        gateway?.upstreamClosed(error: error)
        context.close(promise: nil)
    }

    func channelWritabilityChanged(context: ChannelHandlerContext) {
        gateway?.upstreamWritabilityChanged()
        context.fireChannelWritabilityChanged()
    }

    /// Holds the upstream's reads while the client can't take more.
    func read(context: ChannelHandlerContext) {
        if let gateway, !gateway.clientIsWritable {
            readPending = true
        } else {
            context.read()
        }
    }
}
