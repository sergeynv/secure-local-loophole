// The raw byte relay after a WebSocket upgrade (docs/DESIGN.md 10): full duplex, back-pressure both ways, half-close
// carried across, and the write-stall limit. No idle timeout: TCP keepalive finds dead peers. Copied from smgw's
// SMGProxy/RelayHandler.swift, with `ClientDepartureWatcher`.

import NIOCore

final class RelayHandler: ChannelDuplexHandler, RemovableChannelHandler {
    typealias InboundIn = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private var partner: RelayHandler?
    private var context: ChannelHandlerContext?
    private var readPending = false
    private var stallTimer: Scheduled<Void>?
    private let stallTimeout: TimeAmount
    private let log: ConnectionLog
    private let device: DeviceIdentity?
    /// This side's sending direction is shut (the partner half-closed): the next half-close means both are.
    private var outputClosed = false
    private var inputClosed = false

    private init(stallTimeout: TimeAmount, log: ConnectionLog, device: DeviceIdentity?) {
        self.stallTimeout = stallTimeout
        self.log = log
        self.device = device
    }

    /// Two handlers that relay to each other: one for the client channel, one for the upstream's.
    static func pair(stallTimeout: TimeAmount, log: ConnectionLog, device: DeviceIdentity?) -> (RelayHandler, RelayHandler) {
        let a = RelayHandler(stallTimeout: stallTimeout, log: log, device: device)
        let b = RelayHandler(stallTimeout: stallTimeout, log: log, device: device)
        a.partner = b
        b.partner = a
        return (a, b)
    }

    func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
        if !context.channel.isWritable { armStallTimer(context) }
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        stallTimer?.cancel()
        self.context = nil
        partner = nil
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        partner?.partnerWrite(unwrapInboundIn(data))
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        partner?.partnerFlush()
        context.fireChannelReadComplete()
    }

    func channelInactive(context: ChannelHandlerContext) {
        stallTimer?.cancel()
        let partner = self.partner
        self.partner = nil
        partner?.partnerClose()
        context.fireChannelInactive()
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if case .inputClosed? = event as? ChannelEvent {
            // This side sends no more: shut the other side's sending direction to match.
            inputClosed = true
            partner?.partnerCloseOutput()
            if outputClosed { context.close(promise: nil) }
            return
        }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        context.close(promise: nil)
    }

    func channelWritabilityChanged(context: ChannelHandlerContext) {
        if context.channel.isWritable {
            stallTimer?.cancel()
            stallTimer = nil
            partner?.partnerMayRead()
        } else {
            armStallTimer(context)
        }
        context.fireChannelWritabilityChanged()
    }

    /// Reads only while the partner can take what's read.
    func read(context: ChannelHandlerContext) {
        if let partner, !partner.isWritable {
            readPending = true
        } else {
            context.read()
        }
    }

    /// Flushes this side's channel (after bytes arrived outside a read cycle).
    func flush() {
        context?.flush()
    }

    // MARK: From the partner

    private var isWritable: Bool { context?.channel.isWritable ?? true }

    private func partnerWrite(_ buffer: ByteBuffer) {
        context?.write(wrapOutboundOut(buffer), promise: nil)
    }

    private func partnerFlush() {
        context?.flush()
    }

    private func partnerClose() {
        // Let what's written go out first, then close.
        guard let context else { return }
        context.writeAndFlush(wrapOutboundOut(context.channel.allocator.buffer(capacity: 0)))
            .assumeIsolated().whenComplete { _ in context.close(promise: nil) }
    }

    private func partnerCloseOutput() {
        guard let context else { return }
        outputClosed = true
        if inputClosed {
            context.close(promise: nil)
            return
        }
        context.flush()
        context.close(mode: .output).assumeIsolated().whenFailure { _ in
            // No half-closure on this channel: close it all.
            context.close(promise: nil)
        }
    }

    private func partnerMayRead() {
        if readPending, let context {
            readPending = false
            context.read()
        }
    }

    private func armStallTimer(_ context: ChannelHandlerContext) {
        guard stallTimer == nil else { return }
        stallTimer = context.eventLoop.assumeIsolated().scheduleTask(in: stallTimeout) { [weak self] in
            guard let self else { return }
            self.log.event(.connectionClosed, device: self.device, reason: "write stall in a WebSocket relay")
            let partner = self.partner
            context.close(promise: nil)
            partner?.partnerClose()
        }
    }
}

// MARK: Noticing a client that leaves mid-response

/// While a response streams (SSE, a long download), NIO's HTTPServerPipelineHandler stops reading from the client, so
/// that pipelined requests wait their turn. That also hides a client that has left: its close_notify or FIN sits unread
/// until a write fails, which for a quiet event stream may be never, and the upstream connection stays open with it.
///
/// This handler sits below the HTTP codec and keeps one read outstanding while the gateway says a response is
/// streaming, so the close is seen at once. Whatever arrives meanwhile goes on up (the pipeline handler queues it);
/// more than `limit` bytes of it closes the connection, since browsers don't pipeline behind a stream.
final class ClientDepartureWatcher: ChannelInboundHandler, RemovableChannelHandler {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer

    private let limit: Int
    private var context: ChannelHandlerContext?
    private var watching = false
    private var bytesWhileWatching = 0

    init(limit: Int = 64 * 1024) {
        self.limit = limit
    }

    func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        self.context = nil
    }

    /// The gateway is streaming a response whose request is complete: keep reading.
    func startWatching() {
        guard !watching, let context else { return }
        watching = true
        bytesWhileWatching = 0
        context.read()
    }

    func stopWatching() {
        watching = false
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        if watching {
            bytesWhileWatching += unwrapInboundIn(data).readableBytes
            if bytesWhileWatching > limit {
                watching = false
                context.close(promise: nil)
                return
            }
        }
        context.fireChannelRead(data)
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        context.fireChannelReadComplete()
        if watching { context.read() }
    }
}
