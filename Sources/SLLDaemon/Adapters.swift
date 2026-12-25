// The adapters between the modules (docs/DESIGN.md 2): which listener a new connection belongs to, and where the
// engine's log lines go. Everything an event loop asks is answered from memory under a lock: never the disk, a
// subprocess or the daemon's actor. Adapted from smgw's SMGDaemon/Adapters.swift.

import Foundation
import NIOConcurrencyHelpers
import NIOCore
import SLLCore
import SLLNet
import SLLProxy

/// The `GatewayListener` for each open binding. SLLNet's NIO factory calls `initialize` for every accepted
/// connection; one whose binding has no listener here (it's closing, or was never wanted) is refused. A reissued
/// server certificate replaces a binding's listener here: the socket stays open, and every new connection presents
/// the new certificate.
public final class ListenerDirectory: Sendable {
    public struct NotListening: Error {}

    private let box = NIOLockedValueBox([Binding: GatewayListener]())

    public init() {}

    public func set(_ listeners: [Binding: GatewayListener]) { box.withLockedValue { $0 = listeners } }

    public func listener(for binding: Binding) -> GatewayListener? { box.withLockedValue { $0[binding] } }

    public var bindings: Set<Binding> { box.withLockedValue { Set($0.keys) } }

    public func initialize(_ channel: any Channel, _ binding: Binding) -> EventLoopFuture<Void> {
        guard let listener = listener(for: binding) else {
            return channel.eventLoop.makeFailedFuture(NotListening())
        }
        return listener.childChannelInitializer(channel)
    }
}

/// The engine's lines go to loophole.log as they are. A request from a device also notes it as seen (the device
/// list's last-seen time) and tells whoever waits for a certificate's first request: the open setup, which ticks
/// "enrolled" on the new device's.
public struct EngineLogSink: ProxyLogSink {
    public let log: GatewayLog
    public let devices: DeviceStore
    /// Told of every request by an enrolled device: its certificate and the port it came in on.
    public let seen: @Sendable (SHA256Fingerprint, Int) -> Void

    public init(log: GatewayLog, devices: DeviceStore, seen: @escaping @Sendable (SHA256Fingerprint, Int) -> Void = { _, _ in }) {
        self.log = log
        self.devices = devices
        self.seen = seen
    }

    public func record(_ event: ProxyLogEvent) {
        log.raw(event.line)
        guard event.kind == .request, let device = event.device, let id = try? DeviceID(device.id) else { return }
        devices.noteSeen(id: id, at: event.time)
        if let entry = devices.device(id: id), let port = Self.port(of: event.local) { seen(entry.sha256, port) }
    }

    /// "192.168.1.20:8443" to its port.
    static func port(of text: String) -> Int? {
        guard let colon = text.lastIndex(of: ":") else { return nil }
        return Int(text[text.index(after: colon)...])
    }
}
