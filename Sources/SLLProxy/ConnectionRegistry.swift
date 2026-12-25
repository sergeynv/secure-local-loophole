// Every open connection of the engine, for the caps and for removals (docs/DESIGN.md 7, 10). Copied from smgw's
// SMGProxy/ConnectionRegistry.swift.
//
// Caps: 512 connections in all, 128 per device, 16 per source address while still unauthenticated (which bounds
// the 120 s handshakes Safari's certificate sheet needs). The last 128 of the 512 are kept for addresses that have
// presented an enrolled device's certificate in the last hour: a connection from any other address is admitted only
// while fewer than 384 are open, so someone on the network with many addresses, holding unfinished handshakes for
// 120 s each, can't fill the cap against the devices in use. A new connection is only an address when it arrives, as
// unfinished as an attacker's, so the reserve goes by the address's record, not the connection's. And when the device
// list shrinks, `reauthorize(using:)` closes every open connection of a device that's no longer allowed, idle
// keep-alive, SSE streams and WebSockets included.

import Foundation
import NIOConcurrencyHelpers
import NIOCore

/// The caps on connections (docs/DESIGN.md 10).
public struct ConnectionLimits: Sendable, Hashable {
    public var maxConnections = 512
    public var maxConnectionsPerDevice = 128
    public var maxUnauthenticatedPerSource = 16
    /// Of `maxConnections`, kept for addresses that have presented an enrolled device's certificate recently: any
    /// other address's connection is admitted only while fewer than `maxConnections - reservedForDevices` are open.
    public var reservedForDevices = 128
    /// How long an address counts as a device's after its last device connection was opened or closed.
    public var deviceAddressMemory: TimeInterval = 3600

    public init() {}
}

/// The engine's open connections. Thread-safe; shared by every listener of an engine.
public final class ConnectionRegistry: Sendable {
    /// A connection's handle in the registry.
    public struct ID: Hashable, Sendable {
        fileprivate let value: UInt64
    }

    /// Why a connection wasn't admitted.
    public enum Refusal: String, Sendable, Error {
        case tooManyConnections = "too many connections"
        case tooManyFromSource = "too many unauthenticated connections from this source"
        case tooManyForDevice = "too many connections for this device"
    }

    private struct Entry {
        let channel: any Channel
        let source: String
        var fingerprint: CertificateFingerprint?
        var device: DeviceIdentity?
    }

    private struct State {
        var next: UInt64 = 1
        var entries: [UInt64: Entry] = [:]
        var unauthenticatedBySource: [String: Int] = [:]
        var byDevice: [String: Int] = [:]
        /// Open device connections per address, and when each address last opened or closed one.
        var devicesBySource: [String: Int] = [:]
        var deviceSourceSeen: [String: Date] = [:]
    }

    public let limits: ConnectionLimits
    private let state = NIOLockedValueBox(State())
    private let now: @Sendable () -> Date

    public init(limits: ConnectionLimits = ConnectionLimits(), now: @escaping @Sendable () -> Date = { Date() }) {
        self.limits = limits
        self.now = now
    }

    /// Admits a new connection, still unauthenticated, or says why not.
    public func admit(_ channel: any Channel, source: String) -> Result<ID, Refusal> {
        let date = now()
        return state.withLockedValue { s in
            let cap = isDeviceSource(source, at: date, in: &s)
                ? limits.maxConnections : limits.maxConnections - limits.reservedForDevices
            guard s.entries.count < cap else { return .failure(.tooManyConnections) }
            guard s.unauthenticatedBySource[source, default: 0] < limits.maxUnauthenticatedPerSource else {
                return .failure(.tooManyFromSource)
            }
            let id = s.next
            s.next += 1
            s.entries[id] = Entry(channel: channel, source: source)
            s.unauthenticatedBySource[source, default: 0] += 1
            return .success(ID(value: id))
        }
    }

    /// Marks a connection as a device's, once its handshake is over; refused past the per-device cap.
    public func authenticate(
        _ id: ID, fingerprint: CertificateFingerprint, device: DeviceIdentity?
    ) -> Result<Void, Refusal> {
        let date = now()
        return state.withLockedValue { s in
            guard var entry = s.entries[id.value], entry.fingerprint == nil else { return .success(()) }
            if let device, s.byDevice[device.id, default: 0] >= limits.maxConnectionsPerDevice {
                return .failure(.tooManyForDevice)
            }
            Self.decrement(&s.unauthenticatedBySource, entry.source)
            entry.fingerprint = fingerprint
            entry.device = device
            if let device {
                s.byDevice[device.id, default: 0] += 1
                s.devicesBySource[entry.source, default: 0] += 1
                s.deviceSourceSeen[entry.source] = date
            }
            s.entries[id.value] = entry
            return .success(())
        }
    }

    /// Takes a closed connection off the books.
    public func remove(_ id: ID) {
        let date = now()
        state.withLockedValue { s in
            guard let entry = s.entries.removeValue(forKey: id.value) else { return }
            if entry.fingerprint == nil {
                Self.decrement(&s.unauthenticatedBySource, entry.source)
            } else if let device = entry.device {
                Self.decrement(&s.byDevice, device.id)
                Self.decrement(&s.devicesBySource, entry.source)
                s.deviceSourceSeen[entry.source] = date
            }
        }
    }

    /// Whether `source` has presented an enrolled device's certificate recently: it has a device connection open, or
    /// had one within `deviceAddressMemory`. Forgets the addresses whose time is up, so the record stays as small as the
    /// devices' addresses.
    private func isDeviceSource(_ source: String, at date: Date, in s: inout State) -> Bool {
        let horizon = date.addingTimeInterval(-limits.deviceAddressMemory)
        let open = s.devicesBySource
        s.deviceSourceSeen = s.deviceSourceSeen.filter { $0.value >= horizon || open[$0.key] != nil }
        return s.devicesBySource[source] != nil || s.deviceSourceSeen[source] != nil
    }

    /// Whether `source` gets the connections kept for devices now.
    public func isDeviceAddress(_ source: String) -> Bool {
        let date = now()
        return state.withLockedValue { s in isDeviceSource(source, at: date, in: &s) }
    }

    /// Closes every connection whose certificate the device list no longer authorizes at `date`. Call it whenever the
    /// list shrinks (a removal; an expiry, checked now and then). Returns how many were closed.
    @discardableResult
    public func reauthorize(using authorizer: any DeviceAuthorizer, at date: Date = Date()) -> Int {
        // Only connections that are a device's: on the setup port, a certificate the list doesn't know (a device
        // re-enrolling with its old identity) was never authorized, so a removal elsewhere is no reason to drop it.
        // Every connection on a required port is a device's: the handshake refuses one that isn't.
        let entries = state.withLockedValue { s in
            s.entries.values.filter { $0.device != nil }.map { ($0.channel, $0.fingerprint) }
        }
        // The device list is asked outside the registry's lock: it has a lock of its own.
        let doomed: [any Channel] = entries.compactMap { channel, fingerprint in
            guard let fingerprint else { return nil }
            let authorization = authorizer.authorization(forCertificateSHA256: fingerprint, at: date)
            return authorization.authorizedDevice == nil ? channel : nil
        }
        // Closing outside the lock: a channel's close runs its handlers, which call `remove`.
        for channel in doomed { channel.close(promise: nil) }
        return doomed.count
    }

    /// Closes every connection (the daemon stopping, the network turning untrusted).
    public func closeAll() {
        let all = state.withLockedValue { s in s.entries.values.map(\.channel) }
        for channel in all { channel.close(promise: nil) }
    }

    public var count: Int { state.withLockedValue { $0.entries.count } }

    public func count(forDevice id: String) -> Int { state.withLockedValue { $0.byDevice[id, default: 0] } }

    private static func decrement(_ counts: inout [String: Int], _ key: String) {
        let n = counts[key, default: 0] - 1
        counts[key] = n > 0 ? n : nil
    }
}

/// Admits each connection into the registry when it becomes active, and takes it off when it closes.
final class ConnectionGuardHandler: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer

    private let registry: ConnectionRegistry
    private let connection: ConnectionState
    private var refused = false

    init(registry: ConnectionRegistry, connection: ConnectionState) {
        self.registry = registry
        self.connection = connection
    }

    func channelActive(context: ChannelHandlerContext) {
        switch registry.admit(context.channel, source: connection.remoteHost) {
        case .success(let id):
            connection.registryID = id
            context.fireChannelActive()
        case .failure(let refusal):
            refused = true
            connection.log.event(.connectionRefused, reason: refusal.rawValue)
            context.close(promise: nil)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        if !refused { context.fireChannelRead(data) }
    }

    func channelInactive(context: ChannelHandlerContext) {
        if let id = connection.registryID {
            registry.remove(id)
            connection.registryID = nil
        }
        context.fireChannelInactive()
    }
}
