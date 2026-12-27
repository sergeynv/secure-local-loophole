// Netwatch (docs/DESIGN.md 5): SCDynamicStore notifications in process, so a network change re-classifies the
// interfaces at once, and a poll as the safety net. Adapted from smgw's SMGNet/NetworkWatcher.swift: no VPN services
// to follow, and the poll every 60 s rather than 5, since the events carry the changes.
//
//     SCDynamicStore (keys and patterns below) ──► callback on the watcher's queue
//            │ coalesced: the first change schedules one reading 200 ms later; changes until then join it
//            ▼
//     snapshot (getifaddrs, ipconfig, SystemConfiguration, ARP) ──► NetworkClassifier ──► changed? ──► handler
//            ▲
//     every 60 s, whatever happened
//
// The handler gets the full list of observations each time it changes; the daemon then recomputes the exposure plan
// and applies it to the ListenerSet, which closes what's no longer trusted.

import Dispatch
import Foundation
import NIOConcurrencyHelpers
import SLLCore
import SystemConfiguration

/// The debounce as a pure state machine. "Coalescing", not "resetting": the first event of a burst fixes when the
/// reading happens, so a stream of notifications can't postpone it forever, and a lost network is seen within one
/// delay of its first notification.
public struct Coalescer: Equatable, Sendable {
    public private(set) var isPending = false

    public init() {}

    /// An event arrived. True if the caller must schedule a reading (none is pending yet).
    public mutating func event() -> Bool {
        if isPending { return false }
        isPending = true
        return true
    }

    /// The scheduled reading runs now; events from here on schedule the next one.
    public mutating func fire() {
        isPending = false
    }
}

public final class NetworkWatcher: @unchecked Sendable {
    public typealias Handler = @Sendable ([InterfaceObservation]) -> Void

    /// What changes when an interface gains or loses an address, a link, or a Wi-Fi network.
    public static let notificationKeys = ["State:/Network/Global/IPv4"]
    public static let notificationPatterns = [
        "State:/Network/Interface/[^/]+/(IPv4|Link|AirPort)",
        "State:/Network/Service/[^/]+/IPv4",
    ]
    /// How long a burst of events is gathered before the one reading it makes.
    public static let defaultDebounce = DispatchTimeInterval.milliseconds(200)
    /// The safety net's interval: a change the events missed is seen within it.
    public static let defaultPollInterval = DispatchTimeInterval.seconds(60)

    private let source: any NetworkSource
    private let debounce: DispatchTimeInterval
    private let pollInterval: DispatchTimeInterval
    private let handler: Handler
    /// Everything below is touched only on this queue.
    private let queue: DispatchQueue
    private let onQueueKey = DispatchSpecificKey<Bool>()
    private var store: SCDynamicStore?
    private var poll: DispatchSourceTimer?
    private var coalescer = Coalescer()
    private var last: [InterfaceObservation]?
    private var running = false
    /// `last`, readable from anywhere, the handler included.
    private let delivered = NIOLockedValueBox<[InterfaceObservation]?>(nil)

    /// - Parameters:
    ///   - handler: called on the watcher's queue with every interface's observation, first at `start()`, then
    ///     whenever any of them changes. It may call `current`, `refresh()` and `stop()`. It should return quickly
    ///     (hand the work to the daemon's own actor): readings wait for it.
    public init(
        source: any NetworkSource = SystemNetworkSource(), debounce: DispatchTimeInterval = defaultDebounce,
        pollInterval: DispatchTimeInterval = defaultPollInterval, handler: @escaping Handler
    ) {
        self.source = source
        self.debounce = debounce
        self.pollInterval = pollInterval
        self.handler = handler
        queue = DispatchQueue(label: "secure-local-loophole.netwatch")
        queue.setSpecific(key: onQueueKey, value: true)
    }

    /// Runs `body` on the queue: inline when already there (the handler calling back), else synchronously.
    private func onQueue<T>(_ body: () throws -> T) rethrows -> T {
        DispatchQueue.getSpecific(key: onQueueKey) == true ? try body() : try queue.sync(execute: body)
    }

    /// Call `stop()` before letting go of the watcher: the store's callback holds an unretained pointer to it.
    deinit {
        if let store { SCDynamicStoreSetDispatchQueue(store, nil) }
        poll?.cancel()
    }

    /// Subscribes to the dynamic store, starts the poll, and delivers the first reading before returning. Throws if
    /// the store can't be subscribed to: the daemon then opens nothing (fail closed), since it would learn of a
    /// lost network only by the poll.
    public func start() throws {
        try onQueue {
            guard !running else { return }
            var context = SCDynamicStoreContext(
                version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil,
                copyDescription: nil)
            let callback: SCDynamicStoreCallBack = { _, _, info in
                guard let info else { return }
                Unmanaged<NetworkWatcher>.fromOpaque(info).takeUnretainedValue().changed()
            }
            guard let store = SCDynamicStoreCreate(nil, "secure-local-loophole" as CFString, callback, &context) else {
                throw NetworkWatcherError.store(String(cString: SCErrorString(SCError())))
            }
            guard SCDynamicStoreSetNotificationKeys(
                store, Self.notificationKeys as CFArray, Self.notificationPatterns as CFArray)
            else {
                throw NetworkWatcherError.store(String(cString: SCErrorString(SCError())))
            }
            guard SCDynamicStoreSetDispatchQueue(store, queue) else {
                throw NetworkWatcherError.store(String(cString: SCErrorString(SCError())))
            }
            self.store = store
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + pollInterval, repeating: pollInterval, leeway: .milliseconds(250))
            timer.setEventHandler { [weak self] in self?.read() }
            timer.resume()
            poll = timer
            running = true
            read()
        }
    }

    public func stop() {
        onQueue {
            if let store { SCDynamicStoreSetDispatchQueue(store, nil) }
            store = nil
            poll?.cancel()
            poll = nil
            running = false
        }
    }

    /// Reads again soon, as if the network had changed.
    public func refresh() {
        queue.async { self.changed() }
    }

    /// The last observations delivered, or nil before the first.
    public var current: [InterfaceObservation]? { delivered.withLockedValue { $0 } }

    // MARK: On the queue

    private func changed() {
        dispatchPrecondition(condition: .onQueue(queue))
        guard running, coalescer.event() else { return }
        queue.asyncAfter(deadline: .now() + debounce) { [weak self] in
            guard let self else { return }
            self.coalescer.fire()
            self.read()
        }
    }

    private func read() {
        dispatchPrecondition(condition: .onQueue(queue))
        guard running else { return }
        let observations = NetworkClassifier.observations(source.snapshot())
        guard observations != last else { return }
        last = observations
        delivered.withLockedValue { $0 = observations }
        handler(observations)
    }
}

public enum NetworkWatcherError: Error, Equatable, CustomStringConvertible {
    case store(String)

    public var description: String {
        switch self {
        case .store(let why): return "the network can't be watched: SCDynamicStore: \(why)"
        }
    }
}
