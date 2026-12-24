// The open listeners, kept equal to the exposure plan's bindings (docs/DESIGN.md 5). The decisions are ListenerPlan's;
// this applies them through a `ListenerFactory`: NIO in the daemon, a fake in the tests. Copied from smgw's
// SMGNet/ListenerSet.swift.
//
// Fail closed:
//   - closes come before opens, and every close also closes the connections that listener accepted;
//   - `isWanted` is readable from any thread at once, so an accept on a listener that's about to close is refused
//     even before its close has run;
//   - a failed open is recorded (the page shows it) and retried on the next apply.

import Foundation
import NIOConcurrencyHelpers
import SLLCore

/// Opens listeners.
public protocol ListenerFactory: Sendable {
    /// Opens a server for `binding`: bound to its address and port, pinned to its interface. Throws if any of that
    /// fails; nothing stays open then.
    func open(_ binding: Binding, isWanted: @escaping @Sendable (Binding) -> Bool) async throws -> any OpenListener
}

/// One open server.
public protocol OpenListener: Sendable {
    var binding: Binding { get }
    /// Closes the server and every connection it accepted. A close that fails still counts as closed.
    func close() async
}

/// The state the page shows per binding.
public struct ListenerStatus: Equatable, Sendable {
    public var open: Set<Binding>
    /// Bindings wanted but not open: the bind's error, or ListenerPlan's refusal.
    public var failed: [Binding: String]

    public init(open: Set<Binding> = [], failed: [Binding: String] = [:]) {
        self.open = open
        self.failed = failed
    }
}

public actor ListenerSet {
    private let factory: any ListenerFactory
    private var listeners: [Binding: any OpenListener] = [:]
    private var failed: [Binding: String] = [:]
    private var desired: Set<Binding> = []
    private var applying = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    /// What may accept connections right now: open, and still wanted.
    private let wanted = NIOLockedValueBox(Set<Binding>())

    public init(factory: any ListenerFactory) {
        self.factory = factory
    }

    /// Whether `binding` may still accept a connection. Set before any close runs.
    public nonisolated func isWanted(_ binding: Binding) -> Bool {
        wanted.withLockedValue { $0.contains(binding) }
    }

    /// Makes the open listeners match `bindings`, and returns once they do (or match a later call's, if one came
    /// meanwhile). Calls made during an apply are folded into it: the last one wins.
    @discardableResult
    public func apply(_ bindings: Set<Binding>) async -> ListenerStatus {
        desired = bindings
        // Stop accepting on what's going away before anything else.
        wanted.withLockedValue { $0.formIntersection(bindings) }
        if applying {
            await withCheckedContinuation { waiters.append($0) }
            return status
        }
        applying = true
        while true {
            let target = desired
            let changes = ListenerPlan.changes(open: Set(listeners.keys), desired: target)
            wanted.withLockedValue { $0.subtract(changes.close) }
            for b in changes.close {
                if let l = listeners.removeValue(forKey: b) { await l.close() }
            }
            failed = changes.refused
            for b in changes.open {
                guard desired == target else { break }  // a newer plan came in: start over
                do {
                    let l = try await factory.open(b, isWanted: { [weak self] in self?.isWanted($0) ?? false })
                    if desired.contains(b), changes.refused[b] == nil {
                        listeners[b] = l
                        wanted.withLockedValue { _ = $0.insert(b) }
                    } else {
                        await l.close()
                    }
                } catch {
                    failed[b] = String(describing: error)
                }
            }
            if desired == target { break }
        }
        applying = false
        let resumed = waiters
        waiters = []
        resumed.forEach { $0.resume() }
        return status
    }

    /// Closes everything: at shutdown, or when the config or the network can't be read.
    public func closeAll() async {
        await apply([])
    }

    public var status: ListenerStatus {
        ListenerStatus(open: Set(listeners.keys), failed: failed.filter { desired.contains($0.key) })
    }
}
