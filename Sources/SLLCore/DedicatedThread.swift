// Blocking work, each call on a thread of its own: the setup app, the keychain, the peer lookup, openssl, netstat.
// Never on GCD's shared pool: a work item there that blocks or spins holds one of its few threads, and enough of them
// starve everything queued behind (a child never spawned, a peer looked up after its client gave up). And with a
// deadline for whoever awaits it: the caller goes on when the deadline passes, even if the work is still stuck, so
// nothing that answers a request waits without a bound. Copied from smgw's SMGApprove/DedicatedThread.swift (37d8c24),
// where it fixed a live hang.

import Foundation
import Synchronization

/// What a bounded wait throws when its deadline passed first.
public struct DeadlinePassed: Error, Equatable, CustomStringConvertible {
    public let what: String
    public let seconds: TimeInterval

    public init(what: String, seconds: TimeInterval) {
        self.what = what
        self.seconds = seconds
    }

    public var description: String { "\(what) didn't finish within \(Int(seconds.rounded(.up))) s" }
}

public enum DedicatedThread {
    /// The deadlines' timers: a serial queue, which GCD serves from its overcommit pool, apart from the shared one that
    /// blocked work can use up.
    static let timers = DispatchQueue(label: "secure-local-loophole.deadlines")
    static let stackSize = 4 << 20

    /// Runs `body` on a new thread, and returns what it returns. With a `timeout`, throws `DeadlinePassed` once that
    /// has passed, whether or not `body` is done; it then runs to its end unobserved.
    public static func run<T: Sendable>(
        _ what: String, timeout: TimeInterval? = nil, _ body: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, any Error>) in
            let once = ResumeOnce(continuation)
            start(what) { once.resume(Result { try body() }) }
            if let timeout {
                timers.asyncAfter(deadline: .now() + timeout) {
                    once.resume(.failure(DeadlinePassed(what: what, seconds: timeout)))
                }
            }
        }
    }

    /// Starts `body` on a new thread, and returns at once.
    public static func start(_ what: String, _ body: @escaping @Sendable () -> Void) {
        let thread = Thread { body() }
        thread.stackSize = stackSize
        thread.name = "loophole: \(what)"
        thread.start()
    }

    /// Calls `body` after `delay`, from the deadlines' queue: for timers that mustn't wait on GCD's shared pool.
    public static func after(_ delay: TimeInterval, _ body: @escaping @Sendable () -> Void) {
        timers.asyncAfter(deadline: .now() + delay, execute: body)
    }
}

/// A continuation resumed by whichever comes first: the work, or its deadline.
final class ResumeOnce<T: Sendable>: Sendable {
    private let continuation: Mutex<CheckedContinuation<T, any Error>?>

    init(_ continuation: CheckedContinuation<T, any Error>) { self.continuation = Mutex(continuation) }

    func resume(_ result: Result<T, any Error>) {
        let c = continuation.withLock { c -> CheckedContinuation<T, any Error>? in
            defer { c = nil }
            return c
        }
        c?.resume(with: result)
    }
}

/// A value that one side sets once and any number of tasks await: the peer lookup started at a request's head, read
/// when its body has arrived.
public final class Eventual<T: Sendable>: Sendable {
    private let state = Mutex<(value: T?, waiters: [CheckedContinuation<T, Never>])>((nil, []))

    public init() {}

    /// Sets the value, if none was set yet; returns whether this call set it.
    @discardableResult
    public func set(_ value: T) -> Bool {
        let waiters = state.withLock { s -> [CheckedContinuation<T, Never>]? in
            guard s.value == nil else { return nil }
            s.value = value
            defer { s.waiters = [] }
            return s.waiters
        }
        guard let waiters else { return false }
        waiters.forEach { $0.resume(returning: value) }
        return true
    }

    public var current: T? { state.withLock { $0.value } }

    public func value() async -> T {
        await withCheckedContinuation { (c: CheckedContinuation<T, Never>) in
            let ready = state.withLock { s -> T? in
                if let v = s.value { return v }
                s.waiters.append(c)
                return nil
            }
            if let ready { c.resume(returning: ready) }
        }
    }
}
