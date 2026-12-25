// The presence gate (docs/DESIGN.md 6): Touch ID, or the login password, before a device is enrolled. A yes or no in
// the app, not a signature: nothing is signed, and the app holds no keys. Adapted from smgw's
// SMGApprove/Platform/SecureEnclaveSigner.swift (37d8c24): its LAContext use and its map of LAError codes, without the
// Secure Enclave key.
//
// `.deviceOwnerAuthentication`, not the biometric policy: the password must work with the lid closed. Reuse 0, so an
// unlock a moment ago doesn't count. The sheet is withdrawn (`invalidate`) when nobody answers within the timeout.
//
// Never used by the tests: they use fakes of `PresenceGate`, and check the mapping, which is a pure function.

import Foundation
import LocalAuthentication
import SLLCore
import Synchronization

/// Asks the user to confirm, and blocks until they did, declined, or `timeout` passed. Call it off the main thread.
public protocol PresenceGate: Sendable {
    /// Returns once the user confirmed; throws a `SetupAppError` (`denied`, `cancelled`, `timed-out`, `unavailable`)
    /// otherwise.
    func confirm(reason: String, timeout: TimeInterval) throws(SetupAppError)
}

/// LocalAuthentication's sheet: "Secure Localhost Loophole is trying to <reason>."
public struct LocalAuthenticationGate: PresenceGate {
    public init() {}

    public func confirm(reason: String, timeout: TimeInterval) throws(SetupAppError) {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        var canError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &canError) else {
            throw PresenceErrors.map(canError, timedOut: false, timeout: timeout, asking: false)
        }
        // LAContext isn't Sendable; it's documented as safe to invalidate from another thread.
        nonisolated(unsafe) let ctx = context
        let timedOut = Atomic<Bool>(false)
        let answered = Atomic<Bool>(false)
        DedicatedThread.after(timeout) {
            guard !answered.load(ordering: .acquiring) else { return }
            timedOut.store(true, ordering: .releasing)
            ctx.invalidate()
        }
        let done = DispatchSemaphore(value: 0)
        let answer = Mutex<(ok: Bool, error: NSError?)>((false, nil))
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, error in
            answer.withLock { $0 = (ok, error as NSError?) }
            done.signal()
        }
        // The reply follows `invalidate` at once; the slack is for a reply that never comes.
        let replied = done.wait(timeout: .now() + timeout + 5) == .success
        answered.store(true, ordering: .releasing)
        context.invalidate()
        guard replied else { throw PresenceErrors.map(nil, timedOut: true, timeout: timeout) }
        let (ok, error) = answer.withLock { $0 }
        if ok, !timedOut.load(ordering: .acquiring) { return }
        throw PresenceErrors.map(error, timedOut: timedOut.load(ordering: .acquiring), timeout: timeout)
    }
}

public enum PresenceErrors {
    /// What a refused or failed evaluation means for the daemon. `asking` is false when the policy couldn't even be
    /// evaluated (`canEvaluatePolicy` said no): whatever the reason, there's no way to ask now.
    public static func map(_ error: NSError?, timedOut: Bool, timeout: TimeInterval, asking: Bool = true) -> SetupAppError {
        if timedOut { return SetupAppError(.timedOut, "nobody answered within \(Int(timeout)) s") }
        let text = error?.localizedDescription ?? "unknown"
        guard asking else { return SetupAppError(.unavailable, "can't ask for Touch ID or the password now: \(text)") }
        guard let error, error.domain == LAErrorDomain, let code = LAError.Code(rawValue: error.code) else {
            return SetupAppError(.denied, "not confirmed: \(text)")
        }
        switch code {
        case .userCancel, .userFallback: return SetupAppError(.cancelled, "the user cancelled")
        case .systemCancel, .appCancel: return SetupAppError(.cancelled, "the system withdrew the prompt")
        case .authenticationFailed: return SetupAppError(.denied, "authentication failed")
        case .passcodeNotSet, .notInteractive, .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout:
            return SetupAppError(.unavailable, "can't ask for Touch ID or the password now: \(text)")
        default: return SetupAppError(.denied, "not confirmed: \(text)")
        }
    }
}
