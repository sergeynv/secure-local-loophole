// The setup app's session (docs/DESIGN.md 6): what the app holds while the QR window is open, what the window draws,
// and the loop that drives it over the daemon's lines, a 1 s tick and the window's actions. Adapted from smgw's
// SMGApprove/SetupSession.swift (37d8c24), without the grant, the code-derived key, the device record or revoke.
//
// The code is made here, after Touch ID, and lives only here: in this struct, the QR the window draws from
// `qrPayload`, and nowhere else. The daemon gets its SHA-256 in `started`, and the code itself only from the device at
// redemption. Once the daemon says it was redeemed, the session drops it and the QR goes.
//
// A redemption issues nothing until the user approves it here (docs/DESIGN.md 6): the window shows who redeemed the
// code, from where, and which addresses downloaded the CA profile, and asks Approve or Reject. No answer within
// 5 minutes closes the setup.

import Foundation
import SLLCore
import Synchronization

public struct SetupSession: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The Touch ID sheet's words: "Secure Localhost Loophole is trying to enroll a new device."
    public static let presenceReason = "enroll a new device"
    /// How long the sheet waits before it's withdrawn.
    public static let presenceTimeout: TimeInterval = 60
    /// After redemption, how long the window waits for the user's Approve or Reject (the daemon's own limit too).
    public static let approvalTimeout: TimeInterval = 300
    /// After approval, how long the identity profile may wait to be downloaded (the daemon's own limit too).
    public static let profileTimeout: TimeInterval = 600
    /// After the new certificate's first request, how long the window stays to show it.
    public static let enrolledGrace: TimeInterval = 30
    /// The `closed` reason of a setup that enrolled its device.
    public static let enrolledReason = "enrolled"
    /// The `closed` reason of a redemption the user rejected.
    public static let rejectedReason = "rejected on this Mac"

    /// What the window lists, in order.
    public enum Step: String, CaseIterable, Sendable {
        case caDownloaded = "CA profile downloaded"
        case caTrusted = "CA trusted on the device"
        case codeRedeemed = "Code redeemed"
        case approved = "Approved on this Mac"
        case profileFetched = "Identity profile downloaded"
        case enrolled = "Enrolled"
    }

    /// Who redeemed the code, as the daemon reports it, and which addresses downloaded the CA profile.
    public struct Redemption: Equatable, Sendable {
        public let name: String
        public let model: String
        public let from: IPv4Address
        /// The addresses that downloaded the CA profile during this setup, as the daemon saw them.
        public let caFrom: [IPv4Address]
        public let at: Date

        /// Why this redemption deserves a second look, or nil: the redeemer isn't the one address that downloaded the
        /// CA profile. Someone else may have read the code off the device's page.
        public var warning: String? {
            let list = caFrom.map(\.description).joined(separator: ", ")
            if caFrom.isEmpty {
                return "No device downloaded the CA profile during this setup. Approve only if this device already "
                    + "trusts the CA because it's enrolling again."
            }
            if !caFrom.contains(from) {
                return "The CA profile was downloaded from \(list), not from \(from). Reject unless you know why."
            }
            if caFrom.count > 1 {
                return "The CA profile was downloaded from \(caFrom.count) addresses: \(list). Reject unless you know why."
            }
            return nil
        }
    }

    /// The user's answer to the redemption.
    public enum Decision: Equatable, Sendable {
        case approved(at: Date)
        case rejected
    }

    /// The code, kept out of reflection: `dump` and mirrors see no bytes.
    private struct Secret: Sendable, CustomReflectable {
        let code: EnrollmentCode
        var customMirror: Mirror { Mirror(self, children: [], displayStyle: .struct) }
    }

    public let request: EnrollRequest
    /// The `started` line: the code's SHA-256 and the first address.
    public let started: Started
    /// When the code was made: the countdown runs from here.
    public let startedAt: Date
    public private(set) var address: IPv4Address
    private var secret: Secret?
    public private(set) var done: Set<Step> = []
    public private(set) var redemption: Redemption?
    public private(set) var decision: Decision?
    public private(set) var enrolledPort: Int?
    private var enrolledAt: Date?
    /// Why the session ended, once it has.
    public private(set) var closed: String?

    /// Checks `request`, asks `gate` for Touch ID or the password, and only then makes the code. Blocks for the sheet:
    /// call it off the main thread.
    public static func begin(
        _ request: EnrollRequest, gate: any PresenceGate, now: () -> Date = Date.init
    ) throws(SetupAppError) -> SetupSession {
        try request.validate()
        try gate.confirm(reason: presenceReason, timeout: presenceTimeout)
        return try SetupSession(request: request, code: EnrollmentCode.random(), at: now())
    }

    init(request: EnrollRequest, code: EnrollmentCode, at now: Date) throws(SetupAppError) {
        try request.validate()
        self.request = request
        secret = Secret(code: code)
        started = Started(codeSHA256: code.sha256, address: request.address)
        startedAt = now
        address = request.address
    }

    // MARK: What the window shows

    /// When an unredeemed code expires.
    public var expires: Date { startedAt.addingTimeInterval(TimeInterval(request.expiresIn)) }

    /// The choice the QR points at now, and its CA.
    public var choice: EnrollRequest.Choice { request.choice(address)! }

    /// The QR's text: `http://<address>:9171/setup/#c=<code>`. The code is in the fragment, which browsers don't send.
    /// The only place the code appears. Nil once it's redeemed or the session is over.
    public var qrPayload: String? {
        guard closed == nil, redemption == nil, let secret else { return nil }
        return "\(displayURL)#c=\(secret.code.base64url)"
    }

    /// The URL without the code, for text the accessibility tree can see.
    public var displayURL: String { "http://\(address):\(Ports.setup)/setup/" }

    public func secondsLeft(at now: Date) -> Int { max(0, Int(expires.timeIntervalSince(now).rounded(.down))) }

    public var isClosed: Bool { closed != nil }

    // MARK: From the daemon

    public mutating func handle(_ e: DaemonEvent, at now: Date) {
        guard closed == nil else { return }
        switch e {
        case .caDownloaded: done.insert(.caDownloaded)
        case .caTrusted: done.insert(.caTrusted)
        case .redeemed(let name, let model, let from, let caFrom):
            guard redemption == nil else { return }
            redemption = Redemption(
                name: DisplayText.clean(name, max: 40), model: DisplayText.clean(model, max: 16), from: from,
                caFrom: caFrom, at: now)
            done.insert(.codeRedeemed)
            // The code is spent: forget it.
            secret = nil
        case .profileFetched:
            if isApproved { done.insert(.profileFetched) }
        case .enrolled(let port):
            guard isApproved, enrolledAt == nil else { return }
            done.insert(.enrolled)
            enrolledPort = port
            enrolledAt = now
        case .address(let a):
            // The window can only show the CA of an address it was offered.
            guard request.choice(a) != nil else {
                close("loophole moved the setup to \(a), which this window wasn't offered")
                return
            }
            address = a
        case .closed(let why):
            let text = DisplayText.clean(why, max: 120)
            close(text.isEmpty ? "loophole ended the setup" : text)
        }
    }

    /// The app's own timeouts. Returns true once the session is over.
    @discardableResult
    public mutating func tick(at now: Date) -> Bool {
        guard closed == nil else { return true }
        if redemption == nil, now >= expires {
            close("the code expired")
        } else if let r = redemption, decision == nil, now >= r.at.addingTimeInterval(Self.approvalTimeout) {
            close("nobody approved the device within 5 minutes")
        } else if case .approved(let at)? = decision, !done.contains(.profileFetched),
            now >= at.addingTimeInterval(Self.profileTimeout)
        {
            close("the identity profile wasn't downloaded within 10 minutes")
        } else if let e = enrolledAt, now >= e.addingTimeInterval(Self.enrolledGrace) {
            close(Self.enrolledReason)
        }
        return closed != nil
    }

    /// Ends the session, and drops the code. Only the first reason counts.
    public mutating func close(_ why: String) {
        guard closed == nil else { return }
        closed = why
        secret = nil
    }

    // MARK: From the user

    /// Whether the user approved the redemption.
    public var isApproved: Bool {
        if case .approved? = decision { return true }
        return false
    }

    /// Whether the window asks Approve or Reject now: redeemed, no answer yet, still open.
    public var awaitsDecision: Bool { closed == nil && redemption != nil && decision == nil }

    /// Approve: the daemon may list the device and hand it its identity. Only while the window asks.
    public mutating func approve(at now: Date) throws(SetupAppError) {
        guard awaitsDecision else { throw SetupAppError(.badRequest, "there's no redemption to approve now") }
        decision = .approved(at: now)
        done.insert(.approved)
    }

    /// Reject: nothing is issued, and the session ends. Only while the window asks.
    public mutating func reject() throws(SetupAppError) {
        guard awaitsDecision else { throw SetupAppError(.badRequest, "there's no redemption to reject now") }
        decision = .rejected
        close(Self.rejectedReason)
    }

    /// Points the QR at another choice, before redemption: the code stays, its host changes. Returns whether the
    /// address changed.
    @discardableResult
    public mutating func choose(_ a: IPv4Address) throws(SetupAppError) -> Bool {
        guard closed == nil, redemption == nil else { throw SetupAppError(.badRequest, "the address can't change now") }
        guard request.choice(a) != nil else { throw SetupAppError(.badRequest, "\(a) isn't one of the offered addresses") }
        guard a != address else { return false }
        address = a
        return true
    }

    // MARK: Snapshot

    public func snapshot(at now: Date) -> SetupSnapshot {
        let open = closed == nil && redemption == nil
        let ca = choice.ca
        let groups = ca.sha256.grouped.split(separator: " ")
        let steps = Step.allCases.map { step -> SetupSnapshot.StepState in
            var detail: String?
            switch step {
            case .codeRedeemed:
                detail = redemption.map { "by “\($0.name)” (\($0.model)), from \($0.from)" }
            case .enrolled:
                detail = enrolledPort.map { "its first request, on port \($0)" }
            default: break
            }
            return SetupSnapshot.StepState(title: step.rawValue, detail: detail, done: done.contains(step))
        }
        let left = secondsLeft(at: now)
        return SetupSnapshot(
            hostLabel: DisplayText.clean(request.hostLabel, max: 64), address: address,
            choices: request.choices.map {
                SetupSnapshot.Choice(address: $0.address, title: "\($0.address) · \(DisplayText.clean($0.label, max: 80))")
            },
            canChooseAddress: open && request.choices.count > 1,
            ca: SetupSnapshot.CA(
                number: ca.number, name: DisplayText.clean(ca.name, max: 80),
                ranges: ca.ranges.map(\.description).joined(separator: ", "),
                sha256: [groups.prefix(8).joined(separator: " "), groups.dropFirst(8).joined(separator: " ")]),
            qrPayload: qrPayload, displayURL: displayURL, secondsLeft: left,
            countdown: open ? String(format: "The code is valid for %d:%02d", left / 60, left % 60) : nil,
            approval: awaitsDecision ? redemption.map { r in
                let wait = max(0, Int(r.at.addingTimeInterval(Self.approvalTimeout).timeIntervalSince(now).rounded(.down)))
                return SetupSnapshot.Approval(
                    who: "“\(r.name)” (\(r.model)) redeemed the code from \(r.from).",
                    downloads: r.caFrom.isEmpty
                        ? "No address downloaded the CA profile during this setup."
                        : "The CA profile was downloaded from \(r.caFrom.map(\.description).joined(separator: ", ")).",
                    warning: r.warning,
                    countdown: String(format: "Approve or reject within %d:%02d", wait / 60, wait % 60))
            } : nil,
            steps: steps, closed: closed,
            closedLine: closed.map { $0 == Self.enrolledReason ? "Enrolled." : "This setup has ended: \($0)." })
    }

    public var description: String {
        "SetupSession(address: \(address), code: \(secret == nil ? "none" : "redacted"), done: \(done.count) steps, "
            + "closed: \(closed ?? "no"))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(
            self,
            children: [
                "request": request, "started": started, "address": address, "done": done, "redemption": redemption as Any,
                "decision": decision as Any, "closed": closed as Any,
            ], displayStyle: .struct)
    }
}

/// Everything the QR window draws, at one moment.
public struct SetupSnapshot: Equatable, Sendable, CustomStringConvertible, CustomReflectable {
    /// What the window says beside the CA's fingerprint.
    public static let compareAdvice =
        "Compare this with the device before you turn on the CA's trust: it's the only protection against a swapped profile."
    public static let screenWarning = "Don't share your screen while this is open."
    /// The QR view's text when there's no code.
    public static let noCode = "No code: this setup has used it, or is over."
    /// The approval box's heading and advice.
    public static let approvalTitle = "Approve this device?"
    public static let approvalAdvice =
        "Approve only if this is the device you're setting up. Nothing is issued to it until you do."

    /// A redemption waiting for the user's answer: who, from where, the CA profile's downloads, and a warning when
    /// they don't match.
    public struct Approval: Equatable, Sendable {
        /// "“My iPad” (iPad) redeemed the code from 10.20.30.40."
        public let who: String
        /// "The CA profile was downloaded from 10.20.30.40."
        public let downloads: String
        public let warning: String?
        /// "Approve or reject within 4:59".
        public let countdown: String
    }

    public struct Choice: Equatable, Sendable {
        public let address: IPv4Address
        /// "10.20.30.15 · Office Wi-Fi (en0 · Wi-Fi)".
        public let title: String
    }

    /// The CA covering the QR's address.
    public struct CA: Equatable, Sendable {
        public let number: Int
        public let name: String
        /// "10.20.30.0/23, 10.20.40.0/23".
        public let ranges: String
        /// The SHA-256 in groups of four, uppercase, on two lines of eight groups: as Settings shows it.
        public let sha256: [String]
    }

    public struct StepState: Equatable, Sendable {
        public let title: String
        /// Who the certificate went to, and from where; the first request's port.
        public let detail: String?
        public let done: Bool
    }

    public let hostLabel: String
    public let address: IPv4Address
    public let choices: [Choice]
    /// Before redemption, with more than one choice.
    public let canChooseAddress: Bool
    public let ca: CA
    /// The QR's text, with the code. Drawn only, never put in an accessible text field.
    public let qrPayload: String?
    /// The QR's URL without the code.
    public let displayURL: String
    public let secondsLeft: Int
    /// "The code is valid for 9:59", until the code is redeemed or the session is over.
    public let countdown: String?
    /// While the window asks Approve or Reject.
    public let approval: Approval?
    public let steps: [StepState]
    public let closed: String?
    /// "Enrolled." or "This setup has ended: <why>."
    public let closedLine: String?

    /// Every text the window shows as text: all but the QR's payload.
    /// Built in steps: one long `+` chain is past the type checker's limit in a release build.
    public var texts: [String] {
        var out: [String] = [hostLabel, displayURL, ca.name, ca.ranges, Self.compareAdvice, Self.screenWarning, Self.noCode]
        out += ca.sha256
        out += choices.map(\.title)
        for step in steps {
            out.append(step.title)
            if let detail = step.detail { out.append(detail) }
        }
        let lines: [String?] = [countdown, closed, closedLine]
        out += lines.compactMap { $0 }
        if let approval {
            out += [Self.approvalTitle, Self.approvalAdvice, approval.who, approval.downloads, approval.countdown]
            if let warning = approval.warning { out.append(warning) }
        }
        return out
    }

    public var description: String {
        "SetupSnapshot(address: \(address), qr: \(qrPayload == nil ? "none" : "shown"), "
            + "steps done: \(steps.filter(\.done).count), approval: \(approval == nil ? "no" : "asked"), "
            + "closed: \(closed ?? "no"))"
    }

    public var customMirror: Mirror {
        Mirror(
            self,
            children: [
                "hostLabel": hostLabel, "address": address, "choices": choices, "ca": ca, "displayURL": displayURL,
                "secondsLeft": secondsLeft, "approval": approval as Any, "steps": steps, "closed": closed as Any,
            ], displayStyle: .struct)
    }
}

/// Text from the daemon or the device, made safe to show: no format characters (a right-to-left override could
/// reorder what the window says), control characters and runs of white space as one space, trimmed, at most `max`
/// characters.
public enum DisplayText {
    public static func clean(_ s: String, max: Int) -> String {
        var out = ""
        var space = false
        for u in s.unicodeScalars {
            switch u.properties.generalCategory {
            case .format: continue
            case .control, .lineSeparator, .paragraphSeparator, .spaceSeparator:
                space = space || !out.isEmpty
                continue
            default: break
            }
            if space {
                out.unicodeScalars.append(" ")
                space = false
            }
            out.unicodeScalars.append(u)
        }
        guard out.count > max else { return out }
        return max > 1 ? String(out.prefix(max - 1)) + "…" : String(out.prefix(Swift.max(0, max)))
    }
}

// MARK: The session's loop

/// Drives a session: the daemon's lines in, the user's actions and the end out. The setup window feeds it stdin, a 1 s
/// timer and the window's buttons; the tests feed it directly.
///
/// `emit` is called under the runner's lock, in order: `closed` exactly once and last, whatever closes the session
/// (Cancel, the daemon's `closed`, stdin's EOF, a malformed line, the app's own timeouts). It must not block or call
/// back into the runner. `show` gets a snapshot after every change, outside the lock.
public final class SetupRunner: Sendable {
    private struct State: Sendable {
        var session: SetupSession
        var closedEmitted = false
    }

    private let state: Mutex<State>
    private let now: @Sendable () -> Date
    private let emit: @Sendable (AppEvent) -> Void
    private let show: @Sendable (SetupSnapshot) -> Void

    public init(
        session: SetupSession, now: @escaping @Sendable () -> Date = Date.init,
        emit: @escaping @Sendable (AppEvent) -> Void, show: @escaping @Sendable (SetupSnapshot) -> Void = { _ in }
    ) {
        state = Mutex(State(session: session))
        self.now = now
        self.emit = emit
        self.show = show
    }

    /// Whether `closed` has been emitted.
    public var isFinished: Bool { state.withLock { $0.closedEmitted } }

    public func snapshot() -> SetupSnapshot {
        let t = now()
        return state.withLock { $0.session.snapshot(at: t) }
    }

    /// One line from the daemon. A line that doesn't read strictly as an event ends the session.
    public func receive(_ line: Data) {
        let event = Result { () throws(SetupAppError) in try SetupWire.decodeLine(DaemonEvent.self, from: line) }
        update { s, t in
            switch event {
            case .success(let e): s.handle(e, at: t)
            case .failure(let e): s.close("loophole sent a line this app can't read (\(e.message))")
            }
            return []
        }
    }

    /// Once a second: the countdown, and the app's own timeouts.
    public func tick() {
        update { s, t in
            s.tick(at: t)
            return []
        }
    }

    /// stdin ended: the daemon closed the session, or went away.
    public func inputClosed(_ why: String = "loophole ended the setup") {
        update { s, _ in
            s.close(why)
            return []
        }
    }

    /// Cancel, or the window closed: `cancel`, then `closed`.
    public func userCancelled() {
        update { s, _ in
            guard !s.isClosed else { return [] }
            s.close("cancelled")
            return [.cancel]
        }
    }

    /// The address picker: `address`, if the QR moved.
    public func userChose(_ address: IPv4Address) {
        update { s, _ in
            let moved = (try? s.choose(address)) ?? false
            return moved ? [.address(address)] : []
        }
    }

    /// Approve: `approve`, if the window was asking.
    public func userApproved() {
        update { s, t in
            guard (try? s.approve(at: t)) != nil else { return [] }
            return [.approve]
        }
    }

    /// Reject: `reject`, then `closed`, if the window was asking.
    public func userRejected() {
        update { s, _ in
            guard (try? s.reject()) != nil else { return [] }
            return [.reject]
        }
    }

    private func update(_ body: (inout SetupSession, Date) -> [AppEvent]) {
        let t = now()
        let snapshot = state.withLock { st -> SetupSnapshot in
            var out = st.closedEmitted ? [] : body(&st.session, t)
            if let why = st.session.closed, !st.closedEmitted {
                st.closedEmitted = true
                out.append(.closed(why: why))
            }
            out.forEach(emit)
            return st.session.snapshot(at: t)
        }
        show(snapshot)
    }
}
