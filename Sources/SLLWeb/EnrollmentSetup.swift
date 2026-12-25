// One device setup at a time (docs/DESIGN.md 6): its stages, redemption, the identity profile's one-time ticket, the
// timeouts, and the events the QR window shows. Adapted from smgw's SMGWeb/EnrollmentSetup.swift, without the grant,
// its signature, the code-derived key or the signed device record (docs/DESIGN.md 15): the setup app makes the code
// after Touch ID, and the daemon passes only its SHA-256.
//
//   idle ─start(code's SHA-256, address)─► open ─CA profile GET─► ca-downloaded ─https request, same address─► ca-trusted
//                                            └──────────────────── redeem: the right code ─────────────────────┤
//                                                                                                              ▼
//   closed ◄─ reject │ 5 min ─────────────────────────────────────────────────────────────────────────── redeemed
//                                                                                    approve (the setup window) │
//   closed ◄─ first sign-in + 30 s │ cancel │ timeouts │ 5 wrong codes ──── profile-fetched ◄─profile GET─ approved
//
// What it keeps: the SHA-256 of the code (never the code); the addresses that downloaded the CA profile; after
// redemption, the SHA-256 of a ticket; after approval, the identity profile, in memory only, until one GET or
// 10 minutes. Every check that guards the code runs under one lock, so two redemptions can't both pass. A redemption
// issues nothing (docs/DESIGN.md 6): the setup window shows who redeemed and from where, and only its Approve runs the
// issuer (the daemon's key, certificate, PKCS#12, profile and device list), off the caller's thread.

import Foundation
import NIOConcurrencyHelpers
import SLLCerts
import SLLCore

// MARK: What the daemon plugs in

/// The daemon's part of an approved redemption (docs/DESIGN.md 6). Blocking: openssl and the files, so never called on
/// an event loop. It makes a fresh key, the certificate from the device signer, the PKCS#12 and the identity profile
/// (`DeviceSigner.issueDeviceIdentity`), and adds the device to the device list, memory first, then `devices.json`.
/// From its return on, the device is enrolled. Throwing fails the enrollment: the device gets "something went wrong",
/// and the code stays used.
public protocol EnrollmentIssuer: Sendable {
    func enroll(_ request: EnrollmentRequest) throws -> EnrolledDevice
}

/// What the issuer is asked for: display details, never authority (the code's hash was the authority).
public struct EnrollmentRequest: Sendable, Equatable {
    /// The name typed on the device, cleaned (`CertificateName.sanitize`), not empty: the model's word if it cleaned
    /// to nothing.
    public let name: String
    /// "iPad" or "iPhone".
    public let model: String
    /// The address that redeemed the code.
    public let from: String
    /// The device id of an old certificate the redeeming device presented on the setup listener: it's enrolling again,
    /// over that one. The old entry stays until the user removes it (docs/DESIGN.md 6).
    public let replaces: String?

    public init(name: String, model: String, from: String, replaces: String?) {
        self.name = name
        self.model = model
        self.from = from
        self.replaces = replaces
    }
}

/// A device the issuer enrolled.
public struct EnrolledDevice: Sendable {
    public let deviceID: DeviceID
    /// The name in its certificate.
    public let name: String
    /// Its certificate's SHA-256, as the device list has it: its first sign-in ends the setup.
    public let fingerprint: SHA256Fingerprint
    /// A secret: kept in memory and served once.
    public let profile: IdentityProfile

    public init(deviceID: DeviceID, name: String, fingerprint: SHA256Fingerprint, profile: IdentityProfile) {
        self.deviceID = deviceID
        self.name = name
        self.fingerprint = fingerprint
        self.profile = profile
    }

    /// What `DeviceSigner.issueDeviceIdentity` made.
    public init(_ issued: IssuedDeviceIdentity) {
        self.init(deviceID: issued.deviceID, name: issued.name, fingerprint: issued.fingerprint, profile: issued.profile)
    }
}

/// Hears the setup's progress, as the QR window shows it. Called after the setup's lock is released, on whatever
/// thread made the change; must not block for long. On `.closed`, the daemon closes the setup listener.
public protocol SetupEventSink: Sendable {
    func setupEvent(_ event: SetupEvent)
}

/// Drops every event (the default).
public struct DiscardingSetupEvents: SetupEventSink {
    public init() {}
    public func setupEvent(_ event: SetupEvent) {}
}

/// A step of a setup, for the QR window and the log. Never a code, a ticket or a key.
public enum SetupEvent: Equatable, Sendable {
    /// The CA profile was downloaded over plain http.
    case caDownloaded
    /// An https request completed its handshake on the setup listener, from an address that downloaded the CA profile:
    /// the device trusts the CA.
    case caTrusted
    /// The code was redeemed by `name` (a `model`) from `from`. Nothing is issued until the Mac approves (`approve()`).
    /// `caFrom`: the addresses that downloaded the CA profile during this setup, in order, at most
    /// `SetupLimits.maxCAFrom`; a redeemer not among them, or more than one, is worth a warning.
    case redeemed(name: String, model: String, from: String, caFrom: [String])
    /// The identity profile was downloaded.
    case profileFetched
    /// The new certificate signed in, on this port.
    case firstSeen(port: Int)
    case closed(SetupCloseReason)
}

/// Why a setup closed (docs/DESIGN.md 6).
public enum SetupCloseReason: String, Codable, Sendable {
    /// The new certificate signed in, and the 30 s of grace passed.
    case enrolled
    /// The window's Cancel, or the admin page's.
    case cancelled
    case windowClosed = "window_closed"
    /// The QR's network is no longer trusted.
    case networkUntrusted = "network_untrusted"
    /// 10 minutes with no redemption.
    case expired
    /// 10 minutes after redemption, the identity profile still not fetched.
    case profileNotFetched = "profile_not_fetched"
    /// The profile was fetched, but its certificate didn't sign in within the wait.
    case noSignIn = "no_sign_in"
    case tooManyWrongCodes = "too_many_wrong_codes"
    /// The issuer failed, or took too long, after the redemption was approved.
    case enrollmentFailed = "enrollment_failed"
    /// The setup window's Reject: nothing was issued.
    case rejected
    /// Nobody answered the setup window within 5 minutes of redemption: nothing was issued.
    case notApproved = "not_approved"
    /// Another setup started.
    case replaced
    /// The CAs in use changed (trusted, replaced or removed): the pages would name the wrong ones.
    case casChanged = "cas_changed"
}

/// A setup's stage.
public enum SetupStage: String, Codable, Sendable {
    case open
    case caDownloaded = "ca_downloaded"
    case caTrusted = "ca_trusted"
    /// The code redeemed: waiting for the Mac's Approve.
    case redeemed
    /// Approved: the identity profile is made, then waits for the device.
    case approved
    case profileFetched = "profile_fetched"
    case closed
}

/// What the admin page and the QR window may know of a setup: progress only, never a code, a ticket or a key.
public struct SetupProgress: Codable, Equatable, Sendable {
    public struct Redeemer: Codable, Equatable, Sendable {
        public let name: String
        public let model: String
        public let from: String
    }

    /// The setup's own id: 32 random hex digits, never the code.
    public let id: String
    /// Where the setup listener is: the QR's address, or the one the setup moved to.
    public let address: String
    /// When the code expires unredeemed.
    public let expires: Date
    public let stage: SetupStage
    public let wrongCodes: Int
    public let redeemedBy: Redeemer?
    /// The new device's id, once enrolled.
    public let device: String?
    /// Whether the new certificate has signed in.
    public let installed: Bool
    public let closed: SetupCloseReason?

    enum CodingKeys: String, CodingKey {
        case id, address, expires, stage, device, installed, closed
        case wrongCodes = "wrong_codes"
        case redeemedBy = "redeemed_by"
    }
}

/// The setup's limits and timeouts (docs/DESIGN.md 6).
public struct SetupLimits: Sendable {
    /// How long the code may wait for its redemption.
    public var setupLifetime: TimeInterval = 600
    /// Wrong codes before the setup closes.
    public var maxWrongCodes = 5
    /// Redemption attempts per source address within `attemptWindow`; more get "busy" without the code being looked at.
    public var attemptsPerSource = 3
    public var attemptWindow: TimeInterval = 60
    /// Sources tracked at once; a new one beyond this gets "busy" (fail closed).
    public var maxTrackedSources = 256
    /// The addresses noted as having downloaded the CA profile; more are left out.
    public var maxCAFrom = 8
    /// After redemption: the setup window's Approve or Reject must come within this.
    public var approvalTimeout: TimeInterval = 300
    /// After approval: the identity profile must be fetched within this.
    public var profileLifetime: TimeInterval = 600
    /// After approval: the issuer must have returned within this.
    public var issuingTimeout: TimeInterval = 120
    /// After the profile is fetched: the certificate must sign in within this.
    public var signInWait: TimeInterval = 600
    /// After the first sign-in: the setup listener stays open this long (a second look at the enroll page, a slow Safari).
    public var enrolledGrace: TimeInterval = 30

    public init() {}
}

public enum SetupStartError: Error, Equatable, CustomStringConvertible {
    /// No CA in the context covers the QR's address.
    case noCACovers(IPv4Address)

    public var description: String {
        switch self {
        case .noCACovers(let a): return "no CA in use covers \(a): trust its network first"
        }
    }
}

// MARK: The setup

public final class EnrollmentSetup: Sendable {
    public let limits: SetupLimits
    let issuer: any EnrollmentIssuer
    let events: any SetupEventSink
    let now: @Sendable () -> Date
    let offload: @Sendable (@escaping @Sendable () -> Void) -> Void
    private let state = NIOLockedValueBox(State())

    /// - Parameters:
    ///   - offload: runs the issuer, which blocks. The default is a thread of its own (`DedicatedThread.start`), never
    ///     GCD's shared pool; tests on an `EmbeddedEventLoop` run it inline.
    public init(
        issuer: any EnrollmentIssuer, events: any SetupEventSink = DiscardingSetupEvents(),
        limits: SetupLimits = SetupLimits(), now: @escaping @Sendable () -> Date = { Date() },
        offload: @escaping @Sendable (@escaping @Sendable () -> Void) -> Void = { DedicatedThread.start("enrollment", $0) }
    ) {
        self.issuer = issuer
        self.events = events
        self.limits = limits
        self.now = now
        self.offload = offload
    }

    // MARK: The daemon's side

    /// Opens a setup on `address`, the QR's, keeping only the code's SHA-256. A CA in `context` must cover the address,
    /// else it throws and nothing changes. A setup still open is closed first, as replaced.
    @discardableResult
    public func start(codeSHA256: SHA256Fingerprint, address: IPv4Address, context: SetupContext) throws -> SetupProgress {
        guard context.covering(address) != nil else { throw SetupStartError.noCACovers(address) }
        let now = self.now()
        let limits = self.limits
        var emitted: [SetupEvent] = []
        let progress = state.withLockedValue { st -> SetupProgress in
            if var old = st.session {
                Self.expireIfDue(&old, now: now, limits, &emitted)
                Self.close(&old, .replaced, &emitted)
            }
            let session = Session(
                serial: st.nextSerial, id: Token.hex(bytes: 16), context: context, codeHash: codeSHA256,
                csrf: Token.random(), expires: now.addingTimeInterval(limits.setupLifetime), address: address)
            st.nextSerial += 1
            st.session = session
            return session.progress
        }
        emit(emitted)
        return progress
    }

    /// Moves the open setup to another of the Mac's addresses, as the user picked in the QR window. Only before
    /// redemption, and only to an address a CA of the setup's context covers: the pages answer there from then on,
    /// and nowhere else. Moving under another CA starts the steps over, since the device needs that CA's profile: the
    /// downloads of the other one no longer count.
    /// False if there's no setup to move, or the address can't take it.
    @discardableResult
    public func move(to address: IPv4Address) -> Bool {
        update { s, _ -> Bool in
            guard s.closed == nil, s.redeemedAt == nil, let ca = s.context.covering(address) else { return false }
            if ca.number != s.context.covering(s.address)?.number {
                if s.stage == .caDownloaded || s.stage == .caTrusted { s.stage = .open }
                s.caFrom = []
            }
            s.address = address
            return true
        } ?? false
    }

    /// The setup window's Approve: the redemption goes through, and the issuer runs (off the caller's thread) to list
    /// the device and make its identity profile. False, and nothing happens, unless the setup is open and its code
    /// redeemed with no answer yet.
    @discardableResult
    public func approve() -> Bool {
        let now = self.now()
        let job: Job? = update { s, _ -> Job? in
            guard s.closed == nil, s.redeemedAt != nil, s.approvedAt == nil, let request = s.request else { return nil }
            s.approvedAt = now
            s.stage = .approved
            return Job(session: s.serial, request: request)
        } ?? nil
        guard let job else { return false }
        offload { _ = self.issue(job) }
        return true
    }

    /// The setup window's Reject: nothing is issued, and the setup closes. False unless the setup is open and its code
    /// redeemed with no answer yet.
    @discardableResult
    public func reject() -> Bool {
        update { s, emitted -> Bool in
            guard s.closed == nil, s.redeemedAt != nil, s.approvedAt == nil else { return false }
            Self.close(&s, .rejected, &emitted)
            return true
        } ?? false
    }

    /// Closes the setup: the window's Cancel or the admin page's, the window closed, the network no longer trusted,
    /// the CAs changed.
    public func cancel(_ reason: SetupCloseReason = .cancelled) {
        update { s, emitted in Self.close(&s, reason, &emitted) }
    }

    /// A certificate signed in on `port`. The first time it's the new device's, the setup ticks "enrolled" and closes
    /// 30 s later. Call it for every authorized request, on any port: it's a lock and a comparison.
    public func certificateSeen(_ fingerprint: SHA256Fingerprint, port: Int) {
        let now = self.now()
        update { s, emitted in
            guard s.closed == nil, s.firstSeenAt == nil, let device = s.device, device.fingerprint == fingerprint else {
                return
            }
            s.firstSeenAt = now
            emitted.append(.firstSeen(port: port))
        }
    }

    /// Closes the setup if one of its timeouts has passed. Every request checks too; call this at `nextDeadline` so the
    /// setup listener closes even when nobody asks.
    public func checkDeadlines() {
        update { _, _ in }
    }

    /// When the open setup times out next, if it's open.
    public var nextDeadline: Date? {
        state.withLockedValue { st in st.session.flatMap { Self.deadline(of: $0, limits).map(\.0) } }
    }

    /// The setup's progress, for the admin page and the QR window; nil before the first setup.
    public var progress: SetupProgress? {
        update { s, _ in s.progress }
    }

    public var isOpen: Bool { progress.map { $0.closed == nil } ?? false }

    /// Where the setup listener must be, while a setup is open.
    public var address: IPv4Address? {
        update { s, _ in s.closed == nil ? s.address : nil } ?? nil
    }

    // MARK: The pages' side

    /// What the pages need to know of the setup now.
    struct View {
        let address: IPv4Address
        let stage: SetupStage
        /// The code has been redeemed: the plain page says so.
        let redeemed: Bool
        let closed: SetupCloseReason?
        let csrf: String
        let context: SetupContext
        /// The CA covering `address`.
        let ca: SetupCA
        /// The certificate this setup issued, once it has: not an "old" one when the device presents it.
        let newDevice: SHA256Fingerprint?
    }

    func view() -> View? {
        update { s, _ -> View? in
            guard let ca = s.context.covering(s.address) else { return nil }
            return View(
                address: s.address, stage: s.stage, redeemed: s.redeemedAt != nil, closed: s.closed, csrf: s.csrf,
                context: s.context, ca: ca, newDevice: s.device?.fingerprint)
        } ?? nil
    }

    /// The CA profile was served over plain http to `from`. The first download ticks "downloaded"; every address that
    /// downloads it is noted (up to `maxCAFrom`), for the trust tick and for the setup window's warning.
    func noteCADownloaded(from: String) {
        let limits = self.limits
        update { s, emitted in
            guard s.closed == nil, s.redeemedAt == nil else { return }
            if !s.caFrom.contains(from), s.caFrom.count < limits.maxCAFrom { s.caFrom.append(from) }
            guard s.stage == .open else { return }
            s.stage = .caDownloaded
            emitted.append(.caDownloaded)
        }
    }

    /// An https request from `from` completed its handshake on the setup listener. It ticks "trusted" only for an
    /// address that downloaded the CA profile: anyone on the network can make an https request, trusting nothing.
    func noteTrusted(from: String) {
        update { s, emitted in
            guard s.closed == nil, s.stage == .open || s.stage == .caDownloaded, s.caFrom.contains(from) else { return }
            s.stage = .caTrusted
            emitted.append(.caTrusted)
        }
    }

    struct RedeemAttempt: Sendable {
        /// As the device sent it: not parsed yet.
        let code: String
        /// Cleaned already, not empty.
        let name: String
        let model: String
        let from: String
        let replaces: String?
    }

    enum RedeemRefusal: String, Sendable {
        case wrong, used, expired, closed, busy, failed
    }

    /// A redemption that passed: its ticket, for the status and the profile, once the Mac approves.
    struct Redeemed: Sendable, Equatable {
        let ticket: String
        let name: String
        let profileName: String
    }

    enum RedeemOutcome: Sendable, Equatable {
        case redeemed(Redeemed)
        case refused(RedeemRefusal)
    }

    /// Redemption. Under the lock: the setup open and unexpired, not yet redeemed, the source within its rate, and the
    /// code's SHA-256 matching in constant time; then the setup is marked redeemed at once, and the setup window asked
    /// to approve it. Nothing is issued here: `approve()` runs the issuer.
    func redeem(_ attempt: RedeemAttempt) -> RedeemOutcome {
        let now = self.now()
        let limits = self.limits
        return update { s, emitted -> RedeemOutcome in
            if let closed = s.closed { return .refused(closed == .expired ? .expired : .closed) }
            if s.redeemedAt != nil { return .refused(.used) }
            guard Self.admitAttempt(&s, source: attempt.from, now: now, limits) else { return .refused(.busy) }
            guard let code = try? EnrollmentCode(base64url: attempt.code), code.matches(s.codeHash) else {
                s.wrongCodes += 1
                if s.wrongCodes >= limits.maxWrongCodes { Self.close(&s, .tooManyWrongCodes, &emitted) }
                return .refused(.wrong)
            }
            let ticket = Token.random()
            s.redeemedAt = now
            s.stage = .redeemed
            s.redeemer = .init(name: attempt.name, model: attempt.model, from: attempt.from)
            s.request = EnrollmentRequest(
                name: attempt.name, model: attempt.model, from: attempt.from, replaces: attempt.replaces)
            s.ticketHash = SHA256Fingerprint(of: Data(ticket.utf8))
            emitted.append(.redeemed(name: attempt.name, model: attempt.model, from: attempt.from, caFrom: s.caFrom))
            return .redeemed(Redeemed(
                ticket: ticket, name: attempt.name, profileName: s.context.identityProfileName(deviceName: attempt.name)))
        } ?? .refused(.closed)
    }

    enum ProfileTake: Equatable {
        case profile(Data)
        /// Not approved on the Mac yet, or its profile still being made: 409.
        case notReady
        /// Fetched already: 410.
        case gone
        /// The setup has ended.
        case closed
        /// No such ticket here, or not from this address: 404.
        case notFound
    }

    /// `/enroll/profile`: the identity profile, once, to the address that redeemed, once the Mac approved, within
    /// 10 minutes of the approval.
    func takeProfile(ticket: String, from: String) -> ProfileTake {
        let now = self.now()
        return update { s, emitted in
            guard Self.ticketMatches(ticket, s) else { return .notFound }
            if s.fetchedAt != nil { return .gone }
            if s.closed != nil { return .closed }
            guard from == s.redeemer?.from else { return .notFound }
            guard let data = s.profile else { return .notReady }
            s.profile = nil
            s.fetchedAt = now
            s.stage = .profileFetched
            emitted.append(.profileFetched)
            return .profile(data)
        } ?? .notFound
    }

    struct TicketStatus: Codable, Equatable {
        /// The Mac approved the redemption.
        let approved: Bool
        /// The identity profile is made and waits for its download.
        let ready: Bool
        let fetched: Bool
        let installed: Bool
    }

    enum TicketAnswer: Equatable {
        case status(TicketStatus)
        /// The setup closed, why.
        case ended(SetupCloseReason)
        /// Not this setup's ticket.
        case unknown
    }

    /// `/enroll/status`: where the redemption holding `ticket` stands, or why its setup ended (an enrolled setup still
    /// answers its status).
    func ticketStatus(_ ticket: String) -> TicketAnswer {
        update { s, _ -> TicketAnswer in
            guard Self.ticketMatches(ticket, s) else { return .unknown }
            if let closed = s.closed, closed != .enrolled { return .ended(closed) }
            return .status(TicketStatus(
                approved: s.approvedAt != nil, ready: s.profile != nil, fetched: s.fetchedAt != nil,
                installed: s.firstSeenAt != nil))
        } ?? .unknown
    }

    // MARK: The issuer

    struct Job: Sendable {
        let session: UInt64
        let request: EnrollmentRequest
    }

    /// The issuer, for an approved redemption. True if the profile now waits for the device.
    @discardableResult
    func issue(_ job: Job) -> Bool {
        let device: EnrolledDevice
        do {
            device = try issuer.enroll(job.request)
        } catch {
            update { s, emitted in
                guard s.serial == job.session else { return }
                Self.close(&s, .enrollmentFailed, &emitted)
            }
            return false
        }
        let now = self.now()
        return update { s, _ -> Bool in
            // Closed while the issuer ran (cancelled, or past the issuing timeout): the device is on the list, but its
            // profile is dropped; the daemon removes a device whose profile never left (docs/DESIGN.md 6).
            guard s.serial == job.session, s.closed == nil else { return false }
            s.profile = device.profile.data
            s.issuedAt = now
            s.device = .init(id: device.deviceID, fingerprint: device.fingerprint)
            return true
        } ?? false
    }

    // MARK: State

    struct Session: Sendable {
        struct Device: Sendable { let id: DeviceID; let fingerprint: SHA256Fingerprint }

        /// Tells this setup from the ones before it, for an issuer that returns late.
        let serial: UInt64
        let id: String
        let context: SetupContext
        let codeHash: SHA256Fingerprint
        /// The enroll page's token for its POST.
        let csrf: String
        let expires: Date
        /// Where the setup listener answers: the QR's address, or the one the user moved it to.
        var address: IPv4Address
        var stage = SetupStage.open
        var wrongCodes = 0
        var attempts: [String: [Date]] = [:]
        /// The addresses that downloaded the CA profile, in order.
        var caFrom: [String] = []
        var redeemedAt: Date?
        var redeemer: SetupProgress.Redeemer?
        /// What the issuer gets, once the Mac approves.
        var request: EnrollmentRequest?
        var approvedAt: Date?
        var issuedAt: Date?
        var ticketHash: SHA256Fingerprint?
        /// The identity profile, until it's fetched or the setup closes.
        var profile: Data?
        var device: Device?
        var fetchedAt: Date?
        var firstSeenAt: Date?
        var closed: SetupCloseReason?

        init(
            serial: UInt64, id: String, context: SetupContext, codeHash: SHA256Fingerprint, csrf: String, expires: Date,
            address: IPv4Address
        ) {
            self.serial = serial
            self.id = id
            self.context = context
            self.codeHash = codeHash
            self.csrf = csrf
            self.expires = expires
            self.address = address
        }

        var progress: SetupProgress {
            SetupProgress(
                id: id, address: address.description, expires: expires, stage: stage, wrongCodes: wrongCodes,
                redeemedBy: redeemer, device: device?.id.rawValue, installed: firstSeenAt != nil, closed: closed)
        }
    }

    struct State: Sendable {
        var session: Session?
        var nextSerial: UInt64 = 1
    }

    /// Runs `body` on the current session under the lock, checking its deadlines first, then emits what it produced
    /// once the lock is released. Nil when there has been no setup yet.
    @discardableResult
    private func update<T>(_ body: (inout Session, inout [SetupEvent]) -> T) -> T? {
        let now = self.now()
        let limits = self.limits
        var emitted: [SetupEvent] = []
        let result: T? = state.withLockedValue { st in
            guard var s = st.session else { return nil }
            Self.expireIfDue(&s, now: now, limits, &emitted)
            let r = body(&s, &emitted)
            st.session = s
            return r
        }
        emit(emitted)
        return result
    }

    private func emit(_ emitted: [SetupEvent]) {
        for event in emitted { events.setupEvent(event) }
    }

    /// The next timeout of an open setup, and what it closes as.
    static func deadline(of s: Session, _ limits: SetupLimits) -> (Date, SetupCloseReason)? {
        guard s.closed == nil else { return nil }
        if let seen = s.firstSeenAt { return (seen.addingTimeInterval(limits.enrolledGrace), .enrolled) }
        if let fetched = s.fetchedAt { return (fetched.addingTimeInterval(limits.signInWait), .noSignIn) }
        if let approved = s.approvedAt {
            return s.issuedAt == nil
                ? (approved.addingTimeInterval(limits.issuingTimeout), .enrollmentFailed)
                : (approved.addingTimeInterval(limits.profileLifetime), .profileNotFetched)
        }
        if let redeemed = s.redeemedAt { return (redeemed.addingTimeInterval(limits.approvalTimeout), .notApproved) }
        return (s.expires, .expired)
    }

    static func expireIfDue(_ s: inout Session, now: Date, _ limits: SetupLimits, _ emitted: inout [SetupEvent]) {
        guard let (when, reason) = deadline(of: s, limits), now >= when else { return }
        close(&s, reason, &emitted)
    }

    /// Closes once; drops the profile and the rate limiter's memory with it.
    static func close(_ s: inout Session, _ reason: SetupCloseReason, _ emitted: inout [SetupEvent]) {
        guard s.closed == nil else { return }
        s.closed = reason
        s.stage = .closed
        s.profile = nil
        s.attempts = [:]
        emitted.append(.closed(reason))
    }

    /// The per-source rate limit on redemption attempts.
    static func admitAttempt(_ s: inout Session, source: String, now: Date, _ limits: SetupLimits) -> Bool {
        let cutoff = now.addingTimeInterval(-limits.attemptWindow)
        if s.attempts[source] == nil, s.attempts.count >= limits.maxTrackedSources {
            s.attempts = s.attempts.filter { $0.value.contains { $0 > cutoff } }
            guard s.attempts.count < limits.maxTrackedSources else { return false }
        }
        var recent = (s.attempts[source] ?? []).filter { $0 > cutoff }
        guard recent.count < limits.attemptsPerSource else {
            s.attempts[source] = recent
            return false
        }
        recent.append(now)
        s.attempts[source] = recent
        return true
    }

    static func ticketMatches(_ ticket: String, _ s: Session) -> Bool {
        guard Token.isWellFormed(ticket), let hash = s.ticketHash else { return false }
        let given = SHA256Fingerprint(of: Data(ticket.utf8))
        return zip(given.bytes, hash.bytes).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }
}
