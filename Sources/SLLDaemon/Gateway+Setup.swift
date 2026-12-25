// Enrollment in the daemon (docs/DESIGN.md 6; docs/PLAN.md step 7): the setup app on one side, SLLWeb's
// EnrollmentSetup and its setup listener on the other, and the daemon between them. Adapted from smgw's
// SMGDaemon/SetupHandoff.swift and the setup half of GatewayActions.swift: no grant, no signature, no code-derived key.
//
//   POST /api/v1/setup ─► the setup app (Touch ID, then its QR window; it makes the code) ─► started {code_sha256}
//                      ─► EnrollmentSetup.start: the code's hash, the QR's address, every active CA ─► recompute: the
//                         setup listener on <address>:9171, presenting the covering CA's certificate
//   EnrollmentSetup's events ─► the log, and the app's window (CA downloaded, trusted, redeemed, profile, enrolled)
//   redemption ─► the window asks Approve or Reject; nothing is issued yet
//   Approve ─► DeviceEnroller: key, certificate (the device signer), PKCS#12, profile; the device list, memory first,
//              then devices.json
//   the window ─► cancel, another address, approve, reject, closed: only from the app whose window shows the open
//                 setup; a replaced or refused app's events are ignored

import Foundation
import NIOConcurrencyHelpers
import SLLAdmin
import SLLCerts
import SLLCore
import SLLProxy
import SLLSetup
import SLLWeb

// MARK: The setup app, as the daemon sees it

/// Starts the setup app: SLLSetup's launcher in the daemon, a fake in the tests.
public protocol SetupAppService: Sendable {
    /// Spawns the app with `request` and waits for its answer to Touch ID: the session and the code's hash, or why
    /// not. Blocks for as long as the user takes (the app gives up after 60 s): call it on a thread of its own.
    /// `onEvent` and `onEnd` are called on the app's reader thread.
    func start(
        _ request: EnrollRequest, onEvent: @escaping @Sendable (AppEvent) -> Void,
        onEnd: @escaping @Sendable (SetupAppError?) -> Void
    ) -> Result<(any SetupAppHandle, Started), SetupAppError>
}

/// A running setup app.
public protocol SetupAppHandle: Sendable {
    /// Best effort, waiting at most a second; an app that doesn't read is ended.
    func send(_ event: DaemonEvent)
    /// Its window closes and it exits.
    func close()
    func terminate()
}

/// The installed app, through SLLSetup's launcher.
public struct LaunchedSetupApp: SetupAppService {
    public var launcher: SetupAppLauncher

    public init(launcher: SetupAppLauncher = SetupAppLauncher()) { self.launcher = launcher }

    public func start(
        _ request: EnrollRequest, onEvent: @escaping @Sendable (AppEvent) -> Void,
        onEnd: @escaping @Sendable (SetupAppError?) -> Void
    ) -> Result<(any SetupAppHandle, Started), SetupAppError> {
        // The app is spawned only from the root-owned install.
        do {
            try TrustedPath.check(launcher.executable)
        } catch {
            return .failure(error)
        }
        let session: SetupAppSession
        do {
            session = try launcher.start(request, onEvent: onEvent, onEnd: onEnd)
        } catch {
            return .failure(error)
        }
        return session.waitForStart().map { (Handle(session: session), $0) }
    }

    struct Handle: SetupAppHandle {
        let session: SetupAppSession
        func send(_ event: DaemonEvent) { try? session.send(event) }
        func close() { session.close() }
        func terminate() { session.terminate() }
    }
}

// MARK: The device list's side of redemption

/// SLLWeb's `EnrollmentIssuer`: what an approved redemption makes, and the device list updated. Runs off the event
/// loop and the actor, on the setup's own thread; openssl is bounded by SpawnedTool's deadline, the setup's by its
/// issuing timeout.
struct DeviceEnroller: EnrollmentIssuer {
    let signer: DeviceSigner
    let devices: DeviceStore
    let files: StateStore
    let hostID: String
    let log: GatewayLog
    let now: @Sendable () -> Date
    /// Told of the device just listed: until its profile is handed to the setup, it may be an orphan.
    let issued: @Sendable (DeviceID) -> Void

    func enroll(_ request: EnrollmentRequest) throws -> EnrolledDevice {
        let at = now()
        let issued = try signer.issueDeviceIdentity(name: request.name, hostID: hostID, now: at)
        let entry = issued.entry(model: request.model, enrolled: at)
        try devices.add(entry)
        do {
            try devices.save()
        } catch {
            // Enrolled in memory only would be enrolled until the next restart: refused instead.
            _ = devices.remove(id: entry.id)
            log.warning("enrolling \(request.name) failed: devices.json can't be written: \(error)")
            throw error
        }
        do {
            try files.writeText(try issued.certificate.pem(), to: files.paths.deviceCertificate(entry.id))
        } catch {
            log.warning("devices/\(entry.id).pem can't be written (\(error)): the page won't show its certificate")
        }
        log.event(
            "device \(entry.id) enrolled: “\(entry.name)” (\(entry.model)) from \(request.from), certificate "
                + "\(entry.sha256.short)" + (request.replaces.map { ", enrolling again over device \($0)" } ?? ""))
        self.issued(entry.id)
        return EnrolledDevice(issued)
    }
}

// MARK: Events, both ways

/// The setup's steps to the log and to the app's window. On `closed`, the app's window closes, and the daemon's actor
/// hears of it, to close the setup listener.
final class SetupEvents: SetupEventSink {
    let log: GatewayLog
    /// The app whose window shows the open setup, and the serial its callbacks carry.
    private let app = NIOLockedValueBox<(handle: any SetupAppHandle, serial: UInt64)?>(nil)
    private let serials = NIOLockedValueBox<UInt64>(0)
    /// A device listed by the issuer whose profile hasn't left the Mac: if the setup closes first (cancelled, past its
    /// issuing time, or the profile never fetched), nobody can ever hold its key, and the daemon removes it.
    private let pending = NIOLockedValueBox<DeviceID?>(nil)

    func noteIssued(_ id: DeviceID) { pending.withLockedValue { $0 = id } }

    /// The pending device, taken.
    func takePending() -> DeviceID? {
        pending.withLockedValue { p in
            defer { p = nil }
            return p
        }
    }

    var hasPending: Bool { pending.withLockedValue { $0 != nil } }
    private let onClosed = NIOLockedValueBox<(@Sendable (SetupCloseReason) -> Void)?>(nil)

    init(log: GatewayLog) { self.log = log }

    /// A serial for the next app's callbacks: only the attached app's are heard.
    func nextSerial() -> UInt64 {
        serials.withLockedValue { n in
            n += 1
            return n
        }
    }

    /// The app whose window shows the open setup, with its callbacks' serial; returns the one it replaces.
    @discardableResult
    func attach(_ handle: any SetupAppHandle, serial: UInt64) -> (any SetupAppHandle)? {
        app.withLockedValue { a in
            defer { a = (handle, serial) }
            return a?.handle
        }
    }

    /// No app shows the setup any more; returns the one that did.
    @discardableResult
    func detach() -> (any SetupAppHandle)? {
        app.withLockedValue { a in
            defer { a = nil }
            return a?.handle
        }
    }

    var current: (any SetupAppHandle)? { app.withLockedValue { $0?.handle } }

    /// Whether `serial` is the attached app's: an event from any other (replaced, refused, or gone) is ignored.
    func isCurrent(_ serial: UInt64) -> Bool { app.withLockedValue { $0?.serial == serial } }

    /// The attached app's serial, for the tests.
    var currentSerial: UInt64? { app.withLockedValue { $0?.serial } }

    func whenClosed(_ body: @escaping @Sendable (SetupCloseReason) -> Void) { onClosed.withLockedValue { $0 = body } }

    func setupEvent(_ event: SetupEvent) {
        let app = current
        switch event {
        case .caDownloaded:
            log.event("setup: the CA profile downloaded")
            app?.send(.caDownloaded)
        case .caTrusted:
            log.event("setup: the device trusts the CA")
            app?.send(.caTrusted)
        case .redeemed(let name, let model, let from, let caFrom):
            let odd = caFrom != [from]
            log.event(
                "setup: the code redeemed by “\(name)” (\(model)) from \(from), waiting for the window's Approve; "
                    + (caFrom.isEmpty ? "no address downloaded the CA profile" : "the CA profile downloaded from "
                        + caFrom.joined(separator: ", ")) + (odd ? " (the window warns)" : ""))
            if let address = try? IPv4Address(from) {
                let downloads = caFrom.compactMap { try? IPv4Address($0) }.prefix(DaemonEvent.maxCAFrom)
                app?.send(.redeemed(name: name, model: model, from: address, caFrom: Array(downloads)))
            }
        case .profileFetched:
            // The key has left: the device is no longer an orphan if the setup closes.
            pending.withLockedValue { $0 = nil }
            log.event("setup: the identity profile downloaded")
            app?.send(.profileFetched)
        case .firstSeen(let port):
            log.event("setup: the new certificate's first request, on \(port)")
            app?.send(.enrolled(port: port))
        case .closed(let reason):
            log.event("setup closed (\(reason.rawValue))")
            // A replaced setup's window is closed by whoever replaced it.
            if reason != .replaced, let app = detach() {
                app.send(.closed(why: reason.rawValue))
                app.close()
            }
            onClosed.withLockedValue { $0 }?(reason)
        }
    }
}

// MARK: The gateway's part

/// The enrollment's parts, made once the device signer is known.
struct Enrollment: Sendable {
    let setup: EnrollmentSetup
    let responder: SetupResponder
}

extension Gateway {
    /// How long a setup's code is valid, unredeemed.
    static let setupLifetime: TimeInterval = 600

    /// The setup and its responder, for the device signer just loaded: an open setup on an older one closes.
    func makeEnrollment(signer: DeviceSigner) {
        enrollment?.setup.cancel(.cancelled)
        guard let assets = env.deviceAssets else {
            enrollment = nil
            setupBox.withLockedValue { $0 = nil }
            return
        }
        let issuer = DeviceEnroller(
            signer: signer, devices: devices, files: env.files, hostID: Self.hostID(env.localHostName()), log: env.log,
            now: env.now, issued: { [setupEvents] in setupEvents.noteIssued($0) })
        let setup = EnrollmentSetup(issuer: issuer, events: setupEvents, now: env.now, offload: env.enrollmentOffload)
        do {
            let responder = try SetupResponder(setup: setup, authorizer: engine.authorizer, assets: assets)
            enrollment = Enrollment(setup: setup, responder: responder)
            setupBox.withLockedValue { $0 = setup }
        } catch {
            env.log.warning("the setup pages can't be set up: \(error)")
            enrollment = nil
            setupBox.withLockedValue { $0 = nil }
        }
    }

    /// A profile identifier's host part: LocalHostName's letters, digits and `-`.
    static func hostID(_ localHostName: String?) -> String {
        let kept = String((localHostName ?? "").unicodeScalars.filter {
            $0.isASCII && (CharacterSet.alphanumerics.contains($0) || $0 == "-")
        }.prefix(63).map(Character.init))
        return kept.isEmpty ? "mac" : kept
    }

    /// The setup's one binding, on the QR's address, while a setup is open there and that address is on a trusted
    /// network a CA covers. When it isn't any more, the setup closes (docs/DESIGN.md 6: "refused").
    func setupBinding(_ plan: ExposurePlan) -> Binding? {
        guard let setup = enrollment?.setup, setup.isOpen, let address = setup.address else { return nil }
        guard let place = plan.places.first(where: { $0.address == address }) else {
            env.log.event("setup: \(address) isn't on a trusted network now")
            setup.cancel(.networkUntrusted)
            return nil
        }
        return Binding(
            service: .setup, port: Ports.setup, interface: place.interface, interfaceIndex: place.index,
            address: address, ca: place.ca)
    }

    func setupConfiguration(for b: Binding, tls: GatewayTLSIdentity) -> (ListenerConfiguration, String)? {
        guard let responder = enrollment?.responder, b.port == Ports.setup else { return nil }
        return (responder.listenerConfiguration(tls: tls, port: Ports.setup), "setup")
    }

    func tickSetup(now: Date) { enrollment?.setup.checkDeadlines() }

    /// A device listed for a setup that closed before its profile left the Mac: removed, since nobody holds its key.
    func removeOrphan() {
        guard setupEvents.hasPending, !(enrollment?.setup.isOpen ?? false), let id = setupEvents.takePending() else { return }
        env.log.event("device \(id) was listed for a setup that closed before its profile was downloaded: removing it")
        _ = removeDevice(id: id)
    }

    /// The setup listener is open with no setup, or a setup is open with no listener: a recompute settles it.
    func setupNeedsRecompute() -> Bool {
        let listening = listenerStatus.open.contains { $0.service == .setup }
        return listening != (enrollment?.setup.isOpen ?? false)
    }

    func closeSetup(_ reason: SetupCloseReason = .casChanged) {
        guard let setup = enrollment?.setup, setup.isOpen else { return }
        setup.cancel(reason)
    }

    /// The setup's progress, for the page.
    func setupStatus() -> SetupStatus? {
        guard let p = enrollment?.setup.progress, let address = try? IPv4Address(p.address) else { return nil }
        return SetupStatus(
            address: address, expires: p.expires, stage: SetupStatus.Stage(rawValue: p.stage.rawValue) ?? .open,
            wrongCodes: p.wrongCodes, redeemedBy: p.redeemedBy.map { "\($0.name) (\($0.model)) from \($0.from)" },
            enrolled: p.installed, closed: p.closed?.rawValue)
    }

    // MARK: POST /api/v1/setup

    /// The QR's address (docs/DESIGN.md 6): Wi-Fi's when Wi-Fi is trusted, else the first trusted interface in the
    /// system's order.
    static func setupPlace(_ places: [Place], observations: [InterfaceObservation], order: [String]) -> Place? {
        let wifi = Set(observations.filter { $0.kind == .wifi }.map(\.bsdName))
        if let p = places.first(where: { wifi.contains($0.interface) }) { return p }
        for name in order { if let p = places.first(where: { $0.interface == name }) { return p } }
        return places.sorted { $0.interface < $1.interface }.first
    }

    public func startSetup(address: IPv4Address?) async -> AdminResult<SetupStarted> {
        guard case .ready = health, let config else { return .failure(notReady()) }
        guard let enrollment else {
            return .failure(AdminRefusal(503, "no-pages", "the device pages can't be loaded, so no device can be enrolled"))
        }
        guard !setupStarting else {
            return .failure(AdminRefusal(409, "busy", "a setup is starting already: answer the Touch ID dialog, or cancel it"))
        }
        // One setup at a time: a second one would replace the first under its window's feet.
        guard !enrollment.setup.isOpen else {
            return .failure(AdminRefusal(409, "setup-open", "a setup is open already: finish it, or cancel it first"))
        }
        var places = (plan ?? config.exposurePlan(interfaces: observations)).places.filter { cas[$0.ca]?.tls != nil }
        let place: Place
        if let address {
            guard let p = places.first(where: { $0.address == address }) else {
                return .failure(AdminRefusal(422, "untrusted-address", "\(address) isn't on a trusted network now"))
            }
            place = p
        } else {
            // The system's order runs scutil (up to 10 s): on a thread of its own, never on the actor. Without it, the
            // order falls back to the interfaces' names.
            let interfaceOrder = env.interfaceOrder
            setupStarting = true
            let order = (try? await DedicatedThread.run("the interface order", timeout: Self.interfaceOrderTimeout) {
                interfaceOrder()
            }) ?? []
            setupStarting = false
            // The state may have moved on meanwhile.
            guard case .ready = health, self.enrollment?.setup === enrollment.setup, !enrollment.setup.isOpen else {
                return .failure(AdminRefusal(409, "changed", "the Mac's state changed meanwhile: try again"))
            }
            places = (plan ?? config.exposurePlan(interfaces: observations)).places.filter { cas[$0.ca]?.tls != nil }
            guard let p = Self.setupPlace(places, observations: observations, order: order) else {
                return .failure(AdminRefusal(
                    409, "no-trusted-network", "the Mac isn't on a trusted network now: trust a network first"))
            }
            place = p
        }
        let choices = places.sorted { $0.address < $1.address }.prefix(EnrollRequest.maxChoices).compactMap { p -> EnrollRequest.Choice? in
            guard let ca = cas[p.ca]?.ca else { return nil }
            return EnrollRequest.Choice(
                address: p.address, label: label(of: p.interface),
                ca: EnrollRequest.CA(number: ca.number, name: ca.certificate.commonName, ranges: ca.ranges, sha256: ca.fingerprint))
        }
        let request = EnrollRequest(
            hostLabel: config.hostLabel, address: place.address, expiresIn: Int(Self.setupLifetime), choices: choices)
        let context: SetupContext
        do {
            context = try SetupContext(
                hostLabel: config.hostLabel, hostID: Self.hostID(env.localHostName()), homePort: config.homePort,
                cas: cas.keys.sorted().compactMap { cas[$0]?.ca })
        } catch {
            return .failure(AdminRefusal(500, "internal", "the CA profiles can't be made: \(error)"))
        }

        // Touch ID is the app's. The actor goes on serving meanwhile. The app's callbacks carry its serial: only the
        // app attached below is heard, never one replaced or refused.
        setupStarting = true
        let app = env.setupApp
        let serial = setupEvents.nextSerial()
        let started: Result<(any SetupAppHandle, Started), SetupAppError>
        do {
            started = try await DedicatedThread.run("the setup app", timeout: SetupAppLauncher.startTimeout + 30) {
                app.start(
                    request,
                    onEvent: { [weak self] event in Task { await self?.appEvent(event, from: serial) } },
                    onEnd: { [weak self] _ in Task { await self?.appEnded(from: serial) } })
            }
        } catch {
            started = .failure(SetupAppError(.timedOut, "\(error)"))
        }
        setupStarting = false
        let handle: any SetupAppHandle
        let answer: Started
        switch started {
        case .success(let (h, s)):
            handle = h
            answer = s
        case .failure(let e):
            env.log.event("setup not started: \(e)")
            return .failure(Self.refusal(e))
        }
        // The state may have moved on during Touch ID.
        guard case .ready = health, self.enrollment?.setup === enrollment.setup, !enrollment.setup.isOpen,
            (plan?.places ?? []).contains(where: { $0.address == answer.address }), context.covering(answer.address) != nil
        else {
            handle.send(.closed(why: "the Mac's networks changed during Touch ID"))
            handle.close()
            return .failure(AdminRefusal(409, "changed", "the Mac's networks changed during Touch ID: try again"))
        }
        let progress: SetupProgress
        do {
            progress = try enrollment.setup.start(codeSHA256: answer.codeSHA256, address: answer.address, context: context)
        } catch {
            handle.send(.closed(why: "the setup couldn't start"))
            handle.close()
            return .failure(AdminRefusal(500, "internal", "the setup couldn't start: \(error)"))
        }
        // A setup still open was closed just now, as replaced: its window goes too.
        if let old = setupEvents.attach(handle, serial: serial) {
            old.send(.closed(why: "replaced by a new setup"))
            old.close()
        }
        env.log.event(
            "setup started on \(InterfaceLabel.at(answer.address.description, label(of: place.interface))), "
                + "open until \(progress.expires.formatted(.iso8601))")
        await recompute()
        return .success(SetupStarted(address: answer.address, expires: progress.expires))
    }

    static func refusal(_ e: SetupAppError) -> AdminRefusal {
        switch e.code {
        case .denied, .cancelled: return AdminRefusal(403, e.code.rawValue, "not confirmed: \(e.message)")
        case .timedOut: return AdminRefusal(504, "timed-out", e.message)
        case .unavailable: return AdminRefusal(503, "unavailable", e.message)
        case .notInstalled: return AdminRefusal(503, "not-installed", "the setup app isn't installed: \(e.message)")
        case .badRequest, .internal: return AdminRefusal(500, "internal", e.message)
        }
    }

    public func cancelSetup() async -> AdminResult<SetupCancelled> {
        guard let setup = enrollment?.setup, setup.isOpen else {
            return .failure(AdminRefusal(409, "no-setup", "no setup is open"))
        }
        env.log.event("setup cancelled on the page")
        setup.cancel(.cancelled)
        await recompute()
        return .success(SetupCancelled())
    }

    /// How long the system's interface order may take (scutil's own 10 s, and some).
    static let interfaceOrderTimeout: TimeInterval = 12

    // MARK: The window

    /// One of the window's events, from the app whose callbacks carry `serial`. Only the app attached to the open setup
    /// is heard: a replaced app closing its window, or a refused one's late event, changes nothing.
    func appEvent(_ event: AppEvent, from serial: UInt64) async {
        guard setupEvents.isCurrent(serial) else {
            env.log.event("ignored the \(event.name) event of a setup window that no longer shows the setup")
            return
        }
        guard let setup = enrollment?.setup, setup.isOpen else { return }
        switch event {
        case .cancel:
            env.log.event("setup cancelled in its window")
            setup.cancel(.cancelled)
        case .approve:
            if setup.approve() {
                env.log.event("setup: approved in its window: issuing the device's certificate")
            } else {
                env.log.warning("the setup's window approved, but no redemption is waiting for an answer")
            }
        case .reject:
            if setup.reject() {
                env.log.event("setup: rejected in its window: nothing issued")
            } else {
                env.log.warning("the setup's window rejected, but no redemption is waiting for an answer")
            }
        case .closed:
            setup.cancel(.windowClosed)
        case .address(let a):
            let place = plan?.places.first { $0.address == a && cas[$0.ca]?.tls != nil }
            if let place, setup.move(to: a) {
                env.log.event("setup moved to " + InterfaceLabel.at(a.description, label(of: place.interface)))
            } else {
                env.log.warning("the setup's window asked for \(a), which isn't open to a setup now")
            }
            if let now = setup.address { setupEvents.current?.send(.address(now)) }
        }
        await recompute()
    }

    func appEnded(from serial: UInt64) async {
        guard setupEvents.isCurrent(serial) else {
            env.log.event("ignored the end of a setup window that no longer shows the setup")
            return
        }
        guard let setup = enrollment?.setup, setup.isOpen else { return }
        env.log.event("the setup's window is gone")
        setup.cancel(.windowClosed)
        await recompute()
    }

    func setupClosed() async { await recompute() }
}
