// Core Location (docs/DESIGN.md 4): the authorization for SLL's app, and the request that shows macOS's prompt, on a
// thread of its own with its own run loop, beside NIO's and the watcher's. In the daemon nothing starts until a Wi-Fi
// network's name is hidden (WiFiName.swift), and the daemon never asks; `loophole location-request`, launched through
// LaunchServices, is what asks.
//
//   first use ─► a thread: CLLocationManager made there, its delegate called on that thread's run loop
//   locationManagerDidChangeAuthorization ─► the status, kept under a lock; `onChange` when it moves (the daemon
//                                            reads the network again, so a name allowed a moment ago shows at once).
//                                            Until the first, the status is unknown: the manager's own property, read
//                                            at once, says "not determined" before locationd has answered
//   request() ─► requestWhenInUseAuthorization() on that run loop: macOS's prompt, while unanswered
//   refresh() ─► a fresh manager on that run loop, whose first answer replaces what's known
//
// The grant belongs to the app whose main executable runs this, Secure Localhost Loophole.app, and needs the
// hardened runtime's Location entitlement in the signature (Support/loophole.entitlements). It never asks where the
// Mac is: no location update is ever started.

import CoreLocation
import Foundation
import SLLCore

public final class CoreLocationAccess: NSObject, LocationAccess, CLLocationManagerDelegate, @unchecked Sendable {
    /// For the first answer, which Core Location gives as soon as its manager exists.
    public static let startTimeout: TimeInterval = 2

    private let onChange: @Sendable (LocationAuthorization) -> Void
    /// Guards everything below, and signals the first answer.
    private let condition = NSCondition()
    private var status = LocationAuthorization.unknown
    private var started = false
    private var answered = false
    /// A request made before the thread's run loop was there, made by the thread once it is.
    private var pendingRequest = false
    private var runLoop: CFRunLoop?
    /// Touched on the thread only, once made.
    nonisolated(unsafe) private var manager: CLLocationManager?

    /// `onChange` is called on Core Location's thread whenever the authorization moves, the first answer included.
    public init(onChange: @escaping @Sendable (LocationAuthorization) -> Void = { _ in }) {
        self.onChange = onChange
    }

    public var known: LocationAuthorization { condition.withLock { status } }

    public func authorization() -> LocationAuthorization {
        guard start() else { return known }
        // The first call waits for the first answer; later ones read what's known.
        let deadline = Date().addingTimeInterval(Self.startTimeout)
        condition.lock()
        defer { condition.unlock() }
        while !answered, condition.wait(until: deadline) {}
        return status
    }

    public func waitWhile(_ status: LocationAuthorization, timeout: TimeInterval) -> LocationAuthorization {
        _ = start()
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }
        while self.status == status, condition.wait(until: deadline) {}
        return self.status
    }

    public func request() {
        _ = start()
        let loop: CFRunLoop? = condition.withLock {
            if runLoop == nil { pendingRequest = true }
            return runLoop
        }
        guard let loop else { return }
        perform(on: loop) { $0.requestWhenInUseAuthorization() }
    }

    public func refresh() {
        // Not started: starting makes the first manager, which is the same thing.
        guard !start(), let loop = condition.withLock({ runLoop }) else { return }
        CFRunLoopPerformBlock(loop, CFRunLoopMode.defaultMode.rawValue) { [self] in
            manager?.delegate = nil
            let fresh = CLLocationManager()
            manager = fresh
            fresh.delegate = self
        }
        CFRunLoopWakeUp(loop)
    }

    /// Starts the thread the first time; true if this call did.
    private func start() -> Bool {
        let first = condition.withLock { () -> Bool in
            defer { started = true }
            return !started
        }
        if first { DedicatedThread.start("Core Location") { self.run() } }
        return first
    }

    /// The thread: the manager, made here so its delegate is called on this run loop, and the run loop, for ever.
    private func run() {
        let manager = CLLocationManager()
        self.manager = manager
        manager.delegate = self
        let loop = CFRunLoopGetCurrent()
        let ask = condition.withLock { () -> Bool in
            runLoop = loop
            defer { pendingRequest = false }
            return pendingRequest
        }
        if ask { manager.requestWhenInUseAuthorization() }
        // A port keeps the run loop running when nothing else is scheduled on it.
        RunLoop.current.add(NSMachPort(), forMode: .default)
        while true { _ = RunLoop.current.run(mode: .default, before: .distantFuture) }
    }

    private func perform(on loop: CFRunLoop, _ body: @escaping (CLLocationManager) -> Void) {
        nonisolated(unsafe) let body = body
        CFRunLoopPerformBlock(loop, CFRunLoopMode.defaultMode.rawValue) { [self] in
            if let manager { body(manager) }
        }
        CFRunLoopWakeUp(loop)
    }

    // MARK: CLLocationManagerDelegate, on the thread

    public func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let now = Self.authorization(
            manager.authorizationStatus, servicesEnabled: CLLocationManager.locationServicesEnabled())
        let moved = condition.withLock { () -> Bool in
            let was = status
            status = now
            answered = true
            condition.broadcast()
            return was != now
        }
        if moved { onChange(now) }
    }

    /// Core Location's status in SLL's words. Location Services off for the whole Mac reads as denied to every app;
    /// it's told apart, since the remedy differs. macOS grants an app Location as a whole, one switch per app in System
    /// Settings: its only granted status is `authorizedAlways` (`authorizedWhenInUse` doesn't exist there).
    static func authorization(_ status: CLAuthorizationStatus, servicesEnabled: Bool) -> LocationAuthorization {
        guard servicesEnabled else { return .off }
        switch status {
        case .notDetermined: return .notDetermined
        case .restricted: return .restricted
        case .denied: return .denied
        case .authorizedAlways: return .authorized
        @unknown default: return .denied
        }
    }
}
