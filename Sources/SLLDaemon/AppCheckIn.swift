// Checking in with macOS as an app (docs/DESIGN.md 4): what lets the LaunchAgent read the Wi-Fi network's name under
// the app's Location grant. A spike on a Mac that redacts the SSID everywhere found that the same executable, run by
// launchd, gets the name only once it has checked in as an app, all on the main thread:
//
//   NSApplication.shared ─► .accessory (no Dock icon, as LSUIElement says) ─► finishLaunching() ─► the main run loop
//   for a moment ─► then CoreWLAN, read on the main thread (SLLNet's MainThreadWiFiReader)
//
// `loophole serve` does this at start, after the gate and before anything reads the Wi-Fi; the main thread then goes
// on running its run loop (`CFRunLoopRun`, in main.swift), never `NSApplication.run()`. The steps sit behind a protocol
// so the tests check their order and thread without AppKit.

import AppKit
import Foundation

/// The check-in's steps, each on the main thread.
public protocol AppCheckInSteps: Sendable {
    @MainActor func sharedApplication()
    @MainActor func accessoryPolicy()
    @MainActor func finishLaunching()
    @MainActor func runMainRunLoop(for seconds: TimeInterval)
}

public enum AppCheckIn {
    /// How long the main run loop runs after `finishLaunching`, for the check-in to land: the spike's second.
    public static let settle: TimeInterval = 1

    /// The steps, in order, on the main thread.
    @MainActor
    public static func perform(_ steps: any AppCheckInSteps, settle: TimeInterval = settle) {
        steps.sharedApplication()
        steps.accessoryPolicy()
        steps.finishLaunching()
        steps.runMainRunLoop(for: settle)
    }

    /// From any task: on the main actor, which is the main thread, whose run loop serves the main queue.
    public static func onMainThread(_ steps: any AppCheckInSteps, settle: TimeInterval = settle) async {
        await MainActor.run { perform(steps, settle: settle) }
    }
}

/// AppKit's, for `serve`.
public struct AppKitCheckIn: AppCheckInSteps {
    public init() {}

    @MainActor public func sharedApplication() { _ = NSApplication.shared }
    @MainActor public func accessoryPolicy() { NSApplication.shared.setActivationPolicy(.accessory) }
    @MainActor public func finishLaunching() { NSApplication.shared.finishLaunching() }
    @MainActor public func runMainRunLoop(for seconds: TimeInterval) {
        RunLoop.current.run(until: Date().addingTimeInterval(seconds))
    }
}
