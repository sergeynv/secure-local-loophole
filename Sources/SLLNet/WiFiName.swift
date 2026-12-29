// The Wi-Fi network's name when `ipconfig getsummary` hides it (docs/DESIGN.md 4). Some macOS releases show the
// SSID to ipconfig without Location; others print `<redacted>` (to ipconfig, scutil, system_profiler and networksetup
// alike) unless the app may use Location, and a rule can't trust a network without its name. So, per Wi-Fi interface
// that's up with an address and a link:
//
//   ipconfig shows the SSID ─► that's all: Location is never consulted
//   ipconfig hides it ─► Location allowed: the SSID, and the security when ipconfig has none, read in process through
//                        CoreWLAN, on the main thread (MainThreadWiFiReader), the daemon having checked in as an app
//                     ─► anything else: it stays hidden, and the page says why. The daemon never asks from the agent:
//                        the prompt comes from `loophole location-request`, launched through LaunchServices by
//                        install.sh or the page's Ask for Location (docs/DESIGN.md 4)
//
// What CoreWLAN reads goes into the same `IPConfigSummary` fields ipconfig fills, in ipconfig's words, so the
// classifier and the rules see what they always saw. Core Location itself runs on a thread of its own, started the
// first time a name is hidden (CoreLocationAccess.swift); the tests stand in for it and for CoreWLAN.

import Foundation
import SLLCore

/// Location's authorization for SLL's app, as the daemon reads it and the admin page shows it.
public enum LocationAuthorization: String, Sendable, Equatable, CaseIterable {
    /// Not consulted: no Wi-Fi network's name has been hidden during this run, so Core Location was never started.
    case unknown
    /// Never answered: asking shows macOS's prompt.
    case notDetermined = "not_determined"
    case authorized
    /// Turned off for the app, in the prompt or in System Settings: macOS won't ask again.
    case denied
    /// Locked by a configuration profile or parental controls: the user can't turn it on.
    case restricted
    /// Location Services are off for the whole Mac.
    case off
}

/// Core Location, as SLL uses it: the authorization, and asking for it. The live one is `CoreLocationAccess`; the
/// tests have their own. The status is what Core Location's delegate said on a running run loop, never a property
/// read just after making a manager (which says "not determined" before locationd has answered): until the first
/// answer it's `.unknown`, never "not granted".
public protocol LocationAccess: AnyObject, Sendable {
    /// What's known now, without starting anything: `.unknown` until Core Location first answered. Never blocks.
    var known: LocationAuthorization { get }
    /// The authorization now. The first call starts Core Location on its thread and waits for its first answer, at
    /// most a couple of seconds; then it's `.unknown` if none came.
    func authorization() -> LocationAuthorization
    /// Waits until the authorization is something other than `status`, at most `timeout`, and returns it.
    func waitWhile(_ status: LocationAuthorization, timeout: TimeInterval) -> LocationAuthorization
    /// Asks for Location: macOS shows its prompt only while the user hasn't answered it. Never blocks. Only
    /// `loophole location-request`, launched through LaunchServices, calls it: a prompt from the agent is unproven.
    func request()
    /// Asks Core Location again: a fresh manager, whose first answer replaces what's known (after a grant given to
    /// another process of the app). Never blocks.
    func refresh()
}

/// One Wi-Fi interface as CoreWLAN reads it.
public struct WiFiReading: Equatable, Sendable {
    /// Nil without Location, or when it isn't associated.
    public var ssid: String?
    /// In ipconfig's words (`WPA2_PSK`, `WPA3_SAE`, `WPA2_8021X`, `NONE`, …); nil when CoreWLAN doesn't know.
    public var security: String?

    public init(ssid: String?, security: String?) {
        self.ssid = ssid
        self.security = security
    }
}

/// CoreWLAN, behind a protocol: `CoreWLANReader` (on the main thread, through `MainThreadWiFiReader`) in the daemon,
/// a stand-in in the tests.
public protocol WiFiReader: Sendable {
    /// The interface's network now, or nil if CoreWLAN doesn't know the interface.
    func reading(of bsdName: String) -> WiFiReading?
    /// The Wi-Fi interfaces CoreWLAN knows, by BSD name.
    func interfaceNames() -> [String]
}

public enum WiFiNames {
    /// The Wi-Fi interfaces whose network's name ipconfig hides while they're otherwise up: a summary that says
    /// Wi-Fi with no SSID (none, or `<redacted>`, which the parser drops), for an interface that's up, has an index,
    /// and has an address that could be listened on. Sorted.
    public static func hidden(
        _ summaries: [String: Result<IPConfigSummary, ObservationFailure>], interfaces: [InterfaceAddresses]
    ) -> [String] {
        interfaces.filter { i in
            guard i.isUp, i.index != nil, !i.routableIPv4.isEmpty, case .success(let s)? = summaries[i.bsdName] else {
                return false
            }
            return isHidden(s)
        }.map(\.bsdName).sorted()
    }

    /// A Wi-Fi summary with no name while its link is up. A link ipconfig reports down (out of range, asleep, between
    /// networks) has no name to hide, though its address may linger a moment: then nothing is hidden, and Location
    /// isn't consulted on a Mac whose ipconfig shows names. A summary that doesn't say counts as up.
    public static func isHidden(_ s: IPConfigSummary) -> Bool {
        s.interfaceType == "WiFi" && s.ssid == nil && s.linkActive != false
    }

    /// The summaries with each hidden name filled in where Location allows it. Location is consulted only when a name
    /// is hidden, and never asked for here. Without `location` (the tests, a source that doesn't use it), nothing
    /// changes. The security is CoreWLAN's only where ipconfig printed none.
    public static func resolve(
        _ summaries: [String: Result<IPConfigSummary, ObservationFailure>], interfaces: [InterfaceAddresses],
        location: (any LocationAccess)?, wifi: any WiFiReader
    ) -> [String: Result<IPConfigSummary, ObservationFailure>] {
        let names = hidden(summaries, interfaces: interfaces)
        guard !names.isEmpty, let location else { return summaries }
        switch location.authorization() {
        case .authorized:
            var out = summaries
            for name in names {
                guard case .success(var s)? = out[name], let r = wifi.reading(of: name), let ssid = plainSSID(r.ssid)
                else { continue }
                s.ssid = ssid
                if s.security == nil { s.security = plainSecurity(r.security) }
                out[name] = .success(s)
            }
            return out
        case .unknown, .notDetermined, .denied, .restricted, .off:
            return summaries
        }
    }

    /// An SSID as SLL takes it from CoreWLAN, or nil: 1 to 32 bytes of UTF-8 with no control, format or invisible
    /// characters (two networks mustn't read the same on the page, and a name mustn't break a log line), and not
    /// `<redacted>`. ipconfig's parser refuses such a name by failing; here it's simply not read.
    public static func plainSSID(_ s: String?) -> String? {
        guard let s, (1...32).contains(s.utf8.count), s != NetworkRule.redactedSSID else { return nil }
        let hidden = s.unicodeScalars.contains { u in
            switch u.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned:
                return true
            case .spaceSeparator: return u != " "
            default: return false
            }
        }
        return hidden ? nil : s
    }

    /// A security as a rule's check reads it: A-Z, 0-9 and `_`, as ipconfig writes it; else none.
    static func plainSecurity(_ s: String?) -> String? {
        guard let s, !s.isEmpty, s.utf8.count <= 64,
            s.utf8.allSatisfy({ (0x41...0x5a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x5f })
        else { return nil }
        return s
    }
}

/// CoreWLAN read on the main thread, bounded (docs/DESIGN.md 4). A LaunchAgent that checked in as an app reads the
/// Wi-Fi's name under the app's Location grant on its main thread; other threads aren't proven (step 11's C7). The
/// daemon's main thread runs its run loop, which serves the main queue, so a read is a block queued there and waited
/// for, at most `timeout`: a main thread that doesn't get to it gives no reading, never a wait without end. On the main
/// thread itself, it reads at once.
public struct MainThreadWiFiReader: WiFiReader {
    /// CoreWLAN answers in milliseconds.
    public static let defaultTimeout: TimeInterval = 2

    public let reader: any WiFiReader
    public let timeout: TimeInterval
    /// Queues a block on the main thread: the main queue, here; a test's own queue in the tests.
    let onMain: @Sendable (@escaping @Sendable () -> Void) -> Void
    let isMainThread: @Sendable () -> Bool

    public init(_ reader: any WiFiReader, timeout: TimeInterval = defaultTimeout) {
        self.init(
            reader, timeout: timeout, onMain: { DispatchQueue.main.async(execute: $0) },
            isMainThread: { Thread.isMainThread })
    }

    init(
        _ reader: any WiFiReader, timeout: TimeInterval,
        onMain: @escaping @Sendable (@escaping @Sendable () -> Void) -> Void, isMainThread: @escaping @Sendable () -> Bool
    ) {
        self.reader = reader
        self.timeout = timeout
        self.onMain = onMain
        self.isMainThread = isMainThread
    }

    public func reading(of bsdName: String) -> WiFiReading? {
        let reader = self.reader
        return onMainThread { reader.reading(of: bsdName) } ?? nil
    }

    public func interfaceNames() -> [String] {
        let reader = self.reader
        return onMainThread { reader.interfaceNames() } ?? []
    }

    /// `body`'s answer from the main thread, or nil once `timeout` has passed without one.
    func onMainThread<T: Sendable>(_ body: @escaping @Sendable () -> T) -> T? {
        if isMainThread() { return body() }
        let answer = MainThreadAnswer<T>()
        onMain { answer.set(body()) }
        return answer.wait(until: Date().addingTimeInterval(timeout))
    }
}

/// One answer, set on the main thread and waited for on another, with a deadline.
final class MainThreadAnswer<T: Sendable>: @unchecked Sendable {
    private let condition = NSCondition()
    private var value: T?

    func set(_ v: T) {
        condition.withLock {
            value = v
            condition.broadcast()
        }
    }

    func wait(until deadline: Date) -> T? {
        condition.lock()
        defer { condition.unlock() }
        while value == nil, condition.wait(until: deadline) {}
        return value
    }
}
