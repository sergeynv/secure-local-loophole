// A Wi-Fi network's name that ipconfig hides (docs/DESIGN.md 4): Location is consulted only then, never asked for by
// the agent, and once it's allowed the name is read through CoreWLAN, on the main thread, which stand-ins play here,
// into the same fields ipconfig fills, so a rule matches exactly as it would on ipconfig's word. Over the sample
// fixtures, with ipconfig's `SSID` line edited out or redacted; nothing here starts Core Location or reads the Mac's
// Wi-Fi.

import CoreLocation
import CoreWLAN
import Foundation
import NIOConcurrencyHelpers
@testable import SLLCore
@testable import SLLNet
import XCTest

/// Location as a test sets it, counting what the code asks of it.
final class FakeLocation: LocationAccess, @unchecked Sendable {
    private let lock = NIOLock()
    private var status: LocationAuthorization
    private var requests = 0
    private var consulted = 0
    /// What a request turns the status into, as the user's answer would.
    var answer: LocationAuthorization?

    init(_ status: LocationAuthorization) { self.status = status }

    private var refreshes = 0

    var known: LocationAuthorization { lock.withLock { consulted == 0 && requests == 0 ? .unknown : status } }
    var requestCount: Int { lock.withLock { requests } }
    var consultCount: Int { lock.withLock { consulted } }
    var refreshCount: Int { lock.withLock { refreshes } }

    func set(_ s: LocationAuthorization) { lock.withLock { status = s } }

    func authorization() -> LocationAuthorization {
        lock.withLock {
            consulted += 1
            return status
        }
    }

    func waitWhile(_ status: LocationAuthorization, timeout: TimeInterval) -> LocationAuthorization {
        lock.withLock { self.status }
    }

    func request() {
        lock.withLock {
            requests += 1
            if let answer { status = answer }
        }
    }

    func refresh() { lock.withLock { refreshes += 1 } }
}

/// CoreWLAN's stand-in: a reading per interface, and the interfaces it was asked about.
final class FakeWiFi: WiFiReader, @unchecked Sendable {
    private let lock = NIOLock()
    let readings: [String: WiFiReading]
    private var reads: [String] = []

    init(_ readings: [String: WiFiReading] = [:]) { self.readings = readings }

    var asked: [String] { lock.withLock { reads } }

    func reading(of bsdName: String) -> WiFiReading? {
        lock.withLock { reads.append(bsdName) }
        return readings[bsdName]
    }

    func interfaceNames() -> [String] { readings.keys.sorted() }
}

final class WiFiNameTests: XCTestCase {
    typealias F = NetFixtures

    /// The sample snapshot, with en0's `SSID` line as given: nil drops it, as some releases do.
    func snapshot(ssidLine: String?, securityLine: String? = "  Security : WPA2_PSK\n") -> NetworkSnapshot {
        var s = F.snapshot()
        var edits: [(String, String)] = [("  SSID : Home Wi-Fi\n", ssidLine ?? "")]
        if securityLine != "  Security : WPA2_PSK\n" { edits.append(("  Security : WPA2_PSK\n", securityLine ?? "")) }
        s.summaries["en0"] = .success(try! IPConfigSummary(parsing: F.edited("ipconfig-getsummary-en0.txt", edits)))
        return s
    }

    func resolved(_ s: NetworkSnapshot, location: FakeLocation?, wifi: any WiFiReader) -> NetworkSnapshot {
        var s = s
        s.summaries = WiFiNames.resolve(s.summaries, interfaces: s.interfaces, location: location, wifi: wifi)
        return s
    }

    let homeWiFi = FakeWiFi(["en0": WiFiReading(ssid: "Home Wi-Fi", security: "WPA2_PSK")])

    // MARK: When Location is consulted at all

    /// macOS 26: ipconfig shows the name. Location is never consulted, nothing is asked, CoreWLAN isn't read.
    func testANameIpconfigShowsNeverConsultsLocation() throws {
        let location = FakeLocation(.notDetermined)
        let wifi = FakeWiFi()
        let s = resolved(F.snapshot(), location: location, wifi: wifi)
        XCTAssertEqual(s, F.snapshot())
        XCTAssertEqual(location.consultCount, 0)
        XCTAssertEqual(location.requestCount, 0)
        XCTAssertEqual(wifi.asked, [])
        XCTAssertEqual(location.known, .unknown)
        let en0 = try XCTUnwrap(F.observation(NetworkClassifier.observations(s), "en0"))
        XCTAssertFalse(en0.ssidHidden)
        XCTAssertEqual(en0.ssid, "Home Wi-Fi")
    }

    /// Redacted, or left out: either is hidden, on an interface that's up with an address. Ethernet never is.
    func testWhatCountsAsHidden() {
        XCTAssertEqual(WiFiNames.hidden(F.snapshot().summaries, interfaces: F.interfaces), [])
        XCTAssertEqual(WiFiNames.hidden(snapshot(ssidLine: "  SSID : <redacted>\n").summaries, interfaces: F.interfaces), ["en0"])
        XCTAssertEqual(WiFiNames.hidden(snapshot(ssidLine: nil).summaries, interfaces: F.interfaces), ["en0"])
        // Down, or without an address it could listen on: not "otherwise up", so nothing to ask for.
        let summaries = snapshot(ssidLine: nil).summaries
        var down = F.interfaces
        down[down.firstIndex { $0.bsdName == "en0" }!].isUp = false
        XCTAssertEqual(WiFiNames.hidden(summaries, interfaces: down), [])
        var linkLocal = F.interfaces
        linkLocal[linkLocal.firstIndex { $0.bsdName == "en0" }!].ipv4 = [.init(address: F.ip("169.254.1.2"), mask: F.ip("255.255.0.0"))]
        XCTAssertEqual(WiFiNames.hidden(summaries, interfaces: linkLocal), [])
        // A summary that failed is the classifier's business (untrusted), not Location's.
        var failed = summaries
        failed["en0"] = .failure(ObservationFailure("ipconfig getsummary: timed out"))
        XCTAssertEqual(WiFiNames.hidden(failed, interfaces: F.interfaces), [])
    }

    /// A Wi-Fi whose link ipconfig reports down (out of range, asleep) has no name to hide, though its address may
    /// linger: Location isn't consulted, nothing is asked, and the row doesn't say macOS hides a name.
    func testALinkThatsDownHidesNothing() throws {
        var s = F.snapshot()
        s.summaries["en0"] = .success(try IPConfigSummary(parsing: F.edited(
            "ipconfig-getsummary-en0.txt",
            [("  SSID : Home Wi-Fi\n", ""), ("  LinkStatusActive : TRUE\n", "  LinkStatusActive : FALSE\n")])))
        XCTAssertEqual(WiFiNames.hidden(s.summaries, interfaces: s.interfaces), [])
        let location = FakeLocation(.notDetermined)
        XCTAssertEqual(resolved(s, location: location, wifi: homeWiFi), s)
        XCTAssertEqual(location.consultCount, 0)
        XCTAssertEqual(location.requestCount, 0)
        let en0 = try XCTUnwrap(F.observation(NetworkClassifier.observations(s), "en0"))
        XCTAssertFalse(en0.ssidHidden)
        XCTAssertEqual(F.config().trust(of: en0).reason, "no SSID is reported")
        // A summary that doesn't say counts as up: the name is hidden.
        s.summaries["en0"] = .success(try IPConfigSummary(parsing: F.edited(
            "ipconfig-getsummary-en0.txt", [("  SSID : Home Wi-Fi\n", ""), ("  LinkStatusActive : TRUE\n", "")])))
        XCTAssertEqual(WiFiNames.hidden(s.summaries, interfaces: s.interfaces), ["en0"])
    }

    // MARK: Asking

    /// Hidden, never answered: consulted, never asked from here (only `loophole location-request`, launched through
    /// LaunchServices, asks), and nothing read until it's allowed.
    func testAHiddenNameConsultsLocationAndNeverAsks() throws {
        for status: LocationAuthorization in [.notDetermined, .unknown] {
            let location = FakeLocation(status)
            let wifi = FakeWiFi()
            let s = resolved(snapshot(ssidLine: "  SSID : <redacted>\n"), location: location, wifi: wifi)
            XCTAssertEqual(location.consultCount, 1)
            XCTAssertEqual(location.requestCount, 0, "\(status): the agent never asks")
            XCTAssertEqual(wifi.asked, [], "no CoreWLAN read without Location")
            let en0 = try XCTUnwrap(F.observation(NetworkClassifier.observations(s), "en0"))
            XCTAssertTrue(en0.ssidHidden)
            XCTAssertNil(en0.ssid)
            XCTAssertEqual(en0.security, "WPA2_PSK")
            XCTAssertEqual(F.config().trust(of: en0).reason, "macOS hides its network's name (SSID)")
            for _ in 0..<3 { _ = resolved(snapshot(ssidLine: nil), location: location, wifi: wifi) }
            XCTAssertEqual(location.requestCount, 0)
        }
    }

    /// Denied, restricted, or Location Services off: never asked (macOS wouldn't show its prompt), never read.
    func testAnAnsweredRefusalIsNeverAskedAgain() throws {
        for status: LocationAuthorization in [.denied, .restricted, .off, .unknown] {
            let location = FakeLocation(status)
            let wifi = homeWiFi
            let s = resolved(snapshot(ssidLine: "  SSID : <redacted>\n"), location: location, wifi: FakeWiFi(wifi.readings))
            XCTAssertEqual(location.requestCount, 0, "\(status)")
            let en0 = try XCTUnwrap(F.observation(NetworkClassifier.observations(s), "en0"))
            XCTAssertTrue(en0.ssidHidden, "\(status)")
            XCTAssertFalse(F.config().trust(of: en0).isTrusted, "\(status)")
        }
    }

    /// Without Core Location wired in (the default source), a hidden name stays hidden and nothing is asked.
    func testNoLocationNoChange() {
        let s = snapshot(ssidLine: nil)
        XCTAssertEqual(resolved(s, location: nil, wifi: homeWiFi), s)
        XCTAssertNil(SystemNetworkSource().location, "the default source never touches Location")
    }

    // MARK: Reading, once allowed

    /// Allowed: CoreWLAN's name goes where ipconfig's would, and the rule trusts it exactly as on ipconfig's word.
    func testAllowedTheNameIsReadInProcessAndTheRuleMatchesAsBefore() throws {
        let location = FakeLocation(.authorized)
        let wifi = homeWiFi
        let s = resolved(snapshot(ssidLine: "  SSID : <redacted>\n"), location: location, wifi: wifi)
        XCTAssertEqual(location.requestCount, 0)
        XCTAssertEqual(wifi.asked, ["en0"], "only the hidden interface")
        let viaCoreWLAN = try XCTUnwrap(F.observation(NetworkClassifier.observations(s), "en0"))
        let viaIpconfig = try XCTUnwrap(F.observation(NetworkClassifier.observations(F.snapshot()), "en0"))
        XCTAssertEqual(viaCoreWLAN, viaIpconfig, "the classifier sees what ipconfig would have shown")
        XCTAssertEqual(F.config().trust(of: viaCoreWLAN), F.config().trust(of: viaIpconfig))
        XCTAssertEqual(F.config().trust(of: viaCoreWLAN).networkID, "home-wifi")
    }

    /// The security stays ipconfig's when it printed one; CoreWLAN's (in ipconfig's words) only fills a gap.
    func testTheSecurityIsIpconfigsWhenItHasOne() throws {
        let wifi = FakeWiFi(["en0": WiFiReading(ssid: "Home Wi-Fi", security: "WPA3_SAE")])
        let kept = resolved(snapshot(ssidLine: nil), location: FakeLocation(.authorized), wifi: wifi)
        XCTAssertEqual(F.observation(NetworkClassifier.observations(kept), "en0")?.security, "WPA2_PSK")
        let filled = resolved(snapshot(ssidLine: nil, securityLine: nil), location: FakeLocation(.authorized), wifi: wifi)
        let en0 = try XCTUnwrap(F.observation(NetworkClassifier.observations(filled), "en0"))
        XCTAssertEqual(en0.security, "WPA3_SAE")
        XCTAssertTrue(F.config().trust(of: en0).isTrusted, "PSK|SAE takes WPA3 Personal")
        let junk = FakeWiFi(["en0": WiFiReading(ssid: "Home Wi-Fi", security: "wpa2 psk")])
        let refused = resolved(snapshot(ssidLine: nil, securityLine: nil), location: FakeLocation(.authorized), wifi: junk)
        XCTAssertNil(F.observation(NetworkClassifier.observations(refused), "en0")?.security)
    }

    /// Allowed, but CoreWLAN has no name (or one SLL won't take): it stays hidden, and says so.
    func testAllowedButUnreadableStaysHidden() throws {
        for reading in [nil, WiFiReading(ssid: nil, security: "WPA2_PSK"), WiFiReading(ssid: "Home\nWi-Fi", security: nil),
                        WiFiReading(ssid: "<redacted>", security: nil), WiFiReading(ssid: "", security: nil)] {
            let wifi = FakeWiFi(reading.map { ["en0": $0] } ?? [:])
            let s = resolved(snapshot(ssidLine: nil), location: FakeLocation(.authorized), wifi: wifi)
            let en0 = try XCTUnwrap(F.observation(NetworkClassifier.observations(s), "en0"))
            XCTAssertTrue(en0.ssidHidden, "\(String(describing: reading))")
            XCTAssertNil(en0.ssid)
        }
    }

    /// A name SLL takes from CoreWLAN: what ipconfig's parser would have let through, no more.
    func testPlainSSIDs() {
        XCTAssertEqual(WiFiNames.plainSSID("Home Wi-Fi"), "Home Wi-Fi")
        XCTAssertEqual(WiFiNames.plainSSID("Café ☕"), "Café ☕")
        XCTAssertEqual(WiFiNames.plainSSID(String(repeating: "a", count: 32)), String(repeating: "a", count: 32))
        for bad in [nil, "", String(repeating: "a", count: 33), "a\nb", "a\u{0}b", "zero\u{200B}width", "nbsp\u{00A0}",
                    "<redacted>", "bidi\u{202E}"] {
            XCTAssertNil(WiFiNames.plainSSID(bad), String(describing: bad))
        }
    }

    // MARK: CoreWLAN and Core Location in SLL's words

    /// CoreWLAN's security as ipconfig writes it: a rule's `PSK|SAE` or `8021X` matches the same networks, and the open
    /// kinds are refused as open.
    func testCoreWLANsSecurityInIpconfigsWords() {
        let rule = NetworkRule(id: "home-wifi", kind: .wifi, subnet: F.cidr("192.168.1.0/24"), ssid: "Home Wi-Fi", security: "PSK|SAE")
        let enterprise = NetworkRule(id: "office", kind: .wifi, subnet: F.cidr("10.20.30.0/23"), ssid: "Office Wi-Fi", security: "8021X")
        let personal: [CWSecurity] = [.wpaPersonal, .wpaPersonalMixed, .wpa2Personal, .personal, .wpa3Personal, .wpa3Transition]
        let enterpriseKinds: [CWSecurity] = [.wpaEnterprise, .wpaEnterpriseMixed, .wpa2Enterprise, .enterprise, .wpa3Enterprise]
        let open: [CWSecurity] = [.none, .WEP, .dynamicWEP, .OWE, .oweTransition]
        for s in personal {
            let words = CoreWLANReader.ipconfigSecurity(s)!
            XCTAssertTrue(rule.securityMatches(words), words)
            XCTAssertFalse(enterprise.securityMatches(words), words)
            XCTAssertNotNil(WiFiNames.plainSecurity(words), words)
        }
        for s in enterpriseKinds {
            let words = CoreWLANReader.ipconfigSecurity(s)!
            XCTAssertTrue(enterprise.securityMatches(words), words)
            XCTAssertFalse(rule.securityMatches(words), words)
        }
        for s in open {
            let words = CoreWLANReader.ipconfigSecurity(s)!
            XCTAssertFalse(rule.securityMatches(words) || enterprise.securityMatches(words), words)
            XCTAssertTrue(NetworkRule.openSecurity.contains { words.contains($0) }, "\(words) reads as open")
        }
        XCTAssertEqual(CoreWLANReader.ipconfigSecurity(.wpa2Personal), "WPA2_PSK", "the sample fixture's own word")
        XCTAssertNil(CoreWLANReader.ipconfigSecurity(.unknown))
    }

    func testCoreLocationsStatusInSLLsWords() {
        let cases: [(CLAuthorizationStatus, Bool, LocationAuthorization)] = [
            (.notDetermined, true, .notDetermined), (.authorizedAlways, true, .authorized),
            (.denied, true, .denied), (.restricted, true, .restricted),
            (.denied, false, .off), (.notDetermined, false, .off), (.authorizedAlways, false, .off),
        ]
        for (status, enabled, want) in cases {
            XCTAssertEqual(CoreLocationAccess.authorization(status, servicesEnabled: enabled), want, "\(status.rawValue) \(enabled)")
        }
        XCTAssertEqual(LocationAuthorization.allCases.map(\.rawValue),
                       ["unknown", "not_determined", "authorized", "denied", "restricted", "off"])
    }

    /// Making the live one starts nothing: Core Location's thread waits for the first hidden name, and until Core
    /// Location's delegate has answered, the status is unknown, never "not granted".
    func testTheLiveAccessStartsNothingUntilUsed() {
        let access = CoreLocationAccess()
        XCTAssertEqual(access.known, .unknown)
    }

    // MARK: CoreWLAN on the main thread

    /// A "main thread" a test controls: a serial queue that runs what's queued, or holds it.
    final class TestMain: @unchecked Sendable {
        let queue = DispatchQueue(label: "test-main")
        let key = DispatchSpecificKey<Bool>()
        private let lock = NIOLock()
        private var held = false
        private var queued: [@Sendable () -> Void] = []

        init() { queue.setSpecific(key: key, value: true) }

        var isMain: Bool { DispatchQueue.getSpecific(key: key) == true }
        func hold() { lock.withLock { held = true } }

        func enqueue(_ block: @escaping @Sendable () -> Void) {
            let run = lock.withLock { () -> Bool in
                if held { queued.append(block) }
                return !held
            }
            if run { queue.async(execute: block) }
        }
    }

    /// The reader that notes the thread each read ran on.
    final class ThreadNotingWiFi: WiFiReader, @unchecked Sendable {
        let main: TestMain
        private let lock = NIOLock()
        private var onMain: [Bool] = []
        init(_ main: TestMain) { self.main = main }
        var threads: [Bool] { lock.withLock { onMain } }
        func reading(of bsdName: String) -> WiFiReading? {
            lock.withLock { onMain.append(main.isMain) }
            return WiFiReading(ssid: "Home Wi-Fi", security: "WPA2_PSK")
        }
        func interfaceNames() -> [String] {
            lock.withLock { onMain.append(main.isMain) }
            return ["en0"]
        }
    }

    /// Every CoreWLAN read runs on the main thread, whoever asks: the watcher's queue waits for it there.
    func testCoreWLANIsReadOnTheMainThread() {
        let main = TestMain()
        let inner = ThreadNotingWiFi(main)
        let reader = MainThreadWiFiReader(inner, timeout: 2, onMain: { main.enqueue($0) }, isMainThread: { main.isMain })
        XCTAssertEqual(reader.reading(of: "en0"), WiFiReading(ssid: "Home Wi-Fi", security: "WPA2_PSK"))
        XCTAssertEqual(reader.interfaceNames(), ["en0"])
        XCTAssertEqual(inner.threads, [true, true], "both on the main thread, from a test's thread")
        // Already on the main thread: read at once, no queueing (a wait on its own queue would never end).
        let inline = main.queue.sync { reader.reading(of: "en0") }
        XCTAssertNotNil(inline)
        XCTAssertEqual(inner.threads, [true, true, true])
        // Through the network source's resolve, as the watcher's queue does.
        let s = resolved(snapshot(ssidLine: nil), location: FakeLocation(.authorized), wifi: reader)
        XCTAssertEqual(F.observation(NetworkClassifier.observations(s), "en0")?.ssid, "Home Wi-Fi")
        XCTAssertEqual(inner.threads, [true, true, true, true])
    }

    /// A main thread that doesn't get to the read gives no reading within the deadline, never a wait without end.
    func testAMainThreadThatDoesntAnswerIsBounded() {
        let main = TestMain()
        main.hold()
        let inner = ThreadNotingWiFi(main)
        let reader = MainThreadWiFiReader(inner, timeout: 0.2, onMain: { main.enqueue($0) }, isMainThread: { main.isMain })
        let t0 = Date()
        XCTAssertNil(reader.reading(of: "en0"))
        XCTAssertEqual(reader.interfaceNames(), [])
        XCTAssertLessThan(Date().timeIntervalSince(t0), 1.5)
        XCTAssertEqual(inner.threads, [], "nothing ran off the main thread")
        let s = resolved(snapshot(ssidLine: nil), location: FakeLocation(.authorized), wifi: reader)
        XCTAssertTrue(F.observation(NetworkClassifier.observations(s), "en0")?.ssidHidden == true, "stays hidden")
    }

    /// The default source reads CoreWLAN through the main thread, and never touches Location.
    func testTheDefaultSourceReadsOnTheMainThread() {
        let source = SystemNetworkSource()
        XCTAssertNil(source.location)
        XCTAssertTrue(source.wifi is MainThreadWiFiReader)
        XCTAssertTrue((source.wifi as? MainThreadWiFiReader)?.reader is CoreWLANReader)
    }
}
