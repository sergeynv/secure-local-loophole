// Location in the daemon (docs/DESIGN.md 4): the state says whether a Wi-Fi network's name is hidden and what macOS
// says of Location, without ever consulting it on its own; the page's action launches `loophole location-request`
// through LaunchServices (a stand-in here) only while a name is hidden and Location is unanswered, never asks from the
// agent, asks Core Location again once the request is over, and says where to turn it on otherwise; the trust dialog
// says why a hidden name can't be trusted. Over stand-ins: nothing here starts Core Location or launches anything.

import Foundation
import NIOConcurrencyHelpers
@testable import SLLAdmin
@testable import SLLCore
@testable import SLLDaemon
import SLLNet
import SLLSchemaCheck
import XCTest

/// Core Location as a test sets it: what it knows, and what was asked of it. A request turns it into `answer`, if set;
/// a wait returns what it is then, or `answer` (the user's, arriving meanwhile).
final class StandInLocation: LocationAccess, @unchecked Sendable {
    private let box: NIOLockedValueBox<(status: LocationAuthorization, requests: Int, consulted: Int, refreshes: Int)>
    let answer: LocationAuthorization?
    let waits = NIOLockedValueBox<[(LocationAuthorization, TimeInterval)]>([])

    init(_ status: LocationAuthorization, answer: LocationAuthorization? = nil) {
        box = NIOLockedValueBox((status, 0, 0, 0))
        self.answer = answer
    }

    var known: LocationAuthorization { box.withLockedValue { $0.status } }
    var requests: Int { box.withLockedValue { $0.requests } }
    var consulted: Int { box.withLockedValue { $0.consulted } }
    var refreshes: Int { box.withLockedValue { $0.refreshes } }
    func set(_ status: LocationAuthorization) { box.withLockedValue { $0.status = status } }

    func authorization() -> LocationAuthorization {
        box.withLockedValue {
            $0.consulted += 1
            return $0.status
        }
    }

    func waitWhile(_ status: LocationAuthorization, timeout: TimeInterval) -> LocationAuthorization {
        waits.withLockedValue { $0.append((status, timeout)) }
        return box.withLockedValue { b in
            if b.status == status, let answer, b.requests > 0 || status == .unknown { b.status = answer }
            return b.status
        }
    }

    func request() { box.withLockedValue { $0.requests += 1 } }
    func refresh() { box.withLockedValue { $0.refreshes += 1 } }
}

/// LaunchServices as a test sets it: each launch is recorded and ends when the test says.
final class StandInLauncher: LocationRequestLaunching, @unchecked Sendable {
    private let box = NIOLockedValueBox<[@Sendable (String?) -> Void]>([])
    var launches: Int { box.withLockedValue { $0.count } }
    func launch(done: @escaping @Sendable (String?) -> Void) { box.withLockedValue { $0.append(done) } }
    /// Ends the last launch, as `open -W` returning would.
    func end(_ failure: String? = nil) { box.withLockedValue { $0.last }?(failure) }
}

final class LocationTests: XCTestCase {
    /// The office's Wi-Fi as a macOS that hides its name reports it: no SSID, flagged hidden.
    var hiddenWiFi: InterfaceObservation {
        var o = Net.wifi()
        o.ssid = nil
        o.ssidHidden = true
        return o
    }

    func started(
        _ location: StandInLocation?, launcher: StandInLauncher? = StandInLauncher(), interfaces: [InterfaceObservation]
    ) async throws -> (TestDaemon, Gateway) {
        let t = try TestDaemon()
        t.location = location
        t.locationRequest = launcher
        try t.seed(rules: [Net.wifiRule, Net.ethernetRule], services: [Net.notes], cas: [["10.20.30.0/23", "10.20.40.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged(interfaces)
        return (t, g)
    }

    /// A name ipconfig shows: the state says Location isn't needed, and Core Location is never consulted or asked.
    func testANameIpconfigShowsNeedsNoLocation() async throws {
        let location = StandInLocation(.unknown)
        let (t, g) = try await started(location, interfaces: [Net.wifi(), Net.ethernet()])
        defer { withExtendedLifetime(t) {} }
        let s = await g.state()
        XCTAssertEqual(s.location, LocationState(needed: false, status: .unknown, asked: false))
        XCTAssertEqual(location.consulted, 0, "the state reads what's known, never asks Core Location")
        guard case .failure(let refusal) = await g.requestLocation() else { return XCTFail("asked for what isn't needed") }
        XCTAssertEqual(refusal.status, 409)
        XCTAssertEqual(refusal.code, "location-not-needed")
        XCTAssertEqual(location.requests, 0)
        XCTAssertEqual(location.consulted, 0)
    }

    /// A hidden name: the state says so, with what's known; the Wi-Fi isn't trusted, and says why; Ethernet goes on.
    func testAHiddenNameShowsInTheState() async throws {
        let location = StandInLocation(.notDetermined)
        let (t, g) = try await started(location, interfaces: [hiddenWiFi, Net.ethernet()])
        defer { withExtendedLifetime(t) {} }
        let s = await g.state()
        XCTAssertEqual(s.location, LocationState(needed: true, status: .notDetermined, asked: false))
        let en0 = try XCTUnwrap(s.interfaces.first { $0.observation.bsdName == "en0" })
        XCTAssertFalse(en0.trust.isTrusted)
        XCTAssertEqual(en0.trust.reason, "macOS hides its network's name (SSID)")
        XCTAssertTrue(s.interfaces.first { $0.observation.bsdName == "en8" }!.trust.isTrusted)
        XCTAssertEqual(location.consulted, 0)
        // The JSON: the interface flagged, the location's three fields, all as the schema has them.
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Wire.encode(StateWire(s, version: DaemonIdentity.version))) as? [String: Any])
        XCTAssertEqual(try Contract.schema().check(json, against: "State"), [])
        XCTAssertEqual(
            json["location"] as? [String: AnyHashable], ["needed": true, "status": "not_determined", "asked": false, "asking": false])
        let interfaces = try XCTUnwrap(json["interfaces"] as? [[String: Any]])
        XCTAssertEqual(interfaces.first { $0["bsd"] as? String == "en0" }?["ssid_hidden"] as? Bool, true)
        XCTAssertNil(interfaces.first { $0["bsd"] as? String == "en8" }?["ssid_hidden"], "absent where nothing's hidden")
    }

    /// The page's action launches `loophole location-request` through LaunchServices while Location is unknown or
    /// unanswered, never asks from the agent, launches one at a time, asks Core Location again once it's over, and the
    /// state's generation moves when macOS answers.
    func testThePagesActionLaunchesTheRequestAndTheAnswerShows() async throws {
        for status: LocationAuthorization in [.notDetermined, .unknown] {
            let location = StandInLocation(status)
            let launcher = StandInLauncher()
            let (t, g) = try await started(location, launcher: launcher, interfaces: [hiddenWiFi, Net.ethernet()])
            let before = await g.state()
            guard case .success(let asked) = await g.requestLocation() else { return XCTFail("refused") }
            XCTAssertEqual(launcher.launches, 1)
            XCTAssertEqual(location.requests, 0, "the agent never asks: the launched app does")
            XCTAssertEqual(asked.status, status)
            XCTAssertTrue(asked.message.hasPrefix("macOS asks on this Mac's screen: choose Allow"), asked.message)
            XCTAssertFalse(t.lines("Location asked for, from the admin page").isEmpty)
            let asking = await g.state()
            XCTAssertEqual(asking.location, LocationState(needed: true, status: status, asked: true, asking: true))
            XCTAssertGreaterThan(asking.generation, before.generation)
            // A second click while it runs launches nothing more.
            guard case .success = await g.requestLocation() else { return XCTFail("refused while asking") }
            XCTAssertEqual(launcher.launches, 1)
            // It's over: Core Location is asked again, for the grant another process of the app got.
            location.set(.authorized)
            launcher.end()
            let ended = await eventually { await g.state().location.asking == false }
            XCTAssertTrue(ended)
            XCTAssertEqual(location.refreshes, 1)
            let answered = await g.state()
            XCTAssertEqual(answered.location.status, .authorized)
            XCTAssertGreaterThan(answered.generation, asking.generation, "macOS's answer is a change the page polls for")
            guard case .success(let again) = await g.requestLocation() else { return XCTFail("refused once allowed") }
            XCTAssertEqual(again.status, .authorized)
            XCTAssertEqual(launcher.launches, 1, "nothing to ask once allowed")
            withExtendedLifetime(t) {}
        }
    }

    /// A launch that fails is logged, and the page may ask again.
    func testALaunchThatFailsIsLoggedAndCanBeTriedAgain() async throws {
        let location = StandInLocation(.notDetermined)
        let launcher = StandInLauncher()
        let (t, g) = try await started(location, launcher: launcher, interfaces: [hiddenWiFi])
        defer { withExtendedLifetime(t) {} }
        _ = await g.requestLocation()
        launcher.end("/usr/bin/open failed with status 1")
        let ended = await eventually { await g.state().location.asking == false }
        XCTAssertTrue(ended)
        XCTAssertFalse(t.lines("WARNING loophole location-request, through LaunchServices: /usr/bin/open failed").isEmpty)
        _ = await g.requestLocation()
        XCTAssertEqual(launcher.launches, 2)
    }

    /// Answered with a refusal: only System Settings changes it, and the page is told where; nothing is asked.
    func testARefusalPointsToSystemSettings() async throws {
        let cases: [(LocationAuthorization, String, String)] = [
            (.denied, "location-denied", "System Settings › Privacy & Security › Location Services"),
            (.off, "location-off", "Location Services are off on this Mac"),
            (.restricted, "location-restricted", "configuration profile or parental controls"),
        ]
        for (status, code, words) in cases {
            let location = StandInLocation(status)
            let (t, g) = try await started(location, interfaces: [hiddenWiFi])
            guard case .failure(let refusal) = await g.requestLocation() else { return XCTFail("\(status): asked") }
            XCTAssertEqual(refusal.status, 409, "\(status)")
            XCTAssertEqual(refusal.code, code)
            XCTAssertTrue(refusal.message.contains(words), refusal.message)
            XCTAssertEqual(location.requests, 0, "\(status): macOS won't show its prompt again")
            XCTAssertEqual(t.locationRequest.map { ($0 as! StandInLauncher).launches }, 0)
            try XCTAssertEqual(
                Contract.schema().check(JSONSerialization.jsonObject(with: Wire.encode(Wire.Failure(refusal))), against: "Error"), [])
            withExtendedLifetime(t) {}
        }
    }

    /// A daemon without Core Location or the launcher wired in can't ask: 503, and the state says unknown.
    func testWithoutCoreLocation() async throws {
        let (t, g) = try await started(nil, interfaces: [hiddenWiFi])
        defer { withExtendedLifetime(t) {} }
        let s = await g.state()
        XCTAssertEqual(s.location, LocationState(needed: true, status: .unknown, asked: false))
        guard case .failure(let refusal) = await g.requestLocation() else { return XCTFail("asked") }
        XCTAssertEqual(refusal.status, 503)
        let (t2, g2) = try await started(StandInLocation(.notDetermined), launcher: nil, interfaces: [hiddenWiFi])
        defer { withExtendedLifetime(t2) {} }
        guard case .failure(let noLauncher) = await g2.requestLocation() else { return XCTFail("asked") }
        XCTAssertEqual(noLauncher.status, 503)
    }

    /// Trust a network says why a hidden name can't be trusted, by what Location says, and offers no rule.
    func testTheTrustDialogSaysWhyAHiddenNameCantBeTrusted() async throws {
        let location = StandInLocation(.denied)
        let t = try TestDaemon()
        t.location = location
        let g = t.gateway
        await g.start()
        await g.networkChanged([hiddenWiFi])
        let proposal = await g.networksProposal(interfaces: nil)
        let c = try XCTUnwrap(proposal.candidates.first { $0.interface == "en0" })
        XCTAssertNil(c.rule)
        XCTAssertEqual(c.problem, TrustCandidates.hiddenName(.denied))
        XCTAssertTrue(c.problem!.contains("turn it on in System Settings › Privacy & Security › Location Services"), c.problem!)
        XCTAssertEqual(location.consulted, 0)
        for status in LocationAuthorization.allCases {
            XCTAssertTrue(TrustCandidates.hiddenName(status).hasPrefix("macOS hides this Wi-Fi's name (SSID)"), "\(status)")
        }
        // A name that's simply missing, not hidden (an interface not flagged): the old words.
        var missing = Net.wifi()
        missing.ssid = nil
        let plain = TrustCandidates.candidates([missing], config: Config.fresh(hostLabel: "Example MacBook Pro"))
        XCTAssertEqual(plain.first?.problem, "macOS doesn't report this Wi-Fi's name (SSID)")
    }
}
