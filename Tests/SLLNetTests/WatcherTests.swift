// The coalescer, the subprocess runner, the watcher with a scripted source, and this Mac's network when asked for.
// Adapted from smgw's SMGNetTests/WatcherTests.swift, without VPN services.

import Darwin
import Foundation
@testable import SLLCore
@testable import SLLNet
import XCTest

final class CoalescerTests: XCTestCase {
    func testABurstIsOneReading() {
        var c = Coalescer()
        XCTAssertTrue(c.event(), "the first change schedules")
        XCTAssertFalse(c.event())
        XCTAssertFalse(c.event(), "the rest join it: a stream can't postpone it")
        c.fire()
        XCTAssertTrue(c.event(), "a change after the reading schedules the next")
    }
}

final class SubprocessTests: XCTestCase {
    let runner = SystemCommandRunner()

    func testItRunsAToolWithAMinimalEnvironment() throws {
        let env = try runner.text("/usr/bin/env", [])
        XCTAssertEqual(Set(env.split(separator: "\n")), ["PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"])
    }

    func testTheChildInheritsNoDescriptors() throws {
        // A descriptor without FD_CLOEXEC, high up: it would reach the child without POSIX_SPAWN_CLOEXEC_DEFAULT.
        let null = open("/dev/null", O_RDONLY)
        let leaked = dup2(null, 50)
        close(null)
        XCTAssertEqual(leaked, 50)
        defer { close(leaked) }
        XCTAssertEqual(fcntl(leaked, F_GETFD) & FD_CLOEXEC, 0)
        XCTAssertEqual(try runner.run("/bin/test", ["-e", "/dev/fd/50"], timeout: 5).status, 1, "fd 50 reached the child")
        XCTAssertEqual(try runner.run("/bin/test", ["-e", "/dev/fd/1"], timeout: 5).status, 0, "the probe works")
    }

    func testFailuresAreErrors() {
        XCTAssertThrowsError(try runner.text("/usr/bin/false", [])) {
            XCTAssertEqual($0 as? CommandFailure, .failed(path: "/usr/bin/false", status: 1, message: ""))
        }
        XCTAssertThrowsError(try runner.run("/nonexistent/tool", [], timeout: 1)) {
            guard case .spawn? = $0 as? CommandFailure else { return XCTFail("\($0)") }
        }
        XCTAssertThrowsError(try runner.run("/bin/sleep", ["5"], timeout: 0.2)) {
            XCTAssertEqual($0 as? CommandFailure, .timedOut(path: "/bin/sleep"))
        }
        XCTAssertThrowsError(try SystemCommandRunner(maxOutput: 4096).run("/usr/bin/yes", [], timeout: 5)) {
            XCTAssertEqual($0 as? CommandFailure, .outputTooLarge(path: "/usr/bin/yes"))
        }
    }
}

/// The watcher with a scripted source. The dynamic store subscription is real (it's allowed in a session).
final class NetworkWatcherTests: XCTestCase {
    final class ScriptedSource: NetworkSource, @unchecked Sendable {
        private let lock = NSLock()
        private var _snapshot: NetworkSnapshot
        private var _reads = 0
        init(_ s: NetworkSnapshot) { _snapshot = s }
        var reads: Int { lock.withLock { _reads } }
        func set(_ s: NetworkSnapshot) { lock.withLock { _snapshot = s } }
        func snapshot() -> NetworkSnapshot {
            lock.withLock {
                _reads += 1
                return _snapshot
            }
        }
    }

    final class Inbox: @unchecked Sendable {
        private let lock = NSLock()
        private var _got: [[InterfaceObservation]] = []
        var got: [[InterfaceObservation]] { lock.withLock { _got } }
        func add(_ o: [InterfaceObservation]) { lock.withLock { _got.append(o) } }
    }

    func testItDeliversTheFirstReadingThenOnlyChanges() throws {
        let source = ScriptedSource(NetFixtures.snapshot())
        let inbox = Inbox()
        let watcher = NetworkWatcher(source: source, debounce: .milliseconds(20), pollInterval: .seconds(60)) { inbox.add($0) }
        try watcher.start()
        defer { watcher.stop() }
        XCTAssertEqual(inbox.got.count, 1, "delivered before start returns")
        XCTAssertEqual(watcher.current, inbox.got.first)

        watcher.refresh()
        let unchanged = expectation(description: "read again")
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { unchanged.fulfill() }
        wait(for: [unchanged], timeout: 2)
        XCTAssertEqual(source.reads, 2)
        XCTAssertEqual(inbox.got.count, 1, "the same reading isn't delivered twice")

        var lost = NetFixtures.snapshot()
        lost.summaries["en0"] = .failure(ObservationFailure("gone"))
        source.set(lost)
        for _ in 0..<5 { watcher.refresh() }
        let changed = expectation(description: "delivered")
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { changed.fulfill() }
        wait(for: [changed], timeout: 2)
        XCTAssertEqual(source.reads, 3, "five refreshes in a burst are one reading")
        XCTAssertEqual(inbox.got.count, 2)
        XCTAssertNotNil(NetFixtures.observation(inbox.got[1], "en0")?.excludedReason)
    }

    func testTheHandlerMayCallBackIntoTheWatcher() throws {
        let source = ScriptedSource(NetFixtures.snapshot())
        let inbox = Inbox()
        let box = WatcherBox()
        let watcher = NetworkWatcher(source: source, debounce: .milliseconds(10), pollInterval: .seconds(60)) { o in
            // On the watcher's own queue: none of these may deadlock.
            XCTAssertEqual(box.watcher?.current, o)
            box.watcher?.refresh()
            box.watcher?.stop()
            inbox.add(o)
        }
        box.watcher = watcher
        try watcher.start()
        XCTAssertEqual(inbox.got.count, 1)
        watcher.refresh()  // stopped from the handler: no more readings
        let settled = expectation(description: "settled")
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.1) { settled.fulfill() }
        wait(for: [settled], timeout: 2)
        XCTAssertEqual(source.reads, 1)
    }

    final class WatcherBox: @unchecked Sendable {
        var watcher: NetworkWatcher?
    }

    func testTheNotificationKeys() {
        XCTAssertEqual(NetworkWatcher.notificationKeys, ["State:/Network/Global/IPv4"])
        XCTAssertEqual(
            NetworkWatcher.notificationPatterns,
            ["State:/Network/Interface/[^/]+/(IPv4|Link|AirPort)", "State:/Network/Service/[^/]+/IPv4"])
    }

    /// docs/DESIGN.md 5: events coalesced over 200 ms, and a poll every 60 s as the safety net.
    func testTheDefaults() {
        XCTAssertEqual(NetworkWatcher.defaultDebounce, .milliseconds(200))
        XCTAssertEqual(NetworkWatcher.defaultPollInterval, .seconds(60))
    }

    /// The poll alone, with no event: a change is still seen, within one interval.
    func testThePollReadsWithoutAnEvent() throws {
        let source = ScriptedSource(NetFixtures.snapshot())
        let inbox = Inbox()
        let watcher = NetworkWatcher(source: source, pollInterval: .milliseconds(50)) { inbox.add($0) }
        try watcher.start()
        defer { watcher.stop() }
        var lost = NetFixtures.snapshot()
        lost.summaries["en8"] = .failure(ObservationFailure("gone"))
        source.set(lost)
        let polled = expectation(description: "polled")
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) { polled.fulfill() }
        wait(for: [polled], timeout: 2)
        XCTAssertGreaterThan(source.reads, 2)
        XCTAssertEqual(inbox.got.count, 2, "the first reading, then the change")
        XCTAssertEqual(NetFixtures.observation(inbox.got[1], "en8")?.excludedReason, "its network couldn't be read (gone)")
    }
}

/// This Mac, now: run with SLL_LIVE_TESTS=1 (reads only: ipconfig, networksetup, scutil, getifaddrs, SystemConfiguration,
/// the routing table).
final class LiveNetworkTests: XCTestCase {
    func testThisMacNow() throws {
        try XCTSkipUnless(NetFixtures.live, "set SLL_LIVE_TESTS=1 to read this Mac's network")
        let snapshot = SystemNetworkSource().snapshot()
        let ports = try XCTUnwrap(snapshot.hardwarePorts, "SCNetworkInterfaceCopyAll")
        let listed = try HardwarePorts.parse(
            networksetup: SystemCommandRunner().text(HardwarePorts.networksetup, ["-listallhardwareports"]))
        XCTAssertEqual(
            Set(ports.map { "\($0.bsdName) \($0.label)" }), Set(listed.map { "\($0.bsdName) \($0.label)" }),
            "SystemConfiguration names the ports as networksetup does")
        let config = NetFixtures.config()
        for o in NetworkClassifier.observations(snapshot) {
            let v = config.trust(of: o)
            print("live: \(o.bsdName) [\(o.label)] \(o.kind) \(o.ipv4?.description ?? "-") \(o.subnet?.description ?? "") "
                + "ssid=\(o.ssid ?? "-") security=\(o.security ?? "-") dhcp=\(o.viaDHCP) domain=\(o.dhcpDomain ?? "-") "
                + "router=\(o.router?.description ?? "-") router_mac=\(o.routerMAC?.description ?? "-") "
                + "server=\(o.dhcpServer?.description ?? "-") index=\(o.index.map(String.init) ?? "-") "
                + "-> \(v.isTrusted ? "TRUSTED" : "untrusted"): \(v.reason)")
        }
        // The two sources of a router's hardware address agree wherever both have it.
        let table = try XCTUnwrap(RouterHardwareAddress.linkLayerEntries(), "sysctl NET_RT_FLAGS")
        for service in RouterHardwareAddress.services() {
            guard let name = service.interfaceName, let signed = service.networkSignature.flatMap(NetworkSignature.init(parsing:))
            else { continue }
            let index = if_nametoindex(name)
            let listed = table.filter { $0.interfaceIndex == index && $0.address == signed.router }.compactMap(\.hardwareAddress)
            print("live: \(name) signature router \(signed.router), routing table \(listed.isEmpty ? "has no entry" : "has it")")
            if !listed.isEmpty { XCTAssertEqual(Set(listed), [signed.routerHardwareAddress], name) }
        }
        print("live: types \(ports.map { "\($0.bsdName)=\($0.type ?? "?")" }.sorted().joined(separator: " "))")
        print("live: order \(try NetworkInterfaceOrder.system().map(\.bsdName))")
    }

    func testTheWatcherStartsHere() throws {
        try XCTSkipUnless(NetFixtures.live, "set SLL_LIVE_TESTS=1 to subscribe to this Mac's dynamic store")
        let got = expectation(description: "first reading")
        let watcher = NetworkWatcher { o in
            print("live watcher: \(o.count) interfaces")
            got.fulfill()
        }
        try watcher.start()
        wait(for: [got], timeout: 10)
        watcher.stop()
    }
}
