// The listener plan, the listener set over a fake factory, the socket options and the connection tracker: no
// listening socket anywhere. Adapted from smgw's SMGNetTests/ListenerTests.swift: bindings without a subnet or source
// filter, and the plan's refusals as SLL has them.

import Darwin
import Foundation
import NIOCore
import NIOEmbedded
@testable import SLLCore
@testable import SLLNet
import XCTest

func binding(
    _ service: ServiceRef = .home, port: Int = 8443, interface: String = "en0", index: UInt32 = 15,
    address: String = "192.168.1.20", ca: Int = 1
) -> SLLCore.Binding {
    SLLCore.Binding(
        service: service, port: port, interface: interface, interfaceIndex: index, address: NetFixtures.ip(address), ca: ca)
}

/// The binding diff as a pure function: the listener set follows trust changes.
final class ListenerPlanTests: XCTestCase {
    let home0 = binding()
    let home8 = binding(interface: "en8", index: 28, address: "192.168.2.20")
    let notes0 = binding(.service("notes"), port: 4280)

    func testFromNothingEverythingOpens() {
        let c = ListenerPlan.changes(open: [], desired: [home0, home8, notes0])
        XCTAssertEqual(c.close, [])
        XCTAssertEqual(c.open, [notes0, home0, home8], "sorted by address, then port")
        XCTAssertTrue(c.refused.isEmpty)
    }

    func testNoChangeIsNoChange() {
        XCTAssertTrue(ListenerPlan.changes(open: [home0, notes0], desired: [home0, notes0]).isEmpty)
    }

    func testLosingAnInterfaceClosesItsListenersOnly() {
        let c = ListenerPlan.changes(open: [home0, home8, notes0], desired: [home8])
        XCTAssertEqual(c.close, [notes0, home0])
        XCTAssertEqual(c.open, [])
    }

    func testAMovedAddressClosesThenOpens() {
        let moved = binding(address: "192.168.1.77")
        let c = ListenerPlan.changes(open: [home0], desired: [moved])
        XCTAssertEqual(c.close, [home0])
        XCTAssertEqual(c.open, [moved])
    }

    func testAnyChangeToABindingRestartsIt() {
        let reissued = binding(ca: 2)
        let reindexed = binding(index: 16)
        XCTAssertEqual(ListenerPlan.changes(open: [home0], desired: [reissued]).close, [home0], "another CA's certificate")
        XCTAssertEqual(ListenerPlan.changes(open: [home0], desired: [reissued]).open, [reissued])
        XCTAssertEqual(ListenerPlan.changes(open: [home0], desired: [reindexed]).open, [reindexed])
    }

    func testAPortWantedTwiceOnOneAddressIsRefusedAndClosed() {
        // The same address on two interfaces (a misconfiguration): neither is believed, and the open one closes.
        let clash = binding(interface: "en8", index: 28)
        let c = ListenerPlan.changes(open: [home0], desired: [home0, clash])
        XCTAssertEqual(c.close, [home0])
        XCTAssertEqual(c.open, [])
        XCTAssertEqual(Set(c.refused.keys), [home0, clash])
        XCTAssertEqual(c.refused[home0], "192.168.1.20:8443 is wanted twice: home (en0) and home (en8)")

        // A service on the home port: the plan doesn't know the home port, so the clash is what refuses it.
        let notesOnHome = binding(.service("notes"), port: 8443)
        let both = ListenerPlan.changes(open: [], desired: [home0, notesOnHome, home8])
        XCTAssertEqual(both.open, [home8], "the other address is untouched")
        XCTAssertEqual(both.refused[notesOnHome], "192.168.1.20:8443 is wanted twice: home (en0) and service notes (en0)")
        XCTAssertNotNil(both.refused[home0])
    }

    func testTheListenersFollowATrustChange() {
        let config = NetFixtures.config()
        let before = config.exposurePlan(interfaces: NetworkClassifier.observations(NetFixtures.snapshot())).bindings
        var s = NetFixtures.snapshot()
        s.summaries["en0"] = .success(
            try! IPConfigSummary(parsing: NetFixtures.edited("ipconfig-getsummary-en0.txt", [("SSID : Home Wi-Fi", "SSID : Guest Wi-Fi")])))
        let after = config.exposurePlan(interfaces: NetworkClassifier.observations(s)).bindings
        let changes = ListenerPlan.changes(open: before, desired: after)
        XCTAssertEqual(Set(changes.close.map(\.interface)), ["en0"])
        XCTAssertEqual(changes.close.count, 2, "home and notes on en0")
        XCTAssertTrue(changes.open.isEmpty)
    }

    func testBindingsThatMustNeverOpen() {
        let badPort = "isn't allowed: a listener's port must be 1024-65535, and not 9171 or 47100 to 47400"
        let cases: [(SLLCore.Binding, String)] = [
            (binding(address: "0.0.0.0"), "0.0.0.0 would listen on every interface"),
            (binding(address: "127.0.0.1"), "127.0.0.1 is loopback: listeners never go on loopback"),
            (binding(address: "127.0.0.2"), "127.0.0.2 is loopback: listeners never go on loopback"),
            (binding(address: "169.254.3.4"), "169.254.3.4 is link-local"),
            (binding(address: "224.0.0.1"), "224.0.0.1 isn't a unicast address"),
            (binding(address: "255.255.255.255"), "255.255.255.255 isn't a unicast address"),
            (binding(port: 9171), "9171 \(badPort)"),
            (binding(port: 443), "443 \(badPort)"),
            (binding(port: 80), "80 \(badPort)"),
            (binding(port: 1023), "1023 \(badPort)"),
            (binding(port: 65536), "65536 \(badPort)"),
            (binding(.service("wiki"), port: 47100), "47100 \(badPort)"),
            (binding(.service("wiki"), port: 47400), "47400 \(badPort)"),
            (binding(index: 0), "no interface index to pin to"),
            (binding(index: UInt32(Int32.max) + 1), "no interface index to pin to"),
            (binding(.setup, port: 8443), "the setup listener is only ever on 9171"),
            (binding(.setup, port: 9173), "the setup listener is only ever on 9171"),
            (binding(.setup, port: 9171, address: "127.0.0.1"), "127.0.0.1 is loopback: listeners never go on loopback"),
        ]
        for (b, why) in cases {
            XCTAssertEqual(ListenerPlan.refusal(b), why, "\(b)")
            let c = ListenerPlan.changes(open: [b], desired: [b])
            XCTAssertEqual(c.refused[b], why)
            XCTAssertEqual(c.close, [b], "closed if it was somehow open")
            XCTAssertEqual(c.open, [])
        }
    }

    /// 8443 is the home page's: the last check allows it, as it allows every unprivileged port but SLL's own.
    func testTheHomePageOn8443AndServicePortsAreAllowed() {
        for b in [
            binding(.home, port: 8443), binding(.home, port: 9443), binding(.service("notes"), port: 4280),
            binding(.service("wiki"), port: 1024), binding(.service("wiki"), port: 65535),
            binding(.service("wiki"), port: 47099), binding(.service("wiki"), port: 47401),
        ] {
            XCTAssertNil(ListenerPlan.refusal(b), "\(b)")
        }
        XCTAssertTrue(ListenerPlan.isAllowedListenerPort(Ports.home))
        XCTAssertFalse(ListenerPlan.isAllowedListenerPort(Ports.ui))
    }

    /// 9171 in its second role: the setup's, on a trusted address, beside the services; never anyone else's there.
    func testTheSetupListenerOpensOn9171Only() {
        let setup = binding(.setup, port: 9171)
        let c = ListenerPlan.changes(open: [], desired: [setup, home0])
        XCTAssertEqual(Set(c.open), [setup, home0])
        XCTAssertTrue(c.refused.isEmpty)
        XCTAssertNotNil(ListenerPlan.refusal(binding(.home, port: 9171)), "not the home page's")
        XCTAssertNotNil(ListenerPlan.refusal(binding(.service("notes"), port: 9171)), "not a service's")
    }
}

/// The listener set over a fake factory: no sockets.
final class ListenerSetTests: XCTestCase {
    actor FakeFactory: ListenerFactory {
        var opened: [SLLCore.Binding] = []
        var closed: [SLLCore.Binding] = []
        var failing: [SLLCore.Binding: String] = [:]
        var events: [String] = []
        var gates: [SLLCore.Binding: @Sendable (SLLCore.Binding) -> Bool] = [:]
        var delay: Duration = .zero

        func fail(_ b: SLLCore.Binding, _ why: String?) { failing[b] = why }
        func setDelay(_ d: Duration) { delay = d }

        nonisolated func open(_ b: SLLCore.Binding, isWanted: @escaping @Sendable (SLLCore.Binding) -> Bool) async throws -> any OpenListener {
            try await record(b, isWanted)
        }

        private func record(_ b: SLLCore.Binding, _ isWanted: @escaping @Sendable (SLLCore.Binding) -> Bool) async throws -> any OpenListener {
            if delay != .zero { try await Task.sleep(for: delay) }
            if let why = failing[b] {
                events.append("fail \(b.address):\(b.port)")
                throw ListenerError.refused(b, why)
            }
            opened.append(b)
            gates[b] = isWanted
            events.append("open \(b.address):\(b.port)")
            return FakeListener(binding: b, factory: self)
        }

        func noteClosed(_ b: SLLCore.Binding) {
            closed.append(b)
            events.append("close \(b.address):\(b.port)")
        }
    }

    struct FakeListener: OpenListener {
        let binding: SLLCore.Binding
        let factory: FakeFactory
        func close() async { await factory.noteClosed(binding) }
    }

    let a = binding()
    let b = binding(interface: "en8", index: 28, address: "192.168.2.20")
    let c = binding(.service("notes"), port: 4280)

    func testItOpensClosesFirstAndReports() async {
        let factory = FakeFactory()
        let set = ListenerSet(factory: factory)
        var status = await set.apply([a, b])
        XCTAssertEqual(status.open, [a, b])
        status = await set.apply([b, c])
        XCTAssertEqual(status.open, [b, c])
        let events = await factory.events
        XCTAssertEqual(
            events, ["open 192.168.1.20:8443", "open 192.168.2.20:8443", "close 192.168.1.20:8443", "open 192.168.1.20:4280"],
            "the close comes before the open")
        await set.closeAll()
        let open = await set.status.open
        XCTAssertEqual(open, [])
        let closed = await factory.closed
        XCTAssertEqual(Set(closed), [a, b, c])
    }

    func testAFailedOpenIsReportedAndRetried() async {
        let factory = FakeFactory()
        await factory.fail(c, "Can't assign requested address")
        let set = ListenerSet(factory: factory)
        var status = await set.apply([a, c])
        XCTAssertEqual(status.open, [a])
        XCTAssertEqual(status.failed[c], "\(c) refused: Can't assign requested address")
        await factory.fail(c, nil)
        status = await set.apply([a, c])
        XCTAssertEqual(status.open, [a, c])
        XCTAssertTrue(status.failed.isEmpty)
        status = await set.apply([a])
        XCTAssertTrue(status.failed.isEmpty, "a binding no longer wanted has no error")
    }

    func testRefusedBindingsAreReportedNotOpened() async {
        let loopback = binding(address: "127.0.0.1")
        let wildcard = binding(address: "0.0.0.0")
        let factory = FakeFactory()
        let set = ListenerSet(factory: factory)
        let status = await set.apply([a, loopback, wildcard])
        XCTAssertEqual(status.open, [a])
        XCTAssertEqual(status.failed[loopback], "127.0.0.1 is loopback: listeners never go on loopback")
        XCTAssertEqual(status.failed[wildcard], "0.0.0.0 would listen on every interface")
        let opened = await factory.opened
        XCTAssertEqual(opened, [a], "the factory never saw them")
    }

    func testIsWantedTurnsFalseBeforeTheCloseRuns() async {
        let factory = FakeFactory()
        let set = ListenerSet(factory: factory)
        await set.apply([a, b])
        XCTAssertTrue(set.isWanted(a))
        let gate = await factory.gates[a]!
        XCTAssertTrue(gate(a), "the gate the factory got is the set's")
        await set.apply([b])
        XCTAssertFalse(set.isWanted(a))
        XCTAssertFalse(gate(a))
        XCTAssertTrue(set.isWanted(b))
        XCTAssertFalse(set.isWanted(c), "never opened")
    }

    func testConcurrentAppliesFoldIntoTheLastOne() async {
        let factory = FakeFactory()
        await factory.setDelay(.milliseconds(20))
        let set = ListenerSet(factory: factory)
        let (a, b, c) = (self.a, self.b, self.c)
        async let first = set.apply([a, b, c])
        try? await Task.sleep(for: .milliseconds(5))
        async let second = set.apply([b])
        let (s1, s2) = await (first, second)
        XCTAssertEqual(s2.open, [b])
        XCTAssertEqual(s1.open, [b], "both return the state the last call asked for")
        let open = await set.status.open
        XCTAssertEqual(open, [b])
        let opened = await factory.opened
        let closed = await factory.closed
        XCTAssertEqual(Set(opened).subtracting(closed), [b], "whatever opened meanwhile was closed again")
    }
}

/// The socket options: the numbers, the SDK's headers, and the kernel (an unbound socket; no listener).
final class SocketOptionsTests: XCTestCase {
    func testTheNumbersAreTheHeaders() {
        XCTAssertEqual(SocketOptions.ipBoundIF, IP_BOUND_IF)
        XCTAssertEqual(SocketOptions.ipBoundIF, 25)
        XCTAssertEqual(SocketOptions.tcpKeepAlive, TCP_KEEPALIVE)
        XCTAssertEqual(SocketOptions.tcpKeepAlive, 0x10)
        XCTAssertEqual(SocketOptions.tcpKeepIntvl, TCP_KEEPINTVL)
        XCTAssertEqual(SocketOptions.tcpKeepCnt, TCP_KEEPCNT)
        XCTAssertEqual(SocketOptions.tcpRxtConnDropTime, TCP_RXT_CONNDROPTIME)
        XCTAssertEqual(SocketOptions.tcpRxtConnDropTime, 0x80)
    }

    func testTheValues() {
        XCTAssertEqual(
            SocketOptions.server(interfaceIndex: 15)?.map(\.description), ["SO_REUSEADDR=1", "IP_BOUND_IF=15"],
            "pinned, and no SO_REUSEPORT: no other socket shares the port")
        XCTAssertEqual(
            SocketOptions.child.map(\.description),
            ["SO_KEEPALIVE=1", "TCP_KEEPALIVE=30", "TCP_KEEPINTVL=10", "TCP_KEEPCNT=3", "TCP_RXT_CONNDROPTIME=60", "TCP_NODELAY=1"])
        XCTAssertNil(SocketOptions.server(interfaceIndex: 0))
        XCTAssertNil(SocketOptions.server(interfaceIndex: UInt32.max))
    }

    func testTheKernelTakesThem() throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        try XCTSkipIf(fd < 0, "no sockets here")
        defer { close(fd) }
        let lo0 = if_nametoindex("lo0")
        let options = SocketOptions.server(interfaceIndex: lo0)! + SocketOptions.child
        try SocketOptions.apply(options, to: fd)
        for o in options {
            let v = try SocketOptions.read(o, from: fd)
            if o.name == SO_KEEPALIVE || o.name == TCP_NODELAY || o.name == SO_REUSEADDR {
                XCTAssertNotEqual(v, 0, o.label)
            } else {
                XCTAssertEqual(v, o.value, o.label)
            }
        }
        // An index that names no interface is refused by the kernel: a stale index can't silently unpin.
        XCTAssertThrowsError(try SocketOptions.apply(SocketOptions.server(interfaceIndex: 60_000)!, to: fd))
    }
}

/// Closing a listener closes the connections it accepted (docs/DESIGN.md 5), on EmbeddedChannels.
final class ChildChannelTrackerTests: XCTestCase {
    func testClosingTheListenerClosesItsConnections() async throws {
        let tracker = ChildChannelTracker()
        let one = EmbeddedChannel()
        let two = EmbeddedChannel()
        XCTAssertTrue(tracker.track(one))
        XCTAssertTrue(tracker.track(two))
        XCTAssertEqual(tracker.count, 2)
        try await two.close()
        two.embeddedEventLoop.run()  // the closeFuture's callbacks
        XCTAssertEqual(tracker.count, 1, "a connection that closes is forgotten")

        try await one.connect(to: SocketAddress(ipAddress: "192.168.1.30", port: 50000))
        XCTAssertTrue(one.isActive)
        let server = EmbeddedChannel()
        try await server.connect(to: SocketAddress(ipAddress: "192.168.1.20", port: 8443))
        let listener = NIOListener(binding: binding(), server: server, tracker: tracker)
        await listener.close()
        XCTAssertFalse(server.isActive)
        XCTAssertFalse(one.isActive)
        let late = EmbeddedChannel()
        XCTAssertFalse(tracker.track(late), "no connection is taken once closing has begun")
        _ = try? late.finish()
    }

    func testTheNIOOptionsAreTheTable() {
        let o = NIOListenerFactory.option(SocketOptions.server(interfaceIndex: 15)![1])
        XCTAssertEqual(o.level, IPPROTO_IP)
        XCTAssertEqual(o.name, 25)
    }

    func testTheFactoryRefusesWhatMustNeverOpen() async {
        let factory = NIOListenerFactory(group: EmbeddedEventLoop(), childInitializer: { ch, _ in ch.eventLoop.makeSucceededVoidFuture() })
        for (b, why) in [
            (binding(address: "127.0.0.1"), "127.0.0.1 is loopback: listeners never go on loopback"),
            (binding(address: "0.0.0.0"), "0.0.0.0 would listen on every interface"),
            (binding(index: 0), "no interface index to pin to"),
        ] {
            do {
                _ = try await factory.open(b, isWanted: { _ in true })
                XCTFail("opened \(b)")
            } catch {
                XCTAssertEqual(error as? ListenerError, .refused(b, why))
            }
        }
    }
}
