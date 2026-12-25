// The listening sockets (docs/DESIGN.md 5): `netstat -anvl -p tcp` and `-p udp` and the matching
// `net.inet.*.pcblist_n` excerpts, read within a second of each other, read-only, trimmed to a representative set
// with sample process names and addresses (no paths appear in either):
//   netstat-anvl-tcp.txt  51 LISTEN lines: loophole's 19 pinned listeners on en8 (its home page and 18 services) and
//                         its two 9171 ones; launchd holding Remote Login's *.22 and others on demand (pid 1);
//                         rapportd's pinned tcp46 *.61120 and plain tcp4/tcp6 *.53443; sharingd's pinned tcp46 *.8770;
//                         loopback apps, one named with spaces; remoted on a scoped link-local address (%en21) and
//                         on tunnels' fd… addresses; and four lines that aren't LISTEN
//   netstat-anvl-udp.txt  *.5353 and *.3722 sockets (udp4, udp6, udp46), unbound `*.*` ones and a connected one (to
//                         a documentation address)
//   pcblist_n-*.bin       the xinpgen header, the record groups of those sockets, the trailer; two fd00:db8:1000
//                         listeners closed between the two readings, so they have none. Each xinpcb_n's local and
//                         foreign address (at 64 and 48) holds the text's sample address for that socket
// Adapted from smgw's SMGNetTests/ListeningSocketsTests.swift, the process renamed in the netstat text (the binary
// records are joined by gencnt and hold no names), plus the open-port check and the bounded scan.

import Darwin
import Foundation
@testable import SLLCore
@testable import SLLNet
import XCTest

final class ListeningSocketsTests: XCTestCase {
    static func data(_ name: String) -> [UInt8] {
        let url = Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "fixtures")!
        return [UInt8](try! Data(contentsOf: url))
    }

    static var tcp: [ListeningSocket] { try! NetstatSockets.parse(NetFixtures.text("netstat-anvl-tcp.txt"), proto: .tcp).sockets }
    static var udp: [ListeningSocket] { try! NetstatSockets.parse(NetFixtures.text("netstat-anvl-udp.txt"), proto: .udp).sockets }

    func find(_ sockets: [ListeningSocket], _ family: ListeningSocket.Family, _ address: String, _ port: Int) throws
        -> ListeningSocket
    {
        try XCTUnwrap(sockets.first { $0.family == family && $0.address == address && $0.port == port }, "\(address).\(port)")
    }

    // MARK: netstat

    func testNetstatsTCPTable() throws {
        let parsed = try NetstatSockets.parse(NetFixtures.text("netstat-anvl-tcp.txt"), proto: .tcp)
        let sockets = parsed.sockets
        XCTAssertEqual(sockets.count, 51, "every LISTEN line, nothing else")
        XCTAssertEqual(parsed.wildcardPorts, [22, 6161, 8770, 49152, 53443, 56666, 61118, 61120])

        let home = try find(sockets, .v4, "192.168.2.20", 8443)
        XCTAssertEqual(home, ListeningSocket(
            proto: .tcp, family: .v4, address: "192.168.2.20", port: 8443, process: "loophole", pid: 80346,
            generation: 0x7b7b_b79d))
        XCTAssertEqual(sockets.filter { $0.pid == 80346 }.count, 21)

        // Remote Login: launchd holds *.22 for sshd, in both families; its cut name is netstat's.
        for family in [ListeningSocket.Family.v4, .v6] {
            let ssh = try find(sockets, family, "*", 22)
            XCTAssertEqual(ssh.pid, 1)
            XCTAssertEqual(ssh.process, "launchd.developm")
            XCTAssertTrue(ssh.isWildcard)
            XCTAssertFalse(ssh.isLoopback)
        }
        let rapport = try find(sockets, .dual, "*", 61120)
        XCTAssertEqual([rapport.process, "\(rapport.pid)"], ["rapportd", "28720"])

        let box = try find(sockets, .v4, "127.0.0.1", 17223)
        XCTAssertEqual(box.process, "Sample Sync Help", "a name with spaces, cut at 16")
        XCTAssertTrue(box.isLoopback)
        XCTAssertTrue(try find(sockets, .v6, "::1", 9171).isLoopback)

        let tunnel = try find(sockets, .v6, "fe80::a0b0:c0ff:fed0:e0f0%en21", 50434)
        XCTAssertEqual(tunnel.scope, "en21")
        XCTAssertEqual(tunnel.host, "fe80::a0b0:c0ff:fed0:e0f0")
        XCTAssertNil(try find(sockets, .v6, "fd00:db8:1000::2", 62650).scope)

        // ESTABLISHED and TIME_WAIT lines are connections, not listeners.
        XCTAssertFalse(sockets.contains { $0.port == 62744 || $0.port == 62525 })
        XCTAssertEqual(Set(sockets.map(\.proto)), [.tcp])
    }

    func testNetstatsUDPTable() throws {
        let sockets = Self.udp
        XCTAssertEqual(sockets.count, 8, "bound to a port with no peer: not *.*, not a connected socket")
        XCTAssertEqual(Set(sockets.map(\.port)), [5353, 3722])
        XCTAssertEqual(sockets.filter { $0.process == "Sample Browser H" }.map(\.family), [.dual, .dual, .dual, .dual])
        XCTAssertEqual(try find(sockets, .v4, "*", 5353).process, "mDNSResponder")
        XCTAssertEqual(Set(sockets.map(\.proto)), [.udp])
        XCTAssertEqual(try NetstatSockets.parse(NetFixtures.text("netstat-anvl-udp.txt"), proto: .udp).wildcardPorts, [])
    }

    /// netstat may print one socket twice (configd's *.68 did): its generation count says so.
    func testASocketPrintedTwiceCountsOnce() throws {
        let line = "udp4       0      0  *.68                   *.*                                 0            0  786896    9216"
            + "          configd:374    00180 00000020 000000007b7f2403 00008000 00000800      1      0 000000"
        let header = NetFixtures.text("netstat-anvl-udp.txt").split(separator: "\n").prefix(2).joined(separator: "\n")
        let sockets = try NetstatSockets.parse([header, line, line].joined(separator: "\n"), proto: .udp).sockets
        XCTAssertEqual(sockets.map(\.port), [68])
        XCTAssertEqual(sockets.first?.process, "configd")
    }

    func testLocalAddresses() {
        XCTAssertEqual(NetstatSockets.local("192.168.2.20.7797")?.0, "192.168.2.20")
        XCTAssertEqual(NetstatSockets.local("192.168.2.20.7797")?.1, 7797)
        XCTAssertEqual(NetstatSockets.local("*.22")?.0, "*")
        XCTAssertEqual(NetstatSockets.local("::1.9171")?.0, "::1")
        XCTAssertEqual(NetstatSockets.local("fe80::1%en21.50434")?.0, "fe80::1%en21")
        XCTAssertNil(NetstatSockets.local("*.*"))
        XCTAssertNil(NetstatSockets.local("*.0"))
        XCTAssertNil(NetstatSockets.local(".80"))
    }

    // MARK: pcblist_n

    /// The pinned bit, read for every process: loophole's network listeners are pinned, its 9171 ones aren't; rapportd
    /// pins its tcp46 *.61120 but not *.53443; remoted pins its tunnel listeners; launchd's *.22 isn't pinned.
    func testThePinnedBitIsReadForEveryProcess() throws {
        let entries = try PCBList.parse(Self.data("pcblist_n-tcp.bin"), proto: .tcp)
        XCTAssertEqual(entries.count, 49)
        let sockets = PCBList.annotate(Self.tcp, with: entries)
        func pinned(_ f: ListeningSocket.Family, _ a: String, _ p: Int) throws -> Bool? { try find(sockets, f, a, p).pinned }

        let own = sockets.filter { $0.pid == 80346 && !$0.isLoopback }
        XCTAssertEqual(own.count, 19)
        XCTAssertEqual(Set(own.map(\.pinned)), [true])
        XCTAssertEqual(try pinned(.v4, "127.0.0.1", 9171), false)
        XCTAssertEqual(try pinned(.v6, "::1", 9171), false)
        XCTAssertEqual(try pinned(.dual, "*", 61120), true)
        XCTAssertEqual(try pinned(.v4, "*", 53443), false)
        XCTAssertEqual(try pinned(.dual, "*", 8770), true, "sharingd")
        XCTAssertEqual(try pinned(.v4, "*", 22), false)
        XCTAssertEqual(try pinned(.v4, "127.0.0.1", 51014), false)
        XCTAssertEqual(try pinned(.v6, "fe80::a0b0:c0ff:fed0:e0f0%en21", 50434), true)
        XCTAssertEqual(try pinned(.v6, "fd00:db8:2000::2", 57214), true)
        // Closed between the two readings: unknown, not "no".
        XCTAssertNil(try pinned(.v6, "fd00:db8:1000::2", 62650))
        XCTAssertNil(try pinned(.v6, "fd00:db8:1000::2", 62649))
        XCTAssertEqual(sockets.filter { $0.pinned == nil }.count, 2)

        let home = try find(Self.tcp, .v4, "192.168.2.20", 8443)
        let entry = try XCTUnwrap(entries[home.generation])
        XCTAssertEqual(entry, PCBList.Entry(localPort: 8443, pid: 80346, inpFlags: 0x0080_4000))
    }

    func testUDPsPinnedBit() throws {
        let sockets = PCBList.annotate(Self.udp, with: try PCBList.parse(Self.data("pcblist_n-udp.bin"), proto: .udp))
        XCTAssertEqual(try find(sockets, .v4, "*", 5353).pinned, true, "mDNSResponder")
        XCTAssertEqual(try find(sockets, .v6, "*", 5353).pinned, true)
        XCTAssertEqual(Set(sockets.filter { $0.process == "Sample Browser H" }.map(\.pinned)), [false])
        XCTAssertEqual(Set(sockets.filter { $0.port == 3722 }.map(\.pinned)), [false])
    }

    /// A record that doesn't agree on the local port isn't believed.
    func testARecordForAnotherPortIsntBelieved() throws {
        var entries = try PCBList.parse(Self.data("pcblist_n-tcp.bin"), proto: .tcp)
        let home = try find(Self.tcp, .v4, "192.168.2.20", 8443)
        entries[home.generation]?.localPort = 8444
        XCTAssertNil(try find(PCBList.annotate(Self.tcp, with: entries), .v4, "192.168.2.20", 8443).pinned)
    }

    /// Another layout throws, and the pinned bit then reads as unknown for every socket.
    func testAnotherLayoutThrows() throws {
        let bytes = Self.data("pcblist_n-tcp.bin")
        XCTAssertThrowsError(try PCBList.parse([], proto: .tcp))
        XCTAssertThrowsError(try PCBList.parse(Array(bytes.prefix(1000)), proto: .tcp), "cut short")
        // The first group's xinpcb_n, 8 bytes longer.
        var longer = bytes
        var offset = 24
        while offset < longer.count {
            let length = Int(longer[offset]) | Int(longer[offset + 1]) << 8
            if longer[offset + 4] == 0x10 { longer[offset] = UInt8(length + 8); break }
            offset += (length + 7) & ~7
        }
        XCTAssertThrowsError(try PCBList.parse(longer, proto: .tcp)) { XCTAssertTrue("\($0)".contains("xinpcb_n")) }
        XCTAssertEqual(try PCBList.parse(bytes, proto: .tcp).count, 49, "the fixture itself is fine")
    }

    /// On this Mac's kernel: a socket given IP_BOUND_IF or IPV6_BOUND_IF reads pinned, one without doesn't. Unbound UDP
    /// sockets, so nothing listens.
    func testThePinnedBitOnThisMacsKernel() throws {
        let me = getpid()
        guard let before = try? PCBList.system(.udp) else { throw XCTSkip("pcblist_n can't be read here") }
        let mine = Set(before.filter { $0.value.pid == me }.keys)
        let plain = socket(AF_INET, SOCK_DGRAM, 0)
        let pinned4 = socket(AF_INET, SOCK_DGRAM, 0)
        let pinned6 = socket(AF_INET6, SOCK_DGRAM, 0)
        defer { [plain, pinned4, pinned6].forEach { close($0) } }
        guard plain >= 0, pinned4 >= 0, pinned6 >= 0 else { throw XCTSkip("no sockets here") }
        var lo0 = Int32(if_nametoindex("lo0"))
        XCTAssertEqual(setsockopt(pinned4, IPPROTO_IP, SocketOptions.ipBoundIF, &lo0, socklen_t(4)), 0)
        XCTAssertEqual(setsockopt(pinned6, IPPROTO_IPV6, 125 /* IPV6_BOUND_IF */, &lo0, socklen_t(4)), 0)
        let after = try PCBList.system(.udp).filter { $0.value.pid == me && !mine.contains($0.key) }
        XCTAssertEqual(after.count, 3)
        XCTAssertEqual(after.values.filter(\.isPinned).count, 2)
    }

    // MARK: Addresses and names

    func testAddressesInOneSpelling() {
        XCTAssertEqual(IPText.canonical("fd00:0db8:1000:0:0:0:0:2"), "fd00:db8:1000::2")
        XCTAssertEqual(IPText.canonical("fe80::a0b0:c0ff:fed0:e0f0%en21"), "fe80::a0b0:c0ff:fed0:e0f0")
        XCTAssertEqual(IPText.canonical("192.168.2.20"), "192.168.2.20")
        XCTAssertEqual(IPText.canonical("::1"), "::1")
        XCTAssertNil(IPText.canonical("*"))
        XCTAssertNil(IPText.canonical("192.168.2"))
    }

    func testNamesAndOwners() throws {
        let table = SocketTable(
            sockets: Self.tcp, addressOwners: ["192.168.2.20": "en8", "fd00:db8:1000::2": "utun4"],
            processNames: [29364: "Sample Sync Helper", 1: "launchd.development"], ownPID: 80346)
        XCTAssertEqual(table.name(of: try find(Self.tcp, .v4, "127.0.0.1", 17223)), "Sample Sync Helper")
        XCTAssertEqual(table.name(of: try find(Self.tcp, .v4, "*", 22)), "launchd (on demand)")
        XCTAssertEqual(table.name(of: try find(Self.tcp, .dual, "*", 61120)), "rapportd", "netstat's, when libproc has none")
        XCTAssertEqual(table.owner(of: try find(Self.tcp, .v4, "192.168.2.20", 8443)), "en8")
        XCTAssertEqual(table.owner(of: try find(Self.tcp, .v6, "fe80::a0b0:c0ff:fed0:e0f0%en21", 50434)), "en21")
        XCTAssertEqual(table.owner(of: try find(Self.tcp, .v6, "fd00:db8:1000::2", 62650)), "utun4")
        let gone = ListeningSocket(proto: .tcp, family: .v6, address: "fd00:db8:3000::2", port: 50120, process: "remoted", pid: 382)
        XCTAssertNil(table.owner(of: gone), "a tunnel that's gone while remoted still listens on its address")
        XCTAssertNil(table.owner(of: try find(Self.tcp, .v4, "*", 22)))
        XCTAssertEqual(table.wildcardPorts, [22, 6161, 8770, 49152, 53443, 56666, 61118, 61120])
    }

    func testThisMacsAddressesAndNames() {
        let owners = AddressOwners.system()
        XCTAssertEqual(owners["127.0.0.1"], "lo0")
        XCTAssertEqual(owners["::1"], "lo0")
        XCTAssertFalse(owners.keys.contains { $0.hasPrefix("fe80:") }, "netstat names a link-local address's interface")
        // The interfaces with an IPv6 address, link-local included, in the same pass: lo0 has ::1 and fe80::1.
        let read = AddressOwners.read()
        XCTAssertEqual(read.owners, owners)
        XCTAssertTrue(read.ipv6Interfaces.contains("lo0"))
        XCTAssertTrue(Set(owners.filter { $0.key.contains(":") }.values).isSubset(of: read.ipv6Interfaces))
        let names = ProcessNames.system([getpid(), 1])
        XCTAssertNotNil(names[getpid()])
        XCTAssertFalse(names.values.contains { $0.contains("/") }, "never a path")
    }
}

/// The open-port check (docs/DESIGN.md 5): another process's TCP listener on the port, on every address or on the
/// binding's, keeps the binding off; the daemon's own never does.
final class OpenPortCheckTests: XCTestCase {
    typealias F = NetFixtures
    static let own: Int32 = 80346

    /// The sample reading as the daemon (pid 80346, `loophole` in netstat) sees it.
    func table(_ sockets: [ListeningSocket] = ListeningSocketsTests.tcp + ListeningSocketsTests.udp, ownPID: Int32 = own)
        -> SocketTable
    {
        SocketTable(sockets: sockets, ownPID: ownPID)
    }

    func conflict(_ t: SocketTable, _ address: String, _ port: Int) -> String? {
        t.conflict(address: F.ip(address), port: port).map { "\($0.process):\($0.pid) tcp\($0.family.rawValue) \($0.address)" }
    }

    func testItsOwnSocketsAreNeverConflicts() {
        let t = table()
        XCTAssertNil(conflict(t, "192.168.2.20", 8443), "its own home page, already open")
        XCTAssertNil(conflict(t, "192.168.2.20", 4280), "nobody's")
        // The same sockets read by another process: the daemon's listeners are someone else's to it.
        let other = table(ownPID: 4242)
        XCTAssertEqual(conflict(other, "192.168.2.20", 8443), "loophole:80346 tcp4 192.168.2.20")
        XCTAssertNil(conflict(other, "192.168.1.20", 8443), "on 192.168.2.20 only")
    }

    func testAnotherProcesssWildcardIsAConflict() {
        let t = table()
        XCTAssertEqual(conflict(t, "192.168.1.20", 22), "launchd.developm:1 tcp4 *", "Remote Login, held by launchd")
        XCTAssertEqual(conflict(t, "192.168.2.20", 22), "launchd.developm:1 tcp4 *", "on every address")
        XCTAssertEqual(conflict(t, "192.168.1.20", 61120), "rapportd:28720 tcp46 *", "a dual-stack wildcard takes IPv4")
        XCTAssertEqual(conflict(t, "192.168.1.20", 8770), "sharingd:796 tcp46 *", "pinned, but to an interface not known")
        XCTAssertEqual(conflict(t, "192.168.1.20", 6161), "sampleprobed:63672 tcp4 *")
    }

    func testAnIPv6OnlyWildcardIsNotAConflict() {
        // rapportd's *.53443 is two sockets, tcp4 and tcp6: without the tcp4 one, no IPv4 client reaches the port.
        let both = table()
        XCTAssertEqual(conflict(both, "192.168.1.20", 53443), "rapportd:28720 tcp4 *")
        let v6Only = table(both.sockets.filter { !($0.port == 53443 && $0.family == .v4) })
        XCTAssertNil(conflict(v6Only, "192.168.1.20", 53443))
        XCTAssertEqual(v6Only.wildcardPorts, both.wildcardPorts, "the raw reading still lists the port")
    }

    func testAnotherProcesssSocketOnThatAddressIsAConflict() {
        let t = table(ListeningSocketsTests.tcp + [
            ListeningSocket(proto: .tcp, family: .v4, address: "192.168.1.20", port: 4280, process: "node", pid: 4711),
            ListeningSocket(proto: .tcp, family: .dual, address: "::ffff:192.168.1.20", port: 4290, process: "node", pid: 4711),
            ListeningSocket(proto: .tcp, family: .dual, address: "::ffff:c0a8:114", port: 4300, process: "node", pid: 4711),
            ListeningSocket(proto: .tcp, family: .v6, address: "fd00:db8:3000::2", port: 4280, process: "node", pid: 4711),
        ])
        XCTAssertEqual(conflict(t, "192.168.1.20", 4280), "node:4711 tcp4 192.168.1.20")
        XCTAssertEqual(conflict(t, "192.168.1.20", 4290), "node:4711 tcp46 ::ffff:192.168.1.20", "IPv4-mapped")
        XCTAssertEqual(conflict(t, "192.168.1.20", 4300), "node:4711 tcp46 ::ffff:c0a8:114", "in any spelling")
        XCTAssertEqual(
            t.conflict(for: binding(.service("notes"), port: 4280))?.pid, 4711, "the binding's address and port")
    }

    func testAnotherAddressOnTheSamePortIsNotAConflict() {
        let t = table()
        // The services themselves, on loopback: what an exposed service always has.
        XCTAssertNil(conflict(t, "192.168.1.20", 3671), "node on 127.0.0.1 and ::1")
        XCTAssertNil(conflict(t, "192.168.1.20", 7797))
        XCTAssertNil(conflict(t, "192.168.1.20", 17223))
        // Another address of this Mac, by another process.
        let other = table(ownPID: 4242)
        XCTAssertEqual(conflict(other, "192.168.2.20", 3671), "loophole:80346 tcp4 192.168.2.20")
        XCTAssertNil(conflict(other, "192.168.1.20", 3671), "192.168.2.20 isn't 192.168.1.20")
        XCTAssertNil(conflict(t, "192.168.1.20", 50434), "remoted on a link-local IPv6 address")
    }

    func testUDPIsNotAConflict() {
        XCTAssertNil(conflict(table(), "192.168.1.20", 5353), "mDNSResponder's *.5353 is UDP")
        XCTAssertNil(conflict(table(), "192.168.1.20", 3722))
    }

    func testIPv4InIPText() {
        XCTAssertEqual(IPText.ipv4("192.168.1.20"), F.ip("192.168.1.20"))
        XCTAssertEqual(IPText.ipv4("::ffff:192.168.1.20"), F.ip("192.168.1.20"))
        XCTAssertEqual(IPText.ipv4("::ffff:c0a8:114"), F.ip("192.168.1.20"))
        XCTAssertNil(IPText.ipv4("::192.168.1.20"), "IPv4-compatible isn't IPv4-mapped")
        XCTAssertNil(IPText.ipv4("fd00:db8:1000::2"))
        XCTAssertNil(IPText.ipv4("*"))
        XCTAssertNil(IPText.ipv4("192.168.1"))
    }

    // MARK: The bounded scan

    /// netstat as a fixture, after `delay`.
    struct FixtureNetstat: CommandRunning {
        var delay: TimeInterval = 0
        var status: Int32 = 0

        func run(_ path: String, _ arguments: [String], timeout: TimeInterval) throws -> CommandOutput {
            if delay > 0 { Thread.sleep(forTimeInterval: delay) }
            let name = arguments.last == "udp" ? "netstat-anvl-udp.txt" : "netstat-anvl-tcp.txt"
            return CommandOutput(status: status, stdout: Data(NetFixtures.text(name).utf8))
        }
    }

    func testTheScanReadsNetstat() async throws {
        let t = try await SocketTable.scan(runner: FixtureNetstat())
        XCTAssertEqual(t.sockets.count, 59, "51 TCP, 8 UDP")
        XCTAssertEqual(t.ownPID, getpid())
        XCTAssertEqual(t.conflict(address: F.ip("192.168.1.20"), port: 22)?.pid, 1)
        XCTAssertEqual(t.conflict(address: F.ip("192.168.2.20"), port: 8443)?.process, "loophole", "not this process's")
    }

    func testAScanPastItsDeadlineThrows() async {
        let started = Date()
        do {
            _ = try await SocketTable.scan(timeout: 0.1, runner: FixtureNetstat(delay: 2))
            XCTFail("the scan finished")
        } catch {
            XCTAssertEqual(error as? DeadlinePassed, DeadlinePassed(what: "the socket scan", seconds: 0.1))
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 1.5, "the caller goes on at the deadline")
    }

    func testAFailedScanThrows() async {
        do {
            _ = try await SocketTable.scan(runner: FixtureNetstat(status: 1))
            XCTFail("the scan succeeded")
        } catch {
            XCTAssertEqual(error as? SocketTableFailure, SocketTableFailure("netstat exited 1"))
        }
    }
}
