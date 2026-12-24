// The sockets this Mac listens on, read before the daemon opens a listener and when the page asks (docs/DESIGN.md 5):
// every TCP socket in LISTEN and every UDP socket bound to a local port with no peer, IPv4, IPv6 and dual-stack.
// Adapted from smgw's SMGNet/ListeningSockets.swift: the scan and the table as they were, plus the open-port check
// itself, with the daemon's own sockets known by pid, and a scan with a deadline. There's no regular scan.
//
// Two jobs, one reading:
//   - the open-port check: a listener isn't opened on a port that another process listens on at every address, or at
//     the listener's own address. The same address would fail the bind anyway (EADDRINUSE); the check says whose it
//     is. A wildcard listener is the one that needs it: macOS lets a socket with SO_REUSEADDR bind a specific address
//     under it, so the listener would quietly shadow the app on that one address while the app stays open in the
//     clear on all the others. `wildcardPorts` is the raw reading of that, a TCP LISTEN line at `*.<port>`.
//   - the page's sockets view, which places every socket once, by where it's bound.
//
// Sources, none of which needs root:
//   - `/usr/sbin/netstat -anvl -p tcp` and `-p udp`: every user's sockets with `process:pid` (-v), full IPv6 addresses
//     (-l; a link-local one carries its interface, `fe80::…%en21`). The process name is cut to 16 characters
//     ("launchd.developm") and may hold spaces ("Example Sync Ser"). TCP is required (the check fails closed without
//     it); UDP is best effort.
//   - `net.inet.tcp.pcblist_n` / `net.inet.udp.pcblist_n` (PCBList.swift): whether a socket is pinned to an
//     interface (IP_BOUND_IF), joined to netstat's line by the socket's generation count. Which interface it's pinned
//     to isn't readable for anyone's socket; the daemon knows its own.
//   - getifaddrs: which interface each local address is on, IPv6 included, and which interfaces have an IPv6 address
//     at all (link-local counts: a socket on every IPv6 address is reachable there from the same link).
//   - libproc: the full process name (`proc_pidpath`'s last component, else `proc_name`), never the path.

import Darwin
import Foundation
import SLLCore

public struct ListeningSocket: Hashable, Sendable {
    public enum Proto: String, Sendable, Comparable {
        case tcp, udp
        public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
    }

    /// netstat's suffix: tcp4, tcp6, tcp46 (a dual-stack IPv6 socket that takes IPv4 too).
    public enum Family: String, Sendable, Comparable {
        case v4 = "4", v6 = "6", dual = "46"
        public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
        public var takesIPv4: Bool { self != .v6 }
    }

    public var proto: Proto
    public var family: Family
    /// The local address as netstat prints it, without the port: `*`, `192.168.2.20`, `::1`, `fe80::…%en21`.
    public var address: String
    public var port: Int
    /// netstat's name for the process, at most 16 characters: `SocketTable.name(of:)` has the full one.
    public var process: String
    public var pid: Int32
    /// netstat's `gencnt`, the socket's so_gencnt: what joins it to its pcblist_n record. 0 for one made up.
    public var generation: UInt64
    /// Pinned to an interface (IP_BOUND_IF or IPV6_BOUND_IF), from pcblist_n; nil when that couldn't be read.
    public var pinned: Bool?
    /// The interface it's pinned to, when a source names it. None does for another process's socket (pcblist_n
    /// and libproc zero inp6_ifindex), so this is nil from a reading; the daemon knows its own from its bindings.
    public var pinnedInterface: String?

    public init(
        proto: Proto, family: Family, address: String, port: Int, process: String, pid: Int32, generation: UInt64 = 0,
        pinned: Bool? = nil, pinnedInterface: String? = nil
    ) {
        self.proto = proto
        self.family = family
        self.address = address
        self.port = port
        self.process = process
        self.pid = pid
        self.generation = generation
        self.pinned = pinned
        self.pinnedInterface = pinnedInterface
    }

    /// Bound to every address (`*`): 0.0.0.0, `::`, or both.
    public var isWildcard: Bool { address == "*" }
    /// The address without its `%<interface>`.
    public var host: String { address.split(separator: "%", maxSplits: 1).first.map(String.init) ?? address }
    /// The interface a scoped address names: `en21` in `fe80::…%en21`.
    public var scope: String? {
        let parts = address.split(separator: "%", maxSplits: 1)
        return parts.count == 2 ? String(parts[1]) : nil
    }
    public var isLoopback: Bool {
        let h = host
        return h.hasPrefix("127.") || h == "::1" || h.hasPrefix("::ffff:127.")
    }
}

public struct SocketTableFailure: Error, Equatable, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}

/// One reading of the listening sockets.
public struct SocketTable: Equatable, Sendable {
    public var sockets: [ListeningSocket]
    /// The ports some process listens on at every address (a TCP LISTEN line at `*.<port>`, any family, any pid).
    public var wildcardPorts: Set<Int>
    /// Which interface each local address is on (getifaddrs), by `IPText.canonical` text: `fd00:db8:1000::2` → utun4.
    public var addressOwners: [String: String]
    /// The interfaces with an IPv6 address, link-local included (getifaddrs): where a socket on every IPv6 address
    /// can be reached.
    public var ipv6Interfaces: Set<String>
    /// Full process names by pid, where libproc gives one.
    public var processNames: [Int32: String]
    /// The reading process: the daemon's own sockets.
    public var ownPID: Int32
    /// Whether pcblist_n's pinned bit could be read. When it couldn't, every socket's `pinned` is nil.
    public var pinnedReadable: Bool
    /// What couldn't be read without spoiling the reading (UDP, the pinned bit).
    public var problems: [String]

    public init(
        sockets: [ListeningSocket], wildcardPorts: Set<Int>? = nil, addressOwners: [String: String] = [:],
        ipv6Interfaces: Set<String> = [], processNames: [Int32: String] = [:], ownPID: Int32 = getpid(),
        pinnedReadable: Bool = false, problems: [String] = []
    ) {
        self.sockets = sockets
        self.wildcardPorts = wildcardPorts
            ?? Set(sockets.filter { $0.proto == .tcp && $0.isWildcard }.map(\.port))
        self.addressOwners = addressOwners
        self.ipv6Interfaces = ipv6Interfaces
        self.processNames = processNames
        self.ownPID = ownPID
        self.pinnedReadable = pinnedReadable
        self.problems = problems
    }

    /// The process as a person reads it: pid 1 is launchd holding the socket for a service it starts on demand
    /// (sshd for Remote Login on 22); else the full name, or netstat's cut one.
    public func name(of socket: ListeningSocket) -> String {
        if socket.pid == 1 { return "launchd (on demand)" }
        return processNames[socket.pid] ?? socket.process
    }

    /// The interface `socket`'s address is on: the scope it names, else getifaddrs'. Nil for a wildcard, or an address
    /// no interface has now (a CoreDevice tunnel that's gone while its listener stays).
    public func owner(of socket: ListeningSocket) -> String? {
        if socket.isWildcard { return nil }
        if let scope = socket.scope { return scope }
        return IPText.canonical(socket.host).flatMap { addressOwners[$0] }
    }

    /// The live reading. Throws if netstat's TCP table can't be read: the daemon then opens nothing new.
    public static func system(runner: some CommandRunning = SystemCommandRunner()) throws -> SocketTable {
        let tcpOut = try runner.run(NetstatSockets.path, NetstatSockets.arguments(.tcp), timeout: 5)
        guard tcpOut.status == 0 else { throw SocketTableFailure("netstat exited \(tcpOut.status)") }
        let tcp = try NetstatSockets.parse(tcpOut.text, proto: .tcp)
        var problems: [String] = []
        var udp: [ListeningSocket] = []
        do {
            let out = try runner.run(NetstatSockets.path, NetstatSockets.arguments(.udp), timeout: 5)
            guard out.status == 0 else { throw SocketTableFailure("netstat exited \(out.status)") }
            udp = try NetstatSockets.parse(out.text, proto: .udp).sockets
        } catch {
            problems.append("UDP sockets can't be read: \(error)")
        }
        var sockets = tcp.sockets
        var annotatedUDP = udp
        var pinnedReadable = true
        do {
            sockets = PCBList.annotate(sockets, with: try PCBList.system(.tcp))
            annotatedUDP = PCBList.annotate(udp, with: try PCBList.system(.udp))
        } catch {
            pinnedReadable = false
            sockets = tcp.sockets
            annotatedUDP = udp
            problems.append("which sockets are pinned to an interface can't be read: \(error)")
        }
        sockets += annotatedUDP
        let addresses = AddressOwners.read()
        return SocketTable(
            sockets: sockets, wildcardPorts: tcp.wildcardPorts, addressOwners: addresses.owners,
            ipv6Interfaces: addresses.ipv6Interfaces, processNames: ProcessNames.system(Set(sockets.map(\.pid))),
            ownPID: getpid(), pinnedReadable: pinnedReadable, problems: problems)
    }
}

// MARK: The open-port check

extension SocketTable {
    /// The socket that keeps a listener off `address:port` (docs/DESIGN.md 5), or nil: another process's TCP socket
    /// in LISTEN on that port, taking IPv4 (tcp4 or tcp46), bound to every address or to this one (on a tcp46 socket,
    /// as `::ffff:a.b.c.d`). The daemon's own sockets (`ownPID`) never conflict; neither does an IPv6-only wildcard,
    /// which no IPv4 client reaches, nor a socket on another address, the service's own on 127.0.0.1 among them.
    public func conflict(address: IPv4Address, port: Int) -> ListeningSocket? {
        sockets.first { s in
            s.proto == .tcp && s.port == port && s.pid != ownPID && s.family.takesIPv4
                && (s.isWildcard || IPText.ipv4(s.host) == address)
        }
    }

    /// `conflict(address:port:)` for a binding.
    public func conflict(for binding: Binding) -> ListeningSocket? {
        conflict(address: binding.address, port: binding.port)
    }

    /// The scan the daemon runs before opening listeners: `system()` on a thread of its own, never GCD's shared pool,
    /// with a deadline. Throws `DeadlinePassed` when that passes first (the reading then finishes unobserved), or
    /// what `system()` throws; either way the daemon opens nothing new and retries in 30 s.
    public static func scan(
        timeout: TimeInterval = 10, runner: some CommandRunning = SystemCommandRunner()
    ) async throws -> SocketTable {
        try await DedicatedThread.run("the socket scan", timeout: timeout) { try system(runner: runner) }
    }
}

// MARK: netstat

public enum NetstatSockets {
    public static let path = "/usr/sbin/netstat"

    public static func arguments(_ proto: ListeningSocket.Proto) -> [String] { ["-anvl", "-p", proto.rawValue] }

    /// The sockets in netstat's table for `proto`: TCP in LISTEN, UDP bound to a port with no peer (`*.*`), each once
    /// (netstat may print one twice). For TCP, also the wildcard ports, read line by line as they always were,
    /// so a line the richer parse can't take still counts. Throws if the header (with -v's process column) is missing:
    /// that isn't the table asked for.
    public static func parse(_ text: String, proto: ListeningSocket.Proto) throws
        -> (sockets: [ListeningSocket], wildcardPorts: Set<Int>)
    {
        let lines = text.split(separator: "\n")
        guard let header = lines.first(where: { $0.hasPrefix("Proto") }) else {
            throw SocketTableFailure("netstat's table has no header")
        }
        guard header.contains("process:pid") else { throw SocketTableFailure("netstat's table has no process column") }
        var sockets: [ListeningSocket] = []
        var wildcards = Set<Int>()
        var seen = Set<UInt64>()
        // Before the process: proto, Recv-Q, Send-Q, local, foreign, (TCP's state), rxbytes, txbytes, rhiwat, shiwat.
        // After it: state, options, gencnt, flags, flags1, usecnt, rtncnt, fltrs.
        let lead = proto == .tcp ? 10 : 9
        let trail = 8
        for line in lines {
            let f = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard let first = f.first, first.hasPrefix(proto.rawValue),
                let family = ListeningSocket.Family(rawValue: String(first.dropFirst(3)))
            else { continue }
            if proto == .tcp, f.count >= 6, f[5] == "LISTEN", f[3].hasPrefix("*."), let port = Int(f[3].dropFirst(2)),
                (1...65535).contains(port)
            {
                wildcards.insert(port)
            }
            guard f.count >= lead + 1 + trail else { continue }
            if proto == .tcp {
                guard f[5] == "LISTEN" else { continue }
            } else {
                guard f[4] == "*.*" else { continue }
            }
            guard let (address, port) = local(f[3]) else { continue }
            let tail = f.suffix(trail)
            guard let generation = UInt64(tail[tail.startIndex + 2], radix: 16) else { continue }
            let who = f[lead..<(f.count - trail)].joined(separator: " ")
            guard let colon = who.lastIndex(of: ":"), let pid = Int32(who[who.index(after: colon)...]) else { continue }
            guard seen.insert(generation).inserted else { continue }
            sockets.append(ListeningSocket(
                proto: proto, family: family, address: address, port: port,
                process: who[..<colon].trimmingCharacters(in: .whitespaces), pid: pid, generation: generation))
        }
        return (sockets, wildcards)
    }

    /// `192.168.2.20.7797` → ("192.168.2.20", 7797); `*.22` → ("*", 22); `fe80::1%en21.50434` → ("fe80::1%en21",
    /// 50434). Nil for `*.*` (bound to no port) or anything else.
    static func local<S: StringProtocol>(_ text: S) -> (String, Int)? {
        guard let dot = text.lastIndex(of: "."), let port = Int(text[text.index(after: dot)...]),
            (1...65535).contains(port)
        else { return nil }
        let address = String(text[..<dot])
        return address.isEmpty ? nil : (address, port)
    }
}

// MARK: Addresses and names

public enum IPText {
    /// An address in one spelling, so netstat's and getifaddrs' compare: inet_pton then inet_ntop. Nil if it isn't
    /// an IPv4 or IPv6 address. A scope (`%en21`) is dropped.
    public static func canonical(_ text: String) -> String? {
        let host = text.split(separator: "%", maxSplits: 1).first.map(String.init) ?? text
        if host.contains(":") {
            var a = in6_addr()
            guard inet_pton(AF_INET6, host, &a) == 1 else { return nil }
            return ntop(AF_INET6, &a, Int(INET6_ADDRSTRLEN))
        }
        var a = in_addr()
        guard inet_pton(AF_INET, host, &a) == 1 else { return nil }
        return ntop(AF_INET, &a, Int(INET_ADDRSTRLEN))
    }

    /// The IPv4 address `text` names: `192.168.1.20`, or the same as an IPv4-mapped IPv6 address in any spelling
    /// (`::ffff:192.168.1.20`, `::ffff:c0a8:114`). Nil for anything else, `*` included.
    public static func ipv4(_ text: String) -> IPv4Address? {
        if !text.contains(":") { return try? IPv4Address(text) }
        var a = in6_addr()
        guard inet_pton(AF_INET6, text, &a) == 1 else { return nil }
        let b = withUnsafeBytes(of: &a) { Array($0) }
        guard b[0..<10].allSatisfy({ $0 == 0 }), b[10] == 0xff, b[11] == 0xff else { return nil }
        return IPv4Address(b[12], b[13], b[14], b[15])
    }

    static func ntop(_ family: Int32, _ address: UnsafeRawPointer, _ size: Int) -> String? {
        var buffer = [CChar](repeating: 0, count: size)
        guard inet_ntop(family, address, &buffer, socklen_t(size)) != nil else { return nil }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

public enum AddressOwners {
    /// Every IPv4 and IPv6 address getifaddrs lists, with its interface; link-local IPv6 left out, since netstat names
    /// its interface itself. The first interface wins an address two share.
    public static func system() -> [String: String] { read().owners }

    /// `system()`'s owners, and every interface with an IPv6 address, link-local included: one getifaddrs pass.
    public static func read() -> (owners: [String: String], ipv6Interfaces: Set<String>) {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return ([:], []) }
        defer { freeifaddrs(head) }
        var owners: [String: String] = [:]
        var ipv6 = Set<String>()
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let p = cursor {
            defer { cursor = p.pointee.ifa_next }
            guard let cName = p.pointee.ifa_name, let sa = p.pointee.ifa_addr else { continue }
            let name = String(cString: cName)
            var text: String?
            switch Int32(sa.pointee.sa_family) {
            case AF_INET where Int(sa.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size:
                var a = UnsafeRawPointer(sa).loadUnaligned(as: sockaddr_in.self).sin_addr
                text = IPText.ntop(AF_INET, &a, Int(INET_ADDRSTRLEN))
            case AF_INET6 where Int(sa.pointee.sa_len) >= MemoryLayout<sockaddr_in6>.size:
                var a = UnsafeRawPointer(sa).loadUnaligned(as: sockaddr_in6.self).sin6_addr
                ipv6.insert(name)
                let isLinkLocal = withUnsafeBytes(of: &a) { $0[0] == 0xfe && $0[1] & 0xc0 == 0x80 }
                if !isLinkLocal { text = IPText.ntop(AF_INET6, &a, Int(INET6_ADDRSTRLEN)) }
            default:
                break
            }
            if let text, owners[text] == nil { owners[text] = name }
        }
        return (owners, ipv6)
    }
}

public enum ProcessNames {
    /// Each pid's executable name, where libproc gives one: the last component of `proc_pidpath` (what the kernel
    /// exec'd), else `proc_name` (an executable replaced since keeps its name there). Never a path.
    public static func system(_ pids: Set<Int32>) -> [Int32: String] {
        var names: [Int32: String] = [:]
        for pid in pids where pid > 0 {
            if let name = name(pid) { names[pid] = name }
        }
        return names
    }

    static func name(_ pid: Int32) -> String? {
        var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        if proc_pidpath(pid, &path, UInt32(path.count)) > 0 {
            let text = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if let last = text.split(separator: "/").last, !last.isEmpty { return String(last) }
        }
        var name = [CChar](repeating: 0, count: 2 * Int(MAXCOMLEN) + 1)
        if proc_name(pid, &name, UInt32(name.count)) > 0 {
            let text = String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if !text.isEmpty { return text }
        }
        return nil
    }
}
