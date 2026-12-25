// Who is on the other end of a 9171 connection (docs/DESIGN.md 1, 8): the process holding the other end of the
// loopback TCP socket. Every request but the page's static files must come from a process of this user, reads
// included: one the lookup can't find, or finds running as another user, gets 403 `unidentified-peer`. Copied from
// smgw's SMGLocalAPI/PeerLookup.swift (37d8c24), with the user checked explicitly: libproc already shows this daemon
// only this user's processes' sockets, and the found process's uid must also be this user's.
//
// The lookup of each request starts at its head, on a thread of its own (PeerLookup), while the client is surely
// still connected, and is read once its body has arrived; it answers within 5 s whatever happens.
//
// In process, through libproc: every process this user may inspect, each TCP socket whose local end is the peer's
// address and port and whose remote end is 9171. Its executable comes from `proc_pidpath` (what the kernel exec'd,
// not a name the process gave itself), its command from `proc_name`, its uid from `PROC_PIDTBSDINFO`.

import Darwin
import Foundation
import NIOConcurrencyHelpers
import NIOCore
import SLLCore

/// The process on the other end of a 9171 connection, as the lookup found it.
public struct PeerIdentity: Equatable, Sendable {
    /// The command name, as libproc gives it: at most 16 characters on macOS (MAXCOMLEN).
    public var command: String?
    /// The executable's path, from `proc_pidpath`, when it could be read.
    public var executablePath: String?
    /// Its effective uid, when it could be read.
    public var uid: uid_t?
    public var pid: pid_t?
    /// Why the lookup found nobody, when that's known: "the lookup didn't finish within 5 s".
    public var unresolved: String?

    public init(
        command: String?, executablePath: String? = nil, uid: uid_t? = nil, pid: pid_t? = nil, unresolved: String? = nil
    ) {
        self.command = command
        self.executablePath = executablePath
        self.uid = uid
        self.pid = pid
        self.unresolved = unresolved
    }

    /// A process of `user`: found, named, and running as that uid. Anything else (another user's process, one gone by
    /// the time it was looked up, a lookup that timed out) isn't.
    public func isProcess(of user: uid_t) -> Bool {
        guard uid == user else { return false }
        return !(executablePath ?? "").isEmpty || !(command ?? "").isEmpty
    }

    /// How the log names it: its executable's path, else its command name, else "an unidentified process".
    public var name: String {
        if let p = executablePath, !p.isEmpty { return p }
        if let c = command, !c.isEmpty { return c }
        return "an unidentified process" + (unresolved.map { " (\($0))" } ?? "")
    }
}

public protocol LoopbackPeerResolver: Sendable {
    /// The process holding the other end of a loopback connection this process accepted: `remote` is the peer's
    /// address and port, `local` this listener's.
    func peer(remote: SocketAddress?, local: SocketAddress?) -> PeerIdentity
}

public struct LibprocPeerResolver: LoopbackPeerResolver {
    /// A second scan, this long after a first that found nobody: a process list read while another process forked or
    /// exited can miss one.
    static let rescanAfter: useconds_t = 20_000

    public init() {}

    public func peer(remote: SocketAddress?, local: SocketAddress?) -> PeerIdentity {
        let unknown = PeerIdentity(command: nil)
        guard let remote, let local, let peerPort = remote.port, let ourPort = local.port,
            let peerAddress = Self.loopbackBytes(remote)
        else { return unknown }
        for attempt in 0..<2 {
            if attempt > 0 { usleep(Self.rescanAfter) }
            if let found = Self.scan(peerAddress: peerAddress, peerPort: peerPort, ourPort: ourPort) { return found }
        }
        return unknown
    }

    /// Every process this user may inspect, but this one: the first holder of the socket that can be named.
    static func scan(peerAddress: [UInt8], peerPort: Int, ourPort: Int) -> PeerIdentity? {
        let me = getpid()
        var holders: [pid_t] = []
        for pid in allPIDs() where pid > 0 && pid != me {
            if holdsSocket(pid, localAddress: peerAddress, localPort: peerPort, remotePort: ourPort) { holders.append(pid) }
        }
        // A socket shared by several processes (inherited across fork): the first that can be named.
        return holders.map(identity).first { !($0.executablePath ?? "").isEmpty || !($0.command ?? "").isEmpty }
    }

    /// The peer address's bytes, if it's loopback: 4 for 127/8, 16 for ::1 (IPv4-mapped loopback counts as IPv4).
    public static func loopbackBytes(_ a: SocketAddress) -> [UInt8]? {
        switch a {
        case .v4(let v4):
            let b = withUnsafeBytes(of: v4.address.sin_addr) { Array($0) }
            return b.first == 127 ? b : nil
        case .v6(let v6):
            let b = withUnsafeBytes(of: v6.address.sin6_addr) { Array($0) }
            if b == [UInt8](repeating: 0, count: 15) + [1] { return b }
            if b[0..<10].allSatisfy({ $0 == 0 }), b[10] == 0xff, b[11] == 0xff, b[12] == 127 { return Array(b[12...]) }
            return nil
        default:
            return nil
        }
    }

    static func allPIDs() -> [pid_t] {
        // The count can grow between the two calls: a full buffer is read again, larger.
        var room = Int(max(0, proc_listallpids(nil, 0))) + 64
        for _ in 0..<4 {
            var pids = [pid_t](repeating: 0, count: room)
            let got = pids.withUnsafeMutableBytes { proc_listallpids($0.baseAddress, Int32($0.count)) }
            guard got > 0 else { return [] }
            if Int(got) < room { return Array(pids.prefix(Int(got))) }
            room *= 2
        }
        return []
    }

    /// A process's descriptors. Its table can grow between the size and the list: a full list is read again, larger,
    /// so the socket can't fall off its end.
    static func descriptors(_ pid: pid_t) -> [proc_fdinfo] {
        let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard size > 0 else { return [] }
        let stride = MemoryLayout<proc_fdinfo>.stride
        var room = Int(size) / stride + 32
        for _ in 0..<4 {
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: room)
            let bytes = fds.withUnsafeMutableBytes { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count)) }
            guard bytes > 0 else { return [] }
            let n = Int(bytes) / stride
            if n < room { return Array(fds.prefix(n)) }
            room *= 2
        }
        return []
    }

    static func holdsSocket(_ pid: pid_t, localAddress: [UInt8], localPort: Int, remotePort: Int) -> Bool {
        for fd in descriptors(pid) where fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
            var info = socket_fdinfo()
            let n = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &info, Int32(MemoryLayout<socket_fdinfo>.size))
            guard n == Int32(MemoryLayout<socket_fdinfo>.size), info.psi.soi_kind == Int32(SOCKINFO_TCP) else { continue }
            if matches(info.psi.soi_proto.pri_tcp.tcpsi_ini, localAddress: localAddress, localPort: localPort, remotePort: remotePort) {
                return true
            }
        }
        return false
    }

    /// Whether a TCP socket's ends are the peer's: its local end the peer's address and port, its remote end our port.
    /// Over IPv4, over ::1, and over an IPv4-mapped address; a socket that says it's both (a dual-stack one) is
    /// compared both ways.
    static func matches(_ ini: in_sockinfo, localAddress: [UInt8], localPort: Int, remotePort: Int) -> Bool {
        guard port(ini.insi_lport) == localPort, port(ini.insi_fport) == remotePort else { return false }
        var candidates: [[UInt8]] = []
        if ini.insi_vflag & UInt8(INI_IPV4) != 0 {
            candidates.append(withUnsafeBytes(of: ini.insi_laddr.ina_46.i46a_addr4) { Array($0) })
        }
        if ini.insi_vflag & UInt8(INI_IPV6) != 0 {
            let b = withUnsafeBytes(of: ini.insi_laddr.ina_6) { Array($0) }
            let mapped = b[0..<10].allSatisfy { $0 == 0 } && b[10] == 0xff && b[11] == 0xff
            candidates.append(mapped ? Array(b[12...]) : b)
        }
        return candidates.contains(localAddress)
    }

    /// libproc keeps ports in network byte order in an int.
    static func port(_ raw: Int32) -> Int { Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: raw))) }

    static func identity(_ pid: pid_t) -> PeerIdentity {
        var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let pathLength = proc_pidpath(pid, &path, UInt32(path.count))
        var name = [CChar](repeating: 0, count: 2 * Int(MAXCOMLEN) + 1)
        let nameLength = proc_name(pid, &name, UInt32(name.count))
        func text(_ chars: [CChar], _ n: Int32) -> String? {
            guard n > 0 else { return nil }
            return String(decoding: chars.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let uid: uid_t? = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size ? info.pbi_uid : nil
        return PeerIdentity(command: text(name, nameLength), executablePath: text(path, pathLength), uid: uid, pid: pid)
    }
}

/// A request's peer, looked up once, on a thread of its own: started at the request's head, while the client is
/// surely connected, and read when its body has arrived. Answers within `deadline` whatever the lookup does: past it,
/// an unidentified peer that says why.
public final class PeerLookup: Sendable {
    public static let deadline: TimeInterval = 5

    let resolver: any LoopbackPeerResolver
    let remote: SocketAddress?
    let local: SocketAddress?
    let deadline: TimeInterval
    private let result = Eventual<PeerIdentity>()
    private let started = NIOLockedValueBox(false)

    public init(
        resolver: any LoopbackPeerResolver, remote: SocketAddress?, local: SocketAddress?,
        deadline: TimeInterval = PeerLookup.deadline
    ) {
        self.resolver = resolver
        self.remote = remote
        self.local = local
        self.deadline = deadline
    }

    /// Starts the lookup, once.
    public func start() {
        let first = started.withLockedValue { s -> Bool in
            defer { s = true }
            return !s
        }
        guard first else { return }
        let (resolver, remote, local, result, deadline) = (self.resolver, self.remote, self.local, self.result, self.deadline)
        DedicatedThread.start("the peer lookup") { _ = result.set(resolver.peer(remote: remote, local: local)) }
        DedicatedThread.after(deadline) {
            _ = result.set(PeerIdentity(command: nil, unresolved: "the lookup didn't finish within \(Int(deadline.rounded(.up))) s"))
        }
    }

    public func value() async -> PeerIdentity {
        start()
        return await result.value()
    }
}
