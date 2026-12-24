// Whether a socket is pinned to one interface (IP_BOUND_IF / IPV6_BOUND_IF, as SLL pins its own listeners), for any
// process, without root: the kernel's protocol control blocks as `net.inet.tcp.pcblist_n` and `net.inet.udp.pcblist_n`
// hand them to netstat. netstat's own columns don't carry it: its `flags` and `flags1` are the socket layer's so_flags
// and so_flags1, while IP_BOUND_IF sets INP_BOUND_IF in the inpcb's inp_flags, which only pcblist_n exports.
//
// Checked on macOS 26.6, with smgw's listeners: all 19 of its pinned listeners read 0x4000 in inp_flags, its two
// unpinned 9171 listeners don't; a test socket given IP_BOUND_IF or IPV6_BOUND_IF reads it, one without doesn't. Which interface
// a socket is pinned to isn't exported: xinpcb_n's inp6_ifindex, and libproc's in6_ifindex, are zeroed for every
// socket, and nettop's NetworkStatistics can't be opened from here. So "pinned" is known for everyone, "pinned to en8"
// only for the daemon's own (it knows its bindings). Copied from smgw's SMGNet/PCBList.swift.
//
// The buffer (xnu bsd/netinet/in_pcb.h, netinet/tcp_var.h, sys/socketvar.h; the `_n` records are packed to 4):
//
//   xinpgen (24 bytes) ─► per socket, records in any order, each `u32 len, u32 kind`, each rounded up to 8 bytes:
//                           xsocket_n (kind 0x01, 104 bytes): so_last_pid at 68, so_gencnt (u64) at 76
//                           xsockbuf_n ×2 (0x02, 0x04), xsockstat_n (0x08)
//                           xinpcb_n (kind 0x10, 104 bytes): inp_lport (network order) at 18, inp_flags at 36
//                           xtcpcb_n (0x20, TCP only)
//                       ─► xinpgen again (a record of 24 bytes or less ends it)
//
// A socket's group is complete once every kind has been seen, the first of each kind counting, as netstat reads it.
// The socket's so_gencnt is netstat's `gencnt` column, which joins the two; the local port must match too, or the
// record isn't believed. Anything that doesn't fit this layout throws, and the pinned bit reads as unknown.

import Darwin
import Foundation

public enum PCBList {
    public struct Entry: Equatable, Sendable {
        public var localPort: Int
        public var pid: Int32
        public var inpFlags: UInt32

        /// INP_BOUND_IF (netinet/in_pcb.h).
        public var isPinned: Bool { inpFlags & PCBList.inpBoundIF != 0 }
    }

    /// INP_BOUND_IF: set by IP_BOUND_IF and IPV6_BOUND_IF.
    public static let inpBoundIF: UInt32 = 0x4000

    static let xinpgenSize = 24
    static let xsocketSize = 104
    static let xinpcbSize = 104
    static let kindSocket: UInt32 = 0x01
    static let kindInpcb: UInt32 = 0x10

    static func allKinds(_ proto: ListeningSocket.Proto) -> UInt32 { proto == .tcp ? 0x3f : 0x1f }

    /// Every socket's entry, by its so_gencnt. Throws if the buffer isn't laid out as above.
    public static func parse(_ bytes: [UInt8], proto: ListeningSocket.Proto) throws -> [UInt64: Entry] {
        func u32(_ o: Int) -> UInt32 { bytes.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt32.self)) } }
        func u64(_ o: Int) -> UInt64 { bytes.withUnsafeBytes { UInt64(littleEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt64.self)) } }
        func roundUp(_ n: Int) -> Int { (n + 7) & ~7 }

        guard bytes.count >= xinpgenSize, Int(u32(0)) == xinpgenSize else {
            throw SocketTableFailure("pcblist_n doesn't start with a \(xinpgenSize)-byte xinpgen")
        }
        let all = allKinds(proto)
        var entries: [UInt64: Entry] = [:]
        var offset = roundUp(xinpgenSize)
        var which: UInt32 = 0
        var socket = -1
        var inpcb = -1
        while offset + 8 <= bytes.count {
            let length = Int(u32(offset))
            let kind = u32(offset + 4)
            if length <= xinpgenSize { break }
            guard offset + length <= bytes.count else { throw SocketTableFailure("pcblist_n's record runs past the end") }
            if which & kind == 0 {
                which |= kind
                if kind == kindSocket {
                    guard length == xsocketSize else { throw SocketTableFailure("xsocket_n is \(length) bytes, not \(xsocketSize)") }
                    socket = offset
                } else if kind == kindInpcb {
                    guard length == xinpcbSize else { throw SocketTableFailure("xinpcb_n is \(length) bytes, not \(xinpcbSize)") }
                    inpcb = offset
                }
            }
            offset += roundUp(length)
            if which & all == all {
                let port = Int(bytes[inpcb + 18]) << 8 | Int(bytes[inpcb + 19])
                entries[u64(socket + 76)] = Entry(
                    localPort: port, pid: Int32(bitPattern: u32(socket + 68)), inpFlags: u32(inpcb + 36))
                which = 0
            }
        }
        return entries
    }

    /// `sockets` with `pinned` set from `entries`: for one whose record is there and agrees on the local port.
    /// Nil otherwise (it opened or closed between the two readings).
    public static func annotate(_ sockets: [ListeningSocket], with entries: [UInt64: Entry]) -> [ListeningSocket] {
        sockets.map { s in
            var s = s
            if let e = entries[s.generation], e.localPort == s.port { s.pinned = e.isPinned } else { s.pinned = nil }
            return s
        }
    }

    /// The live reading.
    public static func system(_ proto: ListeningSocket.Proto) throws -> [UInt64: Entry] {
        try parse(try read("net.inet.\(proto.rawValue).pcblist_n"), proto: proto)
    }

    static func read(_ name: String) throws -> [UInt8] {
        for _ in 0..<3 {
            var length = 0
            guard sysctlbyname(name, nil, &length, nil, 0) == 0 else {
                throw SocketTableFailure("\(name): \(String(cString: strerror(errno)))")
            }
            length += length / 8 + 4096  // sockets opened meanwhile
            var buffer = [UInt8](repeating: 0, count: length)
            if sysctlbyname(name, &buffer, &length, nil, 0) == 0 { return Array(buffer.prefix(length)) }
            guard errno == ENOMEM else { throw SocketTableFailure("\(name): \(String(cString: strerror(errno)))") }
        }
        throw SocketTableFailure("\(name) keeps growing")
    }
}
