// The socket options of every listener and every accepted connection (docs/DESIGN.md 5), as data: NIO sets them from
// this table, `loophole selftest --sockets` can check them on real sockets, and the tests check the numbers against
// the SDK's headers and the kernel. Copied from smgw's SMGNet/SocketOptions.swift.

import Darwin
import Foundation

public struct SocketOptionSetting: Equatable, Sendable, CustomStringConvertible {
    public let level: Int32
    public let name: Int32
    public let value: Int32
    /// The header's name, for logs and errors.
    public let label: String

    public init(level: Int32, name: Int32, value: Int32, label: String) {
        self.level = level
        self.name = name
        self.value = value
        self.label = label
    }

    public var description: String { "\(label)=\(value)" }
}

public enum SocketOptions {
    /// `netinet/in.h`: pins a socket to one interface, so the weak-host model can't deliver en8's packets to an
    /// en0 listener.
    public static let ipBoundIF: Int32 = 25
    /// `netinet/tcp.h`: idle seconds before the first keepalive probe.
    public static let tcpKeepAlive: Int32 = 0x10
    public static let tcpKeepIntvl: Int32 = 0x101
    public static let tcpKeepCnt: Int32 = 0x102
    /// `netinet/tcp.h`: seconds of unacknowledged retransmission before the connection drops.
    public static let tcpRxtConnDropTime: Int32 = 0x80

    /// The listening socket's, set before the bind. Nil if the index can't be passed to `IP_BOUND_IF`.
    public static func server(interfaceIndex: UInt32) -> [SocketOptionSetting]? {
        guard interfaceIndex > 0, let index = Int32(exactly: interfaceIndex) else { return nil }
        return [
            SocketOptionSetting(level: SOL_SOCKET, name: SO_REUSEADDR, value: 1, label: "SO_REUSEADDR"),
            SocketOptionSetting(level: IPPROTO_IP, name: ipBoundIF, value: index, label: "IP_BOUND_IF"),
        ]
    }

    /// Every accepted connection's: a device that walks away mid-stream frees its connection in about a minute.
    public static let child: [SocketOptionSetting] = [
        SocketOptionSetting(level: SOL_SOCKET, name: SO_KEEPALIVE, value: 1, label: "SO_KEEPALIVE"),
        SocketOptionSetting(level: IPPROTO_TCP, name: tcpKeepAlive, value: 30, label: "TCP_KEEPALIVE"),
        SocketOptionSetting(level: IPPROTO_TCP, name: tcpKeepIntvl, value: 10, label: "TCP_KEEPINTVL"),
        SocketOptionSetting(level: IPPROTO_TCP, name: tcpKeepCnt, value: 3, label: "TCP_KEEPCNT"),
        SocketOptionSetting(level: IPPROTO_TCP, name: tcpRxtConnDropTime, value: 60, label: "TCP_RXT_CONNDROPTIME"),
        SocketOptionSetting(level: IPPROTO_TCP, name: TCP_NODELAY, value: 1, label: "TCP_NODELAY"),
    ]

    /// Sets the options on a raw socket, for `loophole selftest --sockets` and the tests. Throws on the first failure.
    public static func apply(_ options: [SocketOptionSetting], to fd: Int32) throws {
        for o in options {
            var v = o.value
            guard setsockopt(fd, o.level, o.name, &v, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
                throw SocketOptionError(option: o, errno: errno)
            }
        }
    }

    /// Reads an option back from a raw socket.
    public static func read(_ o: SocketOptionSetting, from fd: Int32) throws -> Int32 {
        var v: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, o.level, o.name, &v, &size) == 0 else { throw SocketOptionError(option: o, errno: errno) }
        return v
    }
}

public struct SocketOptionError: Error, Equatable, CustomStringConvertible {
    public let option: SocketOptionSetting
    public let errno: Int32

    public var description: String { "\(option.label) failed: \(String(cString: strerror(errno)))" }
}
