// `sll-spike bind443`: what macOS lets a process that isn't root do with port 443, with raw sockets so every errno
// shows. Nothing is served; every socket closes before it returns.
//
// Without root, a port below 1024 can be bound only on 0.0.0.0, not on one address (as the platform's engineers
// answered on its developer forums, thread 674179). The design needs one 443 listener per interface, each pinned
// with IP_BOUND_IF, so two at once on 0.0.0.0:443: this checks which socket options allow that, and that the kernel
// hands each interface's connections to its own listener.

import Darwin
import Foundation

public enum BindProbe {
    public struct Line {
        public var step: String
        public var result: String
    }

    static func errnoName(_ e: Int32) -> String {
        let names: [Int32: String] = [EACCES: "EACCES", EADDRINUSE: "EADDRINUSE", EADDRNOTAVAIL: "EADDRNOTAVAIL", EPERM: "EPERM",
                                      EINVAL: "EINVAL", ECONNREFUSED: "ECONNREFUSED", ETIMEDOUT: "ETIMEDOUT"]
        return "\(names[e] ?? "errno \(e)") (\(String(cString: strerror(e))))"
    }

    struct Socket {
        var fd: Int32
        var label: String
    }

    struct Errno: Error {
        let code: Int32
        init(_ code: Int32) { self.code = code }
    }

    /// A TCP socket bound to `address` (nil: 0.0.0.0) port `port`, listening. Returns the socket, or the errno.
    static func listen(
        address: IPv4Address?, port: UInt16, pin: UInt32?, reuseAddr: Bool, reusePort: Bool
    ) -> Result<Int32, Errno> {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return .failure(Errno(errno)) }
        var one: Int32 = 1
        if reuseAddr, setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, 4) != 0 { let e = errno; close(fd); return .failure(Errno(e)) }
        if reusePort, setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, 4) != 0 { let e = errno; close(fd); return .failure(Errno(e)) }
        if let pin {
            var index = Int32(pin)
            if setsockopt(fd, IPPROTO_IP, ipBoundIF, &index, 4) != 0 { let e = errno; close(fd); return .failure(Errno(e)) }
        }
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = port.bigEndian
        sin.sin_addr.s_addr = (address?.value ?? 0).bigEndian
        let bound = withUnsafePointer(to: &sin) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        guard bound == 0 else { let e = errno; close(fd); return .failure(Errno(e)) }
        guard Darwin.listen(fd, 16) == 0 else { let e = errno; close(fd); return .failure(Errno(e)) }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        return .success(fd)
    }

    static func pinRead(_ fd: Int32) -> Int32 {
        var v: Int32 = -1
        var size = socklen_t(4)
        return getsockopt(fd, IPPROTO_IP, ipBoundIF, &v, &size) == 0 ? v : -1
    }

    /// Connects from this Mac to `address:port` and says which of `listeners` took the connection, if any.
    static func whoAccepts(_ address: IPv4Address, port: UInt16, listeners: [Socket]) -> String {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return "no socket" }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = port.bigEndian
        sin.sin_addr.s_addr = address.value.bigEndian
        let rc = withUnsafePointer(to: &sin) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        if rc != 0, errno != EINPROGRESS { return "connect failed: \(errnoName(errno))" }
        var fds = listeners.map { pollfd(fd: $0.fd, events: Int16(POLLIN), revents: 0) }
        _ = poll(&fds, nfds_t(fds.count), 1500)
        var took: [String] = []
        for (i, p) in fds.enumerated() where p.revents & Int16(POLLIN) != 0 {
            let child = accept(listeners[i].fd, nil, nil)
            if child >= 0 {
                took.append(listeners[i].label)
                close(child)
            }
        }
        if !took.isEmpty { return "taken by " + took.joined(separator: " and ") }
        var error: Int32 = 0
        var size = socklen_t(4)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size)
        return error == 0 ? "no listener took it within 1.5 s" : "no listener took it: \(errnoName(error))"
    }

    /// Runs the matrix on the first two interfaces (or one, with the steps that need two left out).
    public static func run(_ interfaces: [MacInterface], port: UInt16 = 443) -> [Line] {
        var out: [Line] = []
        func note(_ step: String, _ result: String) { out.append(Line(step: step, result: result)) }
        func show(_ r: Result<Int32, Errno>) -> String {
            switch r {
            case .success(let fd): return "bound and listening (IP_BOUND_IF reads \(pinRead(fd)))"
            case .failure(let e): return errnoName(e.code)
            }
        }
        guard let a = interfaces.first, let ia = a.currentIndex else { return [Line(step: "interfaces", result: "none found")] }
        let b = interfaces.dropFirst().first
        let ib = b?.currentIndex
        note("interfaces", interfaces.prefix(2).map { "\($0.bsdName)=\($0.address) (index \($0.currentIndex ?? 0))" }.joined(separator: ", "))

        // 1. One address, as the gateway binds its other ports.
        let one = listen(address: a.address, port: port, pin: ia, reuseAddr: true, reusePort: false)
        note("1. \(a.address):\(port), pinned to \(a.bsdName)", show(one))
        if case .success(let fd) = one { close(fd) }

        // 2. 0.0.0.0, pinned, SO_REUSEADDR only: one, then a second on the other interface.
        let first = listen(address: nil, port: port, pin: ia, reuseAddr: true, reusePort: false)
        note("2. 0.0.0.0:\(port), pinned to \(a.bsdName), SO_REUSEADDR", show(first))
        if let b, let ib {
            let second = listen(address: nil, port: port, pin: ib, reuseAddr: true, reusePort: false)
            note("3. and a second 0.0.0.0:\(port), pinned to \(b.bsdName), SO_REUSEADDR", show(second))
            if case .success(let fd) = second { close(fd) }
        }
        if case .success(let fd) = first { close(fd) }

        // 3. The pair with SO_REUSEPORT, then what else could join them.
        var open: [Socket] = []
        let pa = listen(address: nil, port: port, pin: ia, reuseAddr: true, reusePort: true)
        note("4. 0.0.0.0:\(port), pinned to \(a.bsdName), SO_REUSEADDR + SO_REUSEPORT", show(pa))
        if case .success(let fd) = pa { open.append(Socket(fd: fd, label: "the \(a.bsdName) listener")) }
        if let b, let ib {
            let pb = listen(address: nil, port: port, pin: ib, reuseAddr: true, reusePort: true)
            note("5. and 0.0.0.0:\(port), pinned to \(b.bsdName), SO_REUSEADDR + SO_REUSEPORT", show(pb))
            if case .success(let fd) = pb { open.append(Socket(fd: fd, label: "the \(b.bsdName) listener")) }
        }
        if !open.isEmpty {
            let plain = listen(address: nil, port: port, pin: nil, reuseAddr: true, reusePort: false)
            note("6. with those open: an unpinned 0.0.0.0:\(port) without SO_REUSEPORT (another app)", show(plain))
            if case .success(let fd) = plain { close(fd) }
            let joiner = listen(address: nil, port: port, pin: nil, reuseAddr: true, reusePort: true)
            note("7. with those open: an unpinned 0.0.0.0:\(port) with SO_REUSEPORT (another app of yours)", show(joiner))
            if case .success(let fd) = joiner { close(fd) }
            for i in interfaces.prefix(2) {
                note("8. from this Mac to \(i.address):\(port)", whoAccepts(i.address, port: port, listeners: open))
            }
        }
        open.forEach { close($0.fd) }
        if b == nil { note("steps 3 and 5", "left out: only one Wi-Fi or Ethernet interface has an address now") }
        return out
    }
}
