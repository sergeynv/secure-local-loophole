// Running the system's own tools (ipconfig, scutil, networksetup, netstat) by absolute path, the way SLLCerts runs
// openssl: posix_spawn with stdin from /dev/null, a minimal environment, no inherited descriptors
// (POSIX_SPAWN_CLOEXEC_DEFAULT), default signal handling, a deadline and a cap on the output. Copied from smgw's
// SMGNet/Subprocess.swift.
//
// The daemon holds listening sockets and TLS keys, so nothing of it leaks into a child; and a tool that hangs or
// floods its output is killed rather than stalling the network watcher, whose silence would keep stale listeners up.

import Darwin
import Foundation

/// What a run produced.
public struct CommandOutput: Equatable, Sendable {
    public let status: Int32
    public let stdout: Data
    public let stderr: Data

    public init(status: Int32, stdout: Data, stderr: Data = Data()) {
        self.status = status
        self.stdout = stdout
        self.stderr = stderr
    }

    /// The output as text. Invalid UTF-8 becomes U+FFFD, so it can never match a trusted SSID or domain.
    public var text: String { String(decoding: stdout, as: UTF8.self) }
}

public enum CommandFailure: Error, Equatable, CustomStringConvertible {
    case spawn(path: String, errno: Int32)
    case pipe(Int32)
    case timedOut(path: String)
    case outputTooLarge(path: String)
    /// The tool ran, but failed: its status and the first line of what it said.
    case failed(path: String, status: Int32, message: String)

    public var description: String {
        switch self {
        case .spawn(let path, let e): return "\(path) couldn't start: \(String(cString: strerror(e)))"
        case .pipe(let e): return "a pipe failed: \(String(cString: strerror(e)))"
        case .timedOut(let path): return "\(path) didn't finish in time and was killed"
        case .outputTooLarge(let path): return "\(path) printed too much and was killed"
        case .failed(let path, let status, let message):
            return message.isEmpty ? "\(path) failed with status \(status)" : "\(path) failed with status \(status): \(message)"
        }
    }
}

/// Runs a tool. The live one is `SystemCommandRunner`; tests hand in fixtures.
public protocol CommandRunning: Sendable {
    func run(_ path: String, _ arguments: [String], timeout: TimeInterval) throws -> CommandOutput
}

extension CommandRunning {
    /// Runs the tool and returns its output as text, or throws `CommandFailure.failed` for a non-zero status.
    public func text(_ path: String, _ arguments: [String], timeout: TimeInterval = 10) throws -> String {
        let out = try run(path, arguments, timeout: timeout)
        guard out.status == 0 else {
            let message = String(decoding: out.stderr, as: UTF8.self).split(separator: "\n").first.map(String.init)
            throw CommandFailure.failed(path: path, status: out.status, message: message ?? "")
        }
        return out.text
    }
}

public struct SystemCommandRunner: CommandRunning {
    /// More than any of these tools prints; a flood past it is killed.
    public var maxOutput: Int

    public init(maxOutput: Int = 8 << 20) { self.maxOutput = maxOutput }

    public func run(_ path: String, _ arguments: [String], timeout: TimeInterval) throws -> CommandOutput {
        try Subprocess.run(path, arguments, timeout: timeout, maxOutput: maxOutput)
    }
}

enum Subprocess {
    static func run(_ path: String, _ arguments: [String], timeout: TimeInterval, maxOutput: Int) throws -> CommandOutput {
        precondition(path.hasPrefix("/"), "tools are run by absolute path")
        var opened: [Int32] = []
        defer { opened.forEach { close($0) } }
        /// Pipe ends are moved to fd 16 or above, clear of the child's 0 to 2, so no dup2 is a no-op that leaves
        /// FD_CLOEXEC set (see SLLCerts' SpawnedTool).
        func makePipe() throws -> (read: Int32, write: Int32) {
            var fds: [Int32] = [0, 0]
            guard pipe(&fds) == 0 else { throw CommandFailure.pipe(errno) }
            var moved: [Int32] = []
            for fd in fds {
                let high = fcntl(fd, F_DUPFD_CLOEXEC, 16)
                let failure = errno
                close(fd)
                guard high >= 0 else {
                    moved.forEach { close($0) }
                    throw CommandFailure.pipe(failure)
                }
                moved.append(high)
            }
            opened += moved
            return (moved[0], moved[1])
        }
        func closeNow(_ fd: Int32) {
            close(fd)
            opened.removeAll { $0 == fd }
        }

        let outPipe = try makePipe()
        let errPipe = try makePipe()

        var actions: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_adddup2(&actions, outPipe.write, 1)
        posix_spawn_file_actions_adddup2(&actions, errPipe.write, 2)

        var attributes: posix_spawnattr_t? = nil
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        posix_spawnattr_setflags(
            &attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
        var all = sigset_t()
        sigfillset(&all)
        posix_spawnattr_setsigdefault(&attributes, &all)
        var none = sigset_t()
        sigemptyset(&none)
        posix_spawnattr_setsigmask(&attributes, &none)

        let argv = ([path] + arguments).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        let envp: [UnsafeMutablePointer<CChar>?] = [strdup("PATH=/usr/bin:/bin:/usr/sbin:/sbin"), strdup("LC_ALL=C"), nil]
        defer { envp.forEach { free($0) } }

        var pid: pid_t = 0
        let rc = posix_spawn(&pid, path, &actions, &attributes, argv, envp)
        guard rc == 0 else { throw CommandFailure.spawn(path: path, errno: rc) }
        closeNow(outPipe.write)
        closeNow(errPipe.write)

        var reaped = false
        func kill9() {
            kill(pid, SIGKILL)
            var status: Int32 = 0
            while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
            reaped = true
        }
        defer { if !reaped { kill9() } }

        var out = Data()
        var err = Data()
        var open: Set<Int32> = [outPipe.read, errPipe.read]
        let deadline = Date().addingTimeInterval(timeout)
        var buffer = [UInt8](repeating: 0, count: 16384)
        while !open.isEmpty {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                kill9()
                throw CommandFailure.timedOut(path: path)
            }
            var fds = open.sorted().map { pollfd(fd: $0, events: Int16(POLLIN), revents: 0) }
            let ready = poll(&fds, nfds_t(fds.count), Int32(max(1, min(remaining, 1) * 1000)))
            if ready < 0 {
                if errno == EINTR { continue }
                throw CommandFailure.pipe(errno)
            }
            for p in fds where p.revents != 0 {
                let n = read(p.fd, &buffer, buffer.count)
                if n > 0 {
                    if p.fd == outPipe.read { out.append(contentsOf: buffer[..<n]) } else { err.append(contentsOf: buffer[..<n]) }
                    if out.count + err.count > maxOutput {
                        kill9()
                        throw CommandFailure.outputTooLarge(path: path)
                    }
                } else if n == 0 || (errno != EINTR && errno != EAGAIN) {
                    open.remove(p.fd)
                }
            }
        }

        var status: Int32 = 0
        while true {
            let r = waitpid(pid, &status, WNOHANG)
            if r == pid { break }
            if r < 0, errno != EINTR { throw CommandFailure.pipe(errno) }
            if deadline.timeIntervalSinceNow <= 0 {
                kill9()
                throw CommandFailure.timedOut(path: path)
            }
            usleep(1000)
        }
        reaped = true
        let exit = (status & 0x7f) == 0 ? (status >> 8) & 0xff : 128 + (status & 0x7f)
        return CommandOutput(status: exit, stdout: out, stderr: err)
    }
}
