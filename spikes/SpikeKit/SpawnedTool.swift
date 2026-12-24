// Running a tool with secrets on pipes, never on disk, in argv or in the environment.
// Copied from smgw's SMGCerts/SpawnedTool.swift; only these first two lines differ.
//
// Foundation's Process can't hand a child more than stdin, stdout and stderr, so this uses posix_spawn with
// file actions: each input becomes a pipe dup'ed onto fd 3, 4, 5, ... in the child, and POSIX_SPAWN_CLOEXEC_DEFAULT
// keeps every other descriptor of this process out of it. The inputs are small (a key, a certificate, a password),
// far under a pipe's buffer, so they're written in full before the output is read.

import Darwin
import Foundation

struct SpawnedTool {
    struct Result {
        let status: Int32
        let stdout: Data
        let stderr: Data
    }

    enum Failure: Error, Equatable, CustomStringConvertible {
        case spawn(Int32)
        case pipe(Int32)
        case timedOut
        case exited(status: Int32, stderr: String)
        case inputTooLarge

        var description: String {
            switch self {
            case .spawn(let e): return "the tool couldn't start: \(String(cString: strerror(e)))"
            case .pipe(let e): return "a pipe failed: \(String(cString: strerror(e)))"
            case .timedOut: return "the tool didn't finish in time and was killed"
            case .exited(let s, let err): return "the tool failed with status \(s): \(err)"
            case .inputTooLarge: return "an input is too large to write before reading"
            }
        }
    }

    /// A pipe's capacity is at least this on macOS; larger inputs could deadlock against an unread stdout.
    static let maxInput = 16 * 1024

    /// Runs `path` with `arguments`, `inputs[i]` readable on fd 3 + i, stdin from /dev/null, and a minimal
    /// environment. Kills it after `timeout` seconds. The input buffers are overwritten with zeros once written.
    static func run(_ path: String, _ arguments: [String], inputs: inout [[UInt8]], timeout: TimeInterval = 15) throws
        -> Result
    {
        guard inputs.allSatisfy({ $0.count <= maxInput }), inputs.count <= 8 else { throw Failure.inputTooLarge }
        var opened: [Int32] = []
        defer { opened.forEach { close($0) } }
        /// Every pipe end is moved to fd 16 or above, clear of the child's targets (0 to 2 + inputs). Otherwise
        /// pipe() can hand out fd 3 itself, and the dup2(3, 3) file action is a no-op that leaves FD_CLOEXEC set,
        /// so POSIX_SPAWN_CLOEXEC_DEFAULT closes it at exec; or one dup2 overwrites another's source.
        func makePipe() throws -> (read: Int32, write: Int32) {
            var fds: [Int32] = [0, 0]
            guard pipe(&fds) == 0 else { throw Failure.pipe(errno) }
            var moved: [Int32] = []
            for fd in fds {
                let high = fcntl(fd, F_DUPFD_CLOEXEC, 16)  // CLOEXEC: no leak into children spawned meanwhile
                let failure = errno
                close(fd)
                guard high >= 0 else {
                    moved.forEach { close($0) }
                    throw Failure.pipe(failure)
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

        let inPipes = try inputs.map { _ in try makePipe() }
        let outPipe = try makePipe()
        let errPipe = try makePipe()

        var actions: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_adddup2(&actions, outPipe.write, 1)
        posix_spawn_file_actions_adddup2(&actions, errPipe.write, 2)
        for (i, p) in inPipes.enumerated() { posix_spawn_file_actions_adddup2(&actions, p.read, Int32(3 + i)) }

        var attributes: posix_spawnattr_t? = nil
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        // Only the descriptors set up above reach the child, and it starts with default signal handling.
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF))
        var all = sigset_t()
        sigfillset(&all)
        posix_spawnattr_setsigdefault(&attributes, &all)

        let argv = ([path] + arguments).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        let envp: [UnsafeMutablePointer<CChar>?] = [strdup("PATH=/usr/bin:/bin"), nil]
        defer { envp.forEach { free($0) } }

        var pid: pid_t = 0
        let rc = posix_spawn(&pid, path, &actions, &attributes, argv, envp)
        guard rc == 0 else { throw Failure.spawn(rc) }

        // The child has its copies; close ours of its ends so EOFs arrive.
        for p in inPipes { closeNow(p.read) }
        closeNow(outPipe.write)
        closeNow(errPipe.write)

        var reaped = false
        defer {
            if !reaped {
                var status: Int32 = 0
                // Reaped below on the normal path; this is only for an early throw.
                if waitpid(pid, &status, WNOHANG) == 0 {
                    kill(pid, SIGKILL)
                    waitpid(pid, &status, 0)
                }
            }
        }

        for (i, p) in inPipes.enumerated() {
            _ = fcntl(p.write, F_SETNOSIGPIPE, 1)  // a child that quits early gives EPIPE, not a dead daemon
            var offset = 0
            while offset < inputs[i].count {
                let n = inputs[i].withUnsafeBytes { write(p.write, $0.baseAddress! + offset, $0.count - offset) }
                if n < 0 {
                    if errno == EINTR { continue }
                    break  // the child stopped reading; its status will say why
                }
                offset += n
            }
            if !inputs[i].isEmpty { inputs[i].withUnsafeMutableBytes { _ = memset($0.baseAddress!, 0, $0.count) } }
            closeNow(p.write)
        }

        var out = Data()
        var err = Data()
        var open: [Int32: Bool] = [outPipe.read: true, errPipe.read: true]
        let deadline = Date().addingTimeInterval(timeout)
        var buffer = [UInt8](repeating: 0, count: 4096)
        while open.values.contains(true) {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                kill(pid, SIGKILL)
                var status: Int32 = 0
                waitpid(pid, &status, 0)
                reaped = true
                throw Failure.timedOut
            }
            var fds = open.filter(\.value).keys.sorted().map { pollfd(fd: $0, events: Int16(POLLIN), revents: 0) }
            let ready = poll(&fds, nfds_t(fds.count), Int32(min(remaining, 1) * 1000))
            if ready < 0 {
                if errno == EINTR { continue }
                throw Failure.pipe(errno)
            }
            for p in fds where p.revents != 0 {
                let n = read(p.fd, &buffer, buffer.count)
                if n > 0 {
                    if p.fd == outPipe.read { out.append(contentsOf: buffer[..<n]) } else { err.append(contentsOf: buffer[..<n]) }
                } else if n == 0 || (errno != EINTR && errno != EAGAIN) {
                    open[p.fd] = false
                }
            }
        }

        // Both pipes are closed; the child should be exiting. Wait for it within the same deadline.
        var status: Int32 = 0
        while true {
            let r = waitpid(pid, &status, WNOHANG)
            if r == pid { break }
            if r < 0, errno != EINTR { throw Failure.pipe(errno) }
            if deadline.timeIntervalSinceNow <= 0 {
                kill(pid, SIGKILL)
                waitpid(pid, &status, 0)
                reaped = true
                throw Failure.timedOut
            }
            usleep(2000)
        }
        reaped = true
        let exit = (status & 0x7f) == 0 ? (status >> 8) & 0xff : 128 + (status & 0x7f)
        return Result(status: exit, stdout: out, stderr: err)
    }
}
