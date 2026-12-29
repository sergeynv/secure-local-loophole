// The daemon's side of the setup window (docs/DESIGN.md 2, 6): spawn its own installed executable as `loophole
// setup-window`, directly, with stdin and stdout as pipes, send the enroll request, read `started` or an error, then
// the window's events until it exits.
// Ported from smgw's SMGApprove/ApproverClient.swift (37d8c24): `ApproverLauncher.startSetup`, `ApproverSession` and
// `ApproverChild`, for the one `enroll` session.
//
// The daemon calls `waitForStart` on a DedicatedThread, and `send`, `close` and `terminate` from anywhere: none of them
// waits on GCD, and none blocks for long (a write waits at most its deadline; `terminate` never waits).

import Darwin
import Foundation
import SLLCore
import Synchronization

/// How the daemon starts the setup window: its own installed executable, the app bundle's, with one argument.
public struct SetupAppLauncher: Sendable {
    /// For the app to read its request: it reads it first thing, so a child that doesn't is stuck.
    public static let requestTimeout: TimeInterval = 10
    /// The app's own 60 s for Touch ID, and some slack for it to start and answer.
    public static let startTimeout: TimeInterval = 90
    /// For each event: an event can come from an event loop.
    public static let eventTimeout: TimeInterval = 1

    public var executable: String
    /// Before the command: empty for the app; `["-c", script, "sh"]` to stand a shell in for it in tests.
    public var leadingArguments: [String]
    /// The child's whole environment: no secrets, nothing inherited.
    public var environment: [String: String]

    public init(
        executable: String = InstallPaths.daemonExecutable, leadingArguments: [String] = [],
        environment: [String: String] = ["PATH": "/usr/bin:/bin"]
    ) {
        self.executable = executable
        self.leadingArguments = leadingArguments
        self.environment = environment
    }

    /// Spawns `<executable> [leading…] setup-window`, writes `request` (waiting at most `requestTimeout` for the app to
    /// read it), and returns the session.
    ///
    /// - `onEvent` gets each of the app's events after `started`, in order, on the session's reader thread.
    /// - `onEnd` is called exactly once, on that thread, after the last `onEvent`, once the app's output has ended:
    ///   with nil when the session started and ended without a fault, else with what ended it (the start's failure, a
    ///   malformed or too-long line, an `error` line after `started`, a line out of turn).
    ///
    /// Throws only when nothing was spawned, and then neither callback is ever called: the request doesn't validate
    /// (`bad-request`, as the app would answer), the executable can't be started (`not-installed`), a pipe failed, or
    /// the request can't be encoded (`internal`). A request the app doesn't read in time ends the app, and
    /// `waitForStart` says so.
    public func start(
        _ request: EnrollRequest, onEvent: @escaping @Sendable (AppEvent) -> Void,
        onEnd: @escaping @Sendable (SetupAppError?) -> Void
    ) throws(SetupAppError) -> SetupAppSession {
        try request.validate()
        let line: Data
        do {
            line = try SetupWire.encodeLine(request)
        } catch {
            throw error as? SetupAppError ?? SetupAppError(.internal, "the enroll request can't be encoded: \(error)")
        }
        let session = SetupAppSession(onEvent: onEvent, onEnd: onEnd)
        let child = SetupAppChild(
            launcher: self, onLine: { session.receive($0) }, onEnd: { session.ended($0) })
        session.child = child
        do {
            try child.start()
        } catch {
            child.detach()
            throw error
        }
        do {
            try child.send(line, timeout: Self.requestTimeout)
        } catch {
            session.inputFailed(error)
            child.terminate()
        }
        return session
    }
}

/// A running setup app, for the daemon to wait for `started` and send events into.
public final class SetupAppSession: @unchecked Sendable {
    private enum Phase { case starting, running, over }

    /// Set once by the launcher, before the child starts.
    fileprivate(set) var child: SetupAppChild!
    private let onEvent: @Sendable (AppEvent) -> Void
    private let onEnd: @Sendable (SetupAppError?) -> Void
    /// Guards everything below, and signals the start's result.
    private let condition = NSCondition()
    private var phase = Phase.starting
    private var startResult: Result<Started, SetupAppError>?
    private var inputFailure: SetupAppError?
    private var closedSeen = false
    /// The daemon has sent `redeemed`: the app may answer it, once, with `approve` or `reject`.
    private var redeemedSent = false
    private var decided = false
    private var ended = false

    fileprivate init(
        onEvent: @escaping @Sendable (AppEvent) -> Void, onEnd: @escaping @Sendable (SetupAppError?) -> Void
    ) {
        self.onEvent = onEvent
        self.onEnd = onEnd
    }

    /// Blocks until the app answered the request: `started`, or why not (its `error` line, its exit, a fault, or
    /// `timeout`). A timeout ends the app. Call it on a DedicatedThread; it returns the same result every time.
    public func waitForStart(timeout: TimeInterval = SetupAppLauncher.startTimeout) -> Result<Started, SetupAppError> {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        while startResult == nil, condition.wait(until: deadline) {}
        let timedOut = startResult == nil
        if timedOut {
            startResult = .failure(SetupAppError(.timedOut, "the setup app didn't answer within \(Int(timeout.rounded(.up))) s"))
            phase = .over
            condition.broadcast()
        }
        let result = startResult!
        condition.unlock()
        if timedOut { child.terminate() }
        return result
    }

    /// Sends one of the daemon's events, waiting at most a second for the app to read it. An app that doesn't read in
    /// time is ended: its window can't show the setup as it is. After `redeemed`, and only then, the app may answer
    /// with `approve` or `reject`.
    public func send(_ event: DaemonEvent) throws(SetupAppError) {
        let line: Data
        do {
            line = try SetupWire.encodeLine(event)
        } catch {
            throw SetupAppError(.internal, "the event can't be encoded: \(error)")
        }
        // Before the line goes out, so the app's answer can't arrive first.
        if case .redeemed = event { condition.withLock { redeemedSent = true } }
        do {
            try child.send(line, timeout: SetupAppLauncher.eventTimeout)
        } catch {
            if error.code == .timedOut { child.terminate() }
            throw error
        }
    }

    /// Ends the session from the daemon's side: the app's stdin closes, and it closes its window and exits.
    public func close() { child.closeInput() }

    /// Ends the app: its stdin closed, SIGTERM, then SIGKILL 2 s later if it's still there. Never blocks.
    public func terminate() { child.terminate() }

    /// Whether the app's output has ended and `onEnd` has been called.
    public var hasEnded: Bool { condition.withLock { ended } }

    /// The app's process id, for the tests.
    var pid: pid_t { child.processID }
    /// Whether the app has been reaped, for the tests.
    var hasExited: Bool { child.hasExited }

    // MARK: From the child

    fileprivate func inputFailed(_ error: SetupAppError) {
        condition.withLock { if inputFailure == nil { inputFailure = error } }
    }

    /// One line of the app's: nil to go on, or the fault that ends the session.
    fileprivate func receive(_ line: Data) -> SetupAppError? {
        let output: AppOutput
        do {
            output = try AppOutput.decode(line)
        } catch {
            return SetupAppError(.internal, "the setup app wrote a malformed line: \(error.message)")
        }
        let (deliver, fault): (AppEvent?, SetupAppError?) = condition.withLock {
            switch (phase, output) {
            case (.starting, .started(let s)):
                phase = .running
                resolve(.success(s))
                return (nil, nil)
            case (.starting, .failure(let e)):
                phase = .over
                resolve(.failure(e))
                return (nil, nil)
            case (.starting, .event):
                return (nil, SetupAppError(.internal, "the setup app wrote an event before it started"))
            case (.running, .event(let e)):
                guard !closedSeen else { return (nil, SetupAppError(.internal, "the setup app wrote after closed")) }
                if e.isDecision {
                    guard redeemedSent, !decided else {
                        return (nil, SetupAppError(.internal, "the setup app wrote \(e.name) out of turn"))
                    }
                    decided = true
                }
                if case .closed = e { closedSeen = true }
                return (e, nil)
            case (.running, .failure(let e)):
                return (nil, e)
            case (.running, .started):
                return (nil, SetupAppError(.internal, "the setup app started twice"))
            case (.over, _):
                return (nil, SetupAppError(.internal, "the setup app wrote after its session was over"))
            }
        }
        if let deliver { onEvent(deliver) }
        return fault
    }

    /// Called once, by the reader, when the app's output has ended.
    fileprivate func ended(_ failure: SetupAppError?) {
        let reason: SetupAppError? = condition.withLock {
            if startResult == nil {
                resolve(.failure(failure ?? inputFailure ?? SetupAppError(.internal, "the setup app exited without answering")))
            }
            phase = .over
            ended = true
            if let failure { return failure }
            if case .failure(let e) = startResult { return e }
            return nil
        }
        onEnd(reason)
    }

    /// Under the lock.
    private func resolve(_ result: Result<Started, SetupAppError>) {
        guard startResult == nil else { return }
        startResult = result
        condition.broadcast()
    }
}

/// The child process and its two pipes, spawned with posix_spawn as SLLCerts' SpawnedTool spawns openssl: stdin and
/// stdout pipes, stderr to /dev/null, no other descriptor of the daemon's (POSIX_SPAWN_CLOEXEC_DEFAULT: no listening
/// socket or key reaches it), default signal handling and an empty signal mask.
///
/// A thread of its own reads stdout: lines cut at `\n`, at most `SetupWire.maxLineBytes` each (a longer one ends the
/// child). It stops at EOF, at a fault, or once the child has exited and what it wrote has been read (a descendant
/// holding the pipe open can't keep it waiting); then it closes its ends, stdin's too, calls `onEnd` once, and reaps the
/// child. Nothing here waits on GCD, and no write blocks: a write waits at most its deadline for the child to read.
/// `terminate` sends SIGTERM, and SIGKILL follows 2 s later if the child is still there. Copied from smgw's
/// `ApproverChild`.
final class SetupAppChild: @unchecked Sendable {
    static let killAfter: TimeInterval = 2

    private let launcher: SetupAppLauncher
    /// Guards everything below. Never held across a blocking call.
    private let lock = NSLock()
    /// Held by the one write in progress; `closeInput` never waits for it.
    private let writing = NSLock()
    private var pid: pid_t = 0
    /// Our end of the child's stdin, while it's open.
    private var input: Int32 = -1
    private var inputOpen = true
    private var closeAfterWrite = false
    private var exited = false
    private var terminatedAt: Date?
    private var ended = false
    /// Dropped once the child has ended, so the session and the child don't keep each other.
    private var onLine: (@Sendable (Data) -> SetupAppError?)?
    private var onEnd: (@Sendable (SetupAppError?) -> Void)?

    init(
        launcher: SetupAppLauncher, onLine: @escaping @Sendable (Data) -> SetupAppError?,
        onEnd: @escaping @Sendable (SetupAppError?) -> Void
    ) {
        self.launcher = launcher
        self.onLine = onLine
        self.onEnd = onEnd
    }

    var processID: pid_t { lock.withLock { pid } }
    var hasExited: Bool { lock.withLock { exited } }

    func start() throws(SetupAppError) {
        var opened: [Int32] = []
        func closeAll() { opened.forEach { Darwin.close($0) } }
        /// Every pipe end is moved to fd 16 or above, clear of the child's 0 to 2, so no dup2 is a no-op that leaves
        /// FD_CLOEXEC set; CLOEXEC, so no other child spawned meanwhile inherits it.
        func makePipe() throws(SetupAppError) -> (read: Int32, write: Int32) {
            var fds: [Int32] = [0, 0]
            guard pipe(&fds) == 0 else { throw SetupAppError(.internal, "a pipe failed: \(String(cString: strerror(errno)))") }
            var moved: [Int32] = []
            for fd in fds {
                let high = fcntl(fd, F_DUPFD_CLOEXEC, 16)
                let failure = errno
                Darwin.close(fd)
                guard high >= 0 else {
                    moved.forEach { Darwin.close($0) }
                    throw SetupAppError(.internal, "a pipe failed: \(String(cString: strerror(failure)))")
                }
                moved.append(high)
            }
            opened += moved
            return (moved[0], moved[1])
        }
        let stdin: (read: Int32, write: Int32)
        let stdout: (read: Int32, write: Int32)
        do {
            stdin = try makePipe()
            stdout = try makePipe()
        } catch {
            closeAll()
            throw error
        }

        var actions: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_adddup2(&actions, stdin.read, 0)
        posix_spawn_file_actions_adddup2(&actions, stdout.write, 1)
        posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0)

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

        let path = launcher.executable
        let argv = ([path] + launcher.leadingArguments + [SetupWire.command]).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        let envp = launcher.environment.sorted { $0.key < $1.key }.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { envp.forEach { free($0) } }

        var child: pid_t = 0
        let rc = posix_spawn(&child, path, &actions, &attributes, argv, envp)
        guard rc == 0 else {
            closeAll()
            throw SetupAppError(.notInstalled, "the setup app can't be started: \(String(cString: strerror(rc)))")
        }
        // The child has its copies: ours of its ends go, so its exit is our EOF.
        Darwin.close(stdin.read)
        Darwin.close(stdout.write)
        _ = fcntl(stdin.write, F_SETNOSIGPIPE, 1)  // an app that quits early gives EPIPE, not a dead daemon
        _ = fcntl(stdin.write, F_SETFL, fcntl(stdin.write, F_GETFL) | O_NONBLOCK)
        _ = fcntl(stdout.read, F_SETFL, fcntl(stdout.read, F_GETFL) | O_NONBLOCK)
        // Its stdin is ours to write unless it was closed before the child started: then it's closed now, once.
        let closed = lock.withLock { () -> Bool in
            pid = child
            guard inputOpen else { return true }
            input = stdin.write
            return false
        }
        if closed { Darwin.close(stdin.write) }
        let output = stdout.read
        DedicatedThread.start("the setup app's output") { self.readOutput(output) }
    }

    // MARK: Output

    private func readOutput(_ fd: Int32) {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 64 * 1024)
        var failure: SetupAppError? = nil
        let handle = lock.withLock { onLine } ?? { _ in nil }
        /// Hands over each complete line; false after a fault.
        func deliver(_ lines: [Data]) -> Bool {
            for line in lines {
                if let fault = handle(line) {
                    failure = fault
                    terminate()
                    return false
                }
            }
            return true
        }
        /// Reads what's there; false at EOF, on an error, at a fault or after a line too long.
        func drain() -> Bool {
            while true {
                let n = Darwin.read(fd, &chunk, chunk.count)
                if n > 0 {
                    buffer.append(contentsOf: chunk[0..<n])
                    var lines: [Data] = []
                    while let nl = buffer.firstIndex(of: 0x0a) {
                        lines.append(Data(buffer[buffer.startIndex...nl]))
                        buffer.removeSubrange(buffer.startIndex...nl)
                    }
                    guard deliver(lines) else { return false }
                    if buffer.count > SetupWire.maxLineBytes {
                        failure = SetupAppError(.internal, "the setup app wrote a line longer than 64 KiB")
                        terminate()
                        return false
                    }
                    continue
                }
                if n < 0, errno == EINTR { continue }
                return n < 0 && errno == EAGAIN
            }
        }
        reading: while true {
            escalate()
            var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = poll(&p, 1, 200)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if ready > 0 {
                if !drain() { break reading }
                continue
            }
            // Quiet: once the child has gone, what it wrote is all there is.
            if reap(wait: false) {
                _ = drain()
                break
            }
        }
        // A last line without its `\n`, unless the output ended at a fault.
        if failure == nil, !buffer.isEmpty, buffer.count <= SetupWire.maxLineBytes { _ = deliver([buffer]) }
        Darwin.close(fd)
        // Its stdin too: nothing reads it any more (a session nobody closes keeps no pipe end).
        closeInput()
        finish(failure)
        // Reaped within the grace, or killed.
        let deadline = Date().addingTimeInterval(Self.killAfter)
        while !reap(wait: false) {
            if Date() >= deadline {
                lock.withLock { if !exited { kill(pid, SIGKILL) } }
                _ = reap(wait: true)
                break
            }
            usleep(10_000)
        }
    }

    /// Whether the child has exited, reaped here. Only this thread reaps, and `kill` is never sent once it has. A wait
    /// for its exit is outside the lock (a child that's slow to die mustn't hold `terminate` or a send): `WNOWAIT`
    /// leaves it a zombie, whose pid can't be reused, until it's reaped under the lock.
    private func reap(wait: Bool) -> Bool {
        let child = lock.withLock { () -> pid_t in exited ? 0 : pid }
        guard child > 0 else { return true }
        if wait {
            var info = siginfo_t()
            while waitid(P_PID, id_t(child), &info, WEXITED | WNOWAIT) < 0, errno == EINTR {}
        }
        return lock.withLock {
            if exited { return true }
            var status: Int32 = 0
            while true {
                let r = waitpid(child, &status, WNOHANG)
                if r == child || (r < 0 && errno == ECHILD) {
                    exited = true
                    return true
                }
                if r < 0, errno == EINTR { continue }
                return false
            }
        }
    }

    /// SIGKILL, once SIGTERM has had its 2 s.
    private func escalate() {
        lock.withLock {
            guard !exited, pid > 0, let at = terminatedAt, Date().timeIntervalSince(at) >= Self.killAfter else { return }
            kill(pid, SIGKILL)
        }
    }

    /// Drops the callbacks of a child that never started, so the session and the child don't keep each other.
    func detach() {
        lock.withLock {
            onEnd = nil
            onLine = nil
        }
    }

    private func finish(_ error: SetupAppError?) {
        let end = lock.withLock { () -> (@Sendable (SetupAppError?) -> Void)? in
            guard !ended else { return nil }
            ended = true
            defer {
                onEnd = nil
                onLine = nil
            }
            return onEnd
        }
        end?(error)
    }

    // MARK: Input

    /// Writes `line` to the child's stdin, waiting at most `timeout` for it to read.
    func send(_ line: Data, timeout: TimeInterval) throws(SetupAppError) {
        writing.lock()
        defer {
            writing.unlock()
            lock.withLock {
                if closeAfterWrite, input >= 0 {
                    Darwin.close(input)
                    input = -1
                }
            }
        }
        let fd = lock.withLock { inputOpen ? input : -1 }
        guard fd >= 0 else { throw SetupAppError(.internal, "the setup app's input is closed") }
        let deadline = Date().addingTimeInterval(timeout)
        var offset = 0
        while offset < line.count {
            let n = line.withUnsafeBytes { write(fd, $0.baseAddress! + offset, $0.count - offset) }
            if n > 0 {
                offset += n
                continue
            }
            if n < 0, errno == EINTR { continue }
            if n < 0, errno == EAGAIN {
                let left = deadline.timeIntervalSinceNow
                guard left > 0 else {
                    throw SetupAppError(
                        .timedOut, "the setup app didn't read its input within \(Int(timeout.rounded(.up))) s")
                }
                var p = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                _ = poll(&p, 1, Int32(max(1, min(left, 0.2) * 1000)))
                continue
            }
            throw SetupAppError(.internal, "the setup app isn't reading: \(String(cString: strerror(errno)))")
        }
    }

    /// Closes the child's stdin, now, or as soon as the write in progress ends.
    func closeInput() {
        let idle = writing.try()
        lock.withLock {
            inputOpen = false
            if idle {
                if input >= 0 {
                    Darwin.close(input)
                    input = -1
                }
            } else {
                closeAfterWrite = true
            }
        }
        if idle { writing.unlock() }
    }

    /// Ends the child: its stdin closed, SIGTERM, then SIGKILL 2 s later. Never blocks.
    func terminate() {
        closeInput()
        lock.withLock {
            guard pid > 0, !exited, terminatedAt == nil else { return }
            terminatedAt = Date()
            kill(pid, SIGTERM)
        }
    }
}
