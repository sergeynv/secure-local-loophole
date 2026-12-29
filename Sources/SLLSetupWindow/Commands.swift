// `loophole setup-window` (docs/DESIGN.md 2, 6): the app bundle's own executable, spawned by the daemon for one
// enrollment. It checks it runs as the root-owned installed copy, reads the request, confirms presence off the main
// thread, makes the code, writes `started`, then shows the window until the session closes. It holds no keys and signs
// nothing. Adapted from smgw's smgw-approve/main.swift and Commands.swift (37d8c24): `setup()`, `SetupController`,
// `Output` and `StdinLines`.

import AppKit
import Foundation
import SLLCore
import SLLSetup

/// The setup window's entry point, which `loophole`'s main calls before anything else when its first argument is
/// `setup-window`: the window process never runs the daemon's code, and AppKit has the main thread from here on.
public enum SetupWindowCommand {
    public static let usage = """
        usage: loophole \(SetupWire.command)

        Run by loophole serve only, as \(InstallPaths.daemonExecutable): reads an enroll request on stdin, asks for
        Touch ID, shows the QR window; JSON lines both ways

        """

    /// Runs the window for one enrollment and exits; `arguments` are the process's, without its name.
    @MainActor
    public static func main(_ arguments: [String]) -> Never {
        // Nothing from whoever spawned us is trusted. A dead daemon means EPIPE, not a signal; and the zone for times
        // in the window comes from the system, not from TZ.
        signal(SIGPIPE, SIG_IGN)
        unsetenv("TZ")
        guard arguments == [SetupWire.command] else {
            FileHandle.standardError.write(Data(usage.utf8))
            exit(2)
        }
        Commands.enroll()
    }
}

/// JSON lines on stdout, in order, written by a thread of their own: a daemon slow to read never holds the window.
enum Output {
    private static let writer = LineWriter(fd: 1)

    static func write(_ output: AppOutput) {
        guard let line = try? output.line() else { return }
        writer.enqueue(line)
    }

    /// Waits up to `timeout` for every line so far to be written.
    @discardableResult
    static func flush(timeout: TimeInterval = 1) -> Bool { writer.flush(timeout: timeout) }

    /// Writes the error as JSON (and a line on stderr for whoever reads that), and exits 1.
    static func fail(_ error: SetupAppError) -> Never {
        write(.failure(error))
        flush()
        FileHandle.standardError.write(Data("loophole setup-window: \(error)\n".utf8))
        exit(1)
    }
}

/// Lines queued for one file descriptor, written in order by a thread of their own.
final class LineWriter: @unchecked Sendable {
    private let fd: Int32
    /// Guards everything below.
    private let condition = NSCondition()
    private var queue: [Data] = []
    private var writing = false

    init(fd: Int32) {
        self.fd = fd
        DedicatedThread.start("stdout") { self.run() }
    }

    func enqueue(_ line: Data) {
        condition.withLock {
            queue.append(line)
            condition.broadcast()
        }
    }

    func flush(timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }
        while !queue.isEmpty || writing {
            guard condition.wait(until: deadline) else { return false }
        }
        return true
    }

    private func run() {
        while true {
            condition.lock()
            while queue.isEmpty { condition.wait() }
            let line = queue.removeFirst()
            writing = true
            condition.unlock()
            writeAll(line)
            condition.withLock {
                writing = false
                condition.broadcast()
            }
        }
    }

    /// The whole line, unless the daemon has gone (EPIPE: SIGPIPE is ignored).
    private func writeAll(_ line: Data) {
        var offset = 0
        while offset < line.count {
            let n = line.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + offset, $0.count - offset) }
            if n > 0 {
                offset += n
            } else if n < 0, errno == EINTR {
                continue
            } else {
                return
            }
        }
    }
}

/// stdin as lines of at most `SetupWire.maxLineBytes`. The first line is read on its own, and whatever followed it in
/// the same read is kept for the rest. Used by one thread at a time: the main thread first, then the reader's.
final class StdinReader: @unchecked Sendable {
    private static let chunk = 64 * 1024
    private var pending = Data()
    private var atEOF = false

    /// Reads more into `pending`; false at EOF or on an error.
    private func fill() -> Bool {
        guard !atEOF else { return false }
        var buffer = [UInt8](repeating: 0, count: Self.chunk)
        while true {
            let n = read(0, &buffer, buffer.count)
            if n < 0, errno == EINTR { continue }
            guard n > 0 else {
                atEOF = true
                return false
            }
            pending.append(contentsOf: buffer[..<n])
            return true
        }
    }

    /// The next whole line, or nil at EOF (a last line without its `\n` included). Throws on a line over the limit.
    func next() throws(SetupAppError) -> Data? {
        while true {
            if let nl = pending.firstIndex(of: 0x0a) {
                let line = Data(pending[pending.startIndex...nl])
                pending.removeSubrange(pending.startIndex...nl)
                guard line.count - 1 <= SetupWire.maxLineBytes else {
                    throw SetupAppError(.badRequest, "a line longer than 64 KiB")
                }
                return line
            }
            guard pending.count <= SetupWire.maxLineBytes else { throw SetupAppError(.badRequest, "a line longer than 64 KiB") }
            guard fill() else {
                defer { pending = Data() }
                return pending.isEmpty ? nil : pending
            }
        }
    }

    /// The request: the first line.
    func firstLine() throws(SetupAppError) -> Data {
        guard let line = try next() else { throw SetupAppError(.badRequest, "no request on stdin") }
        return line
    }

    /// Calls `body` with each line until EOF. Returns nil at EOF, or why the input was given up.
    func forEach(_ body: (Data) -> Void) -> String? {
        do throws(SetupAppError) {
            while let line = try next() { body(line) }
            return nil
        } catch {
            return "loophole sent \(error.message)"
        }
    }
}

enum Commands {
    /// The setup: the request, the sheet, then the QR window until the session closes.
    @MainActor
    static func enroll() -> Never {
        let stdin = StdinReader()
        let request: EnrollRequest
        do throws(SetupAppError) {
            try TrustedPath.checkRunningInstalled()
            request = try SetupWire.decodeLine(EnrollRequest.self, from: try stdin.firstLine())
            try request.validate()
        } catch {
            Output.fail(error)
        }
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        // The sheet blocks its thread for up to a minute, and AppKit's run loop must turn meanwhile.
        DedicatedThread.start("Touch ID") {
            do throws(SetupAppError) {
                let session = try SetupSession.begin(request, gate: LocalAuthenticationGate())
                Output.write(.started(session.started))
                DispatchQueue.main.async {
                    MainActor.assumeIsolated { SetupController.start(session: session, stdin: stdin) }
                }
            } catch {
                Output.fail(error)
            }
        }
        app.run()
        exit(1)
    }
}

/// Wires a session to the window, stdin and a 1 s timer, and exits a moment after it closes.
@MainActor
final class SetupController {
    private static var current: SetupController?

    let window: SetupWindow
    let runner: SetupRunner
    private var timer: Timer?
    private var exiting = false

    private init(window: SetupWindow, runner: SetupRunner) {
        self.window = window
        self.runner = runner
    }

    static func start(session: SetupSession, stdin: StdinReader) {
        let runner = SetupRunner(
            session: session, emit: { Output.write(.event($0)) },
            show: { _ in
                // The latest snapshot, read on the main thread: shows from several threads can't arrive out of order.
                DispatchQueue.main.async { MainActor.assumeIsolated { SetupController.current?.refresh() } }
            })
        let window = SetupWindow()
        let controller = SetupController(window: window, runner: runner)
        current = controller
        window.onCancel = { runner.userCancelled() }
        window.onChoose = { runner.userChose($0) }
        window.onApprove = { runner.userApproved() }
        window.onReject = { runner.userRejected() }
        window.onDone = { controller.exitNow() }
        window.show(runner.snapshot())

        DedicatedThread.start("stdin") {
            if let why = stdin.forEach({ runner.receive($0) }) {
                runner.inputClosed(why)
            } else {
                runner.inputClosed()
            }
        }
        controller.timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in runner.tick() }
    }

    func refresh() {
        let snapshot = runner.snapshot()
        window.show(snapshot)
        guard runner.isFinished, !exiting else { return }
        exiting = true
        timer?.invalidate()
        // Long enough to read why it closed; the daemon has its `closed` event already.
        let linger: TimeInterval = snapshot.closed == SetupSession.enrolledReason ? 3 : 1.5
        DispatchQueue.main.asyncAfter(deadline: .now() + linger) { MainActor.assumeIsolated { self.exitNow() } }
    }

    /// Exits once `closed` is written.
    func exitNow() {
        Output.flush()
        exit(0)
    }
}
