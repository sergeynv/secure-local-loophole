// `loophole location-request [--out FILE]` (docs/DESIGN.md 4): the one way SLL raises macOS's Location prompt. A
// spike on a Mac that redacts the Wi-Fi's name everywhere found that only the app launched through LaunchServices gets
// the prompt and then the name: not a command in a terminal, not the executable spawned by another process (judged as
// its parent), and an agent's fresh prompt is unproven. So install.sh, and the page's Ask for Location through the
// daemon, run
//
//   /usr/bin/open -W -n "/usr/local/libexec/secure-local-loophole/Secure Localhost Loophole.app" \
//       --args location-request
//
// and it:
//   refuses unless it's the installed bundle's executable ─► Core Location on a thread with its own run loop: its first
//   answer ─► not determined: asks (the prompt), and waits up to 120 s for the delegate's answer ─► reads CoreWLAN
//   once, on the main thread ─► a one-line JSON report to FILE (or stdout): the status, whether it asked, whether a
//   name was readable, the Wi-Fi interfaces. Never the name itself ─► exits 0.
//
// Each install re-signs the app ad hoc, a new cdhash, and macOS forgets the grant: install.sh runs this again, on Macs
// that hide the name. The daemon, meanwhile, only reads the status.

import Darwin
import Foundation
import SLLCore
import SLLNet
import SLLSetup

public enum LocationRequestCommand {
    public static let name = "location-request"
    /// macOS's prompt waits for the user; this is how long the command does.
    public static let answerTimeout: TimeInterval = 120
    /// For Core Location's first answer, past `CoreLocationAccess.startTimeout`'s.
    public static let firstAnswerTimeout: TimeInterval = 10
    public static let format = "sll/location-request/1"

    /// What install.sh and the log read: `{asked, format, ssid_readable, status, wifi_interfaces}`, keys sorted.
    struct Report: Encodable, Equatable, Sendable {
        let asked: Bool
        let format: String
        /// CoreWLAN gave a name on some Wi-Fi interface. The name itself is never written.
        let ssidReadable: Bool
        /// `unknown`, `not_determined`, `authorized`, `denied`, `restricted`, `off`.
        let status: String
        let wifiInterfaces: [String]

        func line() throws -> Data {
            let e = JSONEncoder()
            e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            e.keyEncodingStrategy = .convertToSnakeCase
            var data = try e.encode(self)
            data.append(0x0a)
            return data
        }
    }

    /// What it runs against: the live system, or a test's.
    struct Environment: Sendable {
        var location: @Sendable () -> any LocationAccess
        var wifi: any WiFiReader
        var checkInstalled: @Sendable () throws(SetupAppError) -> Void
        var write: @Sendable (Data, String?) throws -> Void
        var answerTimeout: TimeInterval
        var firstAnswerTimeout: TimeInterval

        static var live: Environment {
            Environment(
                location: { CoreLocationAccess() }, wifi: MainThreadWiFiReader(CoreWLANReader()),
                checkInstalled: { () throws(SetupAppError) in
                    try TrustedPath.checkRunningInstalled(command: LocationRequestCommand.name)
                },
                write: { try LocationRequestCommand.writeReport($0, to: $1) },
                answerTimeout: LocationRequestCommand.answerTimeout,
                firstAnswerTimeout: LocationRequestCommand.firstAnswerTimeout)
        }
    }

    /// The arguments after the command: none, or `--out` and an absolute path. A `-psn_…` argument, which
    /// LaunchServices adds on some launches, is dropped.
    static func parse(_ arguments: [String]) -> Result<String?, UsageError> {
        let rest = arguments.filter { !$0.hasPrefix("-psn_") }
        switch rest.count {
        case 0: return .success(nil)
        case 2 where rest[0] == "--out":
            let path = rest[1]
            guard path.hasPrefix("/"), path.utf8.count <= 1024, !path.contains("\0"),
                !path.split(separator: "/").contains(where: { $0 == ".." || $0 == "." })
            else { return .failure(UsageError("\(name) --out takes an absolute, plain path")) }
            return .success(path)
        default: return .failure(UsageError("\(name) takes --out FILE, or nothing"))
        }
    }

    static func run(out: String?, io: CLIOutput, env: Environment = .live) async -> ExitCode {
        do throws(SetupAppError) {
            try env.checkInstalled()
        } catch {
            return io.fail("\(error.message): it's launched through LaunchServices, by install.sh and the admin page")
        }
        let report: Report
        do {
            // Its waits are long (the user's answer): a thread of its own, not the tasks' pool.
            report = try await DedicatedThread.run(name, timeout: env.answerTimeout + env.firstAnswerTimeout + 30) {
                ask(env)
            }
        } catch {
            return io.fail("\(error)")
        }
        do {
            try env.write(try report.line(), out)
        } catch {
            return io.fail("the report can't be written to \(out ?? "stdout"): \(error)")
        }
        return .ok
    }

    /// The asking and the reading, blocking.
    static func ask(_ env: Environment) -> Report {
        let location = env.location()
        var status = location.authorization()
        if status == .unknown { status = location.waitWhile(.unknown, timeout: env.firstAnswerTimeout) }
        var asked = false
        if status == .notDetermined {
            location.request()
            asked = true
            status = location.waitWhile(.notDetermined, timeout: env.answerTimeout)
        }
        let names = env.wifi.interfaceNames()
        let readable = names.contains { WiFiNames.plainSSID(env.wifi.reading(of: $0)?.ssid) != nil }
        return Report(
            asked: asked, format: format, ssidReadable: readable, status: status.rawValue, wifiInterfaces: names)
    }

    /// The report to `path`, made or truncated, never through a symlink, 0600; or to stdout.
    static func writeReport(_ data: Data, to path: String?) throws {
        guard let path else {
            FileHandle.standardOutput.write(data)
            return
        }
        let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { close(fd) }
        var offset = 0
        while offset < data.count {
            let n = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + offset, $0.count - offset) }
            if n < 0, errno == EINTR { continue }
            guard n > 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            offset += n
        }
    }
}

/// How the daemon reaches macOS's prompt for the page's Ask for Location: `loophole location-request`, launched
/// through LaunchServices. The live one is `LaunchServicesLocationRequest`; the tests have their own.
public protocol LocationRequestLaunching: Sendable {
    /// Launches it, and calls `done` once, when it has exited (nil) or couldn't be run (why). Never blocks.
    func launch(done: @escaping @Sendable (String?) -> Void)
}

/// `open -W -n <the app> --args location-request`, on a thread of its own: `-n` for an instance of its own beside the
/// daemon's, `-W` to know when it's over, so the daemon asks Core Location again then.
public struct LaunchServicesLocationRequest: LocationRequestLaunching {
    public static let open = "/usr/bin/open"
    /// The command's 120 s for the user's answer, its start and its read.
    public static let timeout: TimeInterval =
        LocationRequestCommand.answerTimeout + LocationRequestCommand.firstAnswerTimeout + 30

    public var runner: any CommandRunning
    public var bundle: String

    public init(runner: any CommandRunning = SystemCommandRunner(), bundle: String = InstallPaths.appBundle) {
        self.runner = runner
        self.bundle = bundle
    }

    public static func arguments(bundle: String) -> [String] {
        ["-W", "-n", bundle, "--args", LocationRequestCommand.name]
    }

    public func launch(done: @escaping @Sendable (String?) -> Void) {
        let runner = self.runner
        let arguments = Self.arguments(bundle: bundle)
        DedicatedThread.start(LocationRequestCommand.name) {
            do {
                _ = try runner.text(Self.open, arguments, timeout: Self.timeout)
                done(nil)
            } catch {
                done("\(error)")
            }
        }
    }
}
