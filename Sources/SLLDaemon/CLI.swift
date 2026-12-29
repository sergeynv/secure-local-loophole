// `loophole`, the command (docs/DESIGN.md 2, 11): the daemon as the LaunchAgent runs it, and a few commands for the
// terminal. Installed as the main executable of the app bundle, `/usr/local/libexec/secure-local-loophole/Secure
// Localhost Loophole.app/Contents/MacOS/loophole` (InstallPaths.daemonExecutable). Adapted from smgw's
// SMGDaemon/CLI.swift: no init-ca, no policy commands, no developer mode.
//
//   loophole serve [-v]       the daemon (the LaunchAgent runs it, in the user's Aqua session)
//   loophole status [--json]  asks the daemon through 127.0.0.1:9171
//   loophole keys             reads each keychain item once, so the keychain's dialogs after a rebuild come up here
//   loophole selftest --sockets   the checks that need real sockets: options, pinning, TLS against the engine
//   loophole location-request [--out FILE]   macOS's Location prompt and a report; launched through LaunchServices
//   loophole version
//   loophole setup-window     not the CLI's: the window the daemon spawns (main hands it to SLLSetupWindow)

import Darwin
import Foundation
import SLLCore
import SLLSetup

public enum ExitCode: Int32, Sendable {
    case ok = 0
    case failure = 1
    case usage = 2
}

/// Where a command writes: the terminal, or a test's buffer.
public struct CLIOutput: Sendable {
    public var out: @Sendable (String) -> Void
    public var err: @Sendable (String) -> Void

    public init(out: @escaping @Sendable (String) -> Void, err: @escaping @Sendable (String) -> Void) {
        self.out = out
        self.err = err
    }

    public static let standard = CLIOutput(
        out: { FileHandle.standardOutput.write(Data($0.utf8)) }, err: { FileHandle.standardError.write(Data($0.utf8)) })

    func fail(_ message: String) -> ExitCode {
        err("loophole: \(message)\n")
        return .failure
    }
}

public enum CLICommand: Equatable, Sendable {
    case serve(verbose: Bool)
    case status(json: Bool)
    case keys
    case selftest
    case locationRequest(out: String?)
    case version
    case help
}

public struct UsageError: Error, Equatable, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}

public enum CLI {
    public static let usage = """
        usage: loophole <command>

          serve [-v]        run the daemon (the LaunchAgent does this); -v also writes the log to stderr
          status [--json]   what the daemon says, through 127.0.0.1:9171
          keys              read each keychain item once, so its dialog comes up here rather than later
          selftest --sockets  the checks that need real sockets: socket options, listeners pinned to the trusted
                            interfaces, TLS against the engine with openssl s_client; opens test listeners for a moment
          location-request [--out FILE]
                            asks for Location (macOS's prompt) and writes what it found; it works only when launched
                            through LaunchServices: open -W -n <the app> --args location-request
          version           the version

        Installed as \(InstallPaths.daemonExecutable)

        """

    /// Whether this process is the setup window, `loophole setup-window`, which the daemon spawns for an enrollment:
    /// main hands it to SLLSetupWindow before anything else, so the CLI never parses it.
    public static func isSetupWindow(_ arguments: [String]) -> Bool { arguments.first == SetupWire.command }

    public static func parse(_ arguments: [String]) -> Result<CLICommand, UsageError> {
        guard let command = arguments.first else { return .failure(UsageError("no command")) }
        let rest = Array(arguments.dropFirst())
        func flags(_ allowed: Set<String>) -> Result<Set<String>, UsageError> {
            let given = Set(rest)
            guard given.count == rest.count, given.isSubset(of: allowed) else {
                return .failure(UsageError("\(command) takes \(allowed.isEmpty ? "no arguments" : allowed.sorted().joined(separator: ", "))"))
            }
            return .success(given)
        }
        switch command {
        case "serve": return flags(["-v"]).map { .serve(verbose: $0.contains("-v")) }
        case "status": return flags(["--json"]).map { .status(json: $0.contains("--json")) }
        case "keys": return flags([]).map { _ in .keys }
        case "selftest":
            // The flag says what it does: it opens sockets, which the rest of the commands never do.
            guard rest == ["--sockets"] else { return .failure(UsageError("selftest takes --sockets: it opens test listeners")) }
            return .success(.selftest)
        case LocationRequestCommand.name: return LocationRequestCommand.parse(rest).map { .locationRequest(out: $0) }
        case "version", "--version": return flags([]).map { _ in .version }
        case "help", "-h", "--help": return .success(.help)
        default: return .failure(UsageError("unknown command \(command)"))
        }
    }

    /// `loophole <arguments>`, without the program's name.
    public static func main(_ arguments: [String], io: CLIOutput = .standard) async -> Int32 {
        switch parse(arguments) {
        case .failure(let e):
            io.err("loophole: \(e)\n\n" + usage)
            return ExitCode.usage.rawValue
        case .success(let command):
            if let refusal = rootRefusal(command, uid: getuid(), euid: geteuid()) { return io.fail(refusal).rawValue }
            return await run(command, io: io).rawValue
        }
    }

    public static func run(_ command: CLICommand, io: CLIOutput = .standard) async -> ExitCode {
        switch command {
        case .help:
            io.out(usage)
            return .ok
        case .version:
            io.out("loophole \(DaemonIdentity.version)\n")
            return .ok
        case .serve(let verbose):
            return await Serve.run(verbose: verbose, io: io)
        case .status(let json):
            return await StatusCommand(paths: try? StatePaths.forCurrentUser()).run(json: json, io: io)
        case .keys:
            return await KeysCommand.run(io: io)
        case .selftest:
            return await Selftest.run(io: io)
        case .locationRequest(let out):
            return await LocationRequestCommand.run(out: out, io: io)
        }
    }

    /// The daemon and its keys belong to the user: as root, `loophole` would make a root-owned state folder and
    /// keychain items no one else can use.
    static func rootRefusal(_ command: CLICommand, uid: uid_t, euid: uid_t) -> String? {
        switch command {
        case .help, .version: return nil
        default: return uid == 0 || euid == 0 ? "run it as yourself, not as root" : nil
        }
    }
}

/// `loophole keys`: each keychain item config.json names (the device signer's, every CA's), read once. After a
/// rebuild the keychain asks for the login password once per item: install.sh runs this, so the dialogs come up in
/// front of the terminal that ran it, not later from the LaunchAgent. Reads only; makes nothing.
enum KeysCommand {
    static func run(io: CLIOutput, keys: any KeyStore = KeychainKeyStore(), paths: StatePaths? = try? StatePaths.forCurrentUser())
        async -> ExitCode
    {
        var accounts: [KeyAccount] = [.deviceSigning]
        if let paths {
            do {
                if let config = try StateStore(paths: paths).readConfig() {
                    accounts += config.cas.map { .ca($0.number) }
                }
            } catch {
                return io.fail("config.json can't be read: \(error)")
            }
        }
        var failed = false
        for account in accounts {
            do {
                let key = try keys.load(account)
                io.out("\(account.account): \(key == nil ? "none yet" : "ok")\n")
            } catch {
                failed = true
                io.out("\(account.account): \(error)\n")
            }
        }
        return failed ? .failure : .ok
    }
}
