// `loophole status [--json]` (docs/DESIGN.md 8): read-only and quick, since install.sh polls it while the daemon
// starts. Adapted from smgw's SMGDaemon/Status.swift, cut down until the state's JSON exists (docs/PLAN.md step 8,
// which adds the full report).
//
//   1. GET /api/v1/state from 127.0.0.1:9171: the answer within 3 s
//   2. answering: exit 0, whatever the daemon's state, with its health; --json passes the state through
//      not answering: exit 1, with the log's last lines
//
// It never opens a keychain item, and strips control characters from whatever it prints from the daemon or the log:
// both are within reach of any process running as the user.

import Foundation
import SLLCore

public struct StatusCommand: Sendable {
    public var logFile: URL?
    public var daemonState: @Sendable () async -> Data?

    public init(paths: StatePaths?) {
        logFile = paths?.log
        daemonState = { await StatusCommand.fetch() }
    }

    public func run(json: Bool, io: CLIOutput) async -> ExitCode {
        guard let data = await daemonState() else {
            var lines = ["loophole \(DaemonIdentity.version): not answering on 127.0.0.1:9171"]
            if let logFile {
                let tail = GatewayLog.tailText(of: logFile, bytes: 16 * 1024)?.split(separator: "\n").suffix(5) ?? []
                if !tail.isEmpty {
                    lines.append("the log's last lines (\(logFile.path)):")
                    lines += tail.map { "  " + Self.clean(String($0)) }
                }
            }
            io.out(lines.joined(separator: "\n") + "\n")
            return .failure
        }
        if json {
            io.out(Self.clean(String(decoding: data, as: UTF8.self)) + "\n")
            return .ok
        }
        let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let health = object?["health"] as? [String: Any]
        let state = (health?["state"] as? String).map(Self.clean) ?? "answering"
        let reason = (health?["reason"] as? String).map { ": " + Self.clean($0) } ?? ""
        io.out("loophole \(DaemonIdentity.version), on 127.0.0.1:9171: \(state)\(reason)\n")
        return .ok
    }

    /// The daemon's state, or nil if it doesn't answer within 3 s.
    static func fetch() async -> Data? {
        var request = URLRequest(url: URL(string: "http://127.0.0.1:9171/api/v1/state")!)
        request.timeoutInterval = 3
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForResource = 3
        configuration.connectionProxyDictionary = [:]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        guard let (data, response) = try? await session.data(for: request),
            (response as? HTTPURLResponse)?.statusCode == 200
        else { return nil }
        return data
    }

    /// Control characters as spaces.
    static func clean(_ s: String) -> String {
        String(s.unicodeScalars.map { $0.value < 0x20 && $0 != "\n" || $0.value == 0x7f ? " " : Character($0) })
    }
}
