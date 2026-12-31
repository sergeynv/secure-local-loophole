// `loophole status [--json]` (docs/DESIGN.md 8): read-only and quick, since install.sh polls it while the daemon
// starts. Adapted from smgw's SMGDaemon/Status.swift, cut down: no socket counts (the sockets are scanned only when
// the page asks), no policy, no approver.
//
//   1. GET /api/v1/state from 127.0.0.1:9171: the answer within 3 s
//   2. answering: exit 0, whatever the daemon's state: its health, then the networks, home, the services, the CAs,
//      the devices and an open setup, one line each; --json passes the state through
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
        let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        io.out(Self.report(object).map(Self.clean).joined(separator: "\n") + "\n")
        return .ok
    }

    /// The state as a few lines: health first, then what's trusted, open and enrolled.
    static func report(_ s: [String: Any]) -> [String] {
        let health = s["health"] as? [String: Any]
        let state = health?["state"] as? String ?? "answering"
        let reason = (health?["reason"] as? String).map { ": " + $0 } ?? ""
        var out = ["loophole \(DaemonIdentity.version), on 127.0.0.1:9171: \(state)\(reason)"]
        if let label = s["host_label"] as? String { out.append("  host label: \(label)") }
        for n in s["notices"] as? [String] ?? [] { out.append("  ! \(n)") }
        for i in s["interfaces"] as? [[String: Any]] ?? [] {
            guard let facts = InterfaceFacts(json: i) else { continue }
            let trusted = i["trusted"] as? Bool ?? false
            var line = InterfaceLabel.trustLine(facts, trusted: trusted, reason: i["reason"] as? String ?? "")
            if let why = i["unusable"] as? String { line += "; nothing opens there: \(why)" }
            if i["switched_off"] as? Bool == true { line += "; SLL is switched off there" }
            out.append("  network: \(line)")
        }
        if let home = s["home"] as? [String: Any], let port = home["port"] as? Int {
            out.append("  home: " + describe(home["state"] as? [String: Any], port: port, urls: true))
        }
        for v in s["services"] as? [[String: Any]] ?? [] {
            let name = v["name"] as? String ?? "?"
            let port = v["port"] as? Int ?? 0
            let ws = v["websocket"] as? Bool == true ? ", WebSockets allowed" : ""
            out.append("  service \(name) (\(port)): " + describe(v["state"] as? [String: Any], port: port, urls: false) + ws)
        }
        for l in s["listeners"] as? [[String: Any]] ?? [] where l["status"] as? String != "open" {
            out.append(
                "  listener \(l["status"] as? String ?? "?"): \(l["service"] as? String ?? "?") on \(l["address"] as? String ?? "?"):"
                    + "\(l["port"] as? Int ?? 0): \(l["reason"] as? String ?? "")")
        }
        for c in s["cas"] as? [[String: Any]] ?? [] {
            let n = c["number"] as? Int ?? 0
            let ranges = (c["ranges"] as? [String] ?? []).joined(separator: ", ")
            var line = "  CA \(n): \(ranges)"
            if c["retired"] as? Bool == true { line += " (retired)" }
            if let sha = c["sha256"] as? String { line += ", SHA-256 \(sha.prefix(16))…" }
            if let problem = c["problem"] as? String { line += "; can't be used: \(problem)" }
            out.append(line)
        }
        let devices = s["devices"] as? [[String: Any]] ?? []
        if !devices.isEmpty || s["health"] != nil {
            let names = devices.compactMap { $0["name"] as? String }
            out.append("  devices: \(devices.count)" + (names.isEmpty ? "" : " (\(names.joined(separator: ", ")))"))
        }
        if let setup = s["setup"] as? [String: Any] {
            let closed = (setup["closed"] as? String).map { ", closed: \($0)" } ?? ""
            out.append("  setup: \(setup["stage"] as? String ?? "?") on \(setup["address"] as? String ?? "?")\(closed)")
        }
        return out
    }

    /// "on at 10.20.30.15, 10.20.40.15", "off", "waiting: the Mac isn't on a trusted network now"; home's as links.
    static func describe(_ state: [String: Any]?, port: Int, urls: Bool) -> String {
        switch state?["state"] as? String {
        case "live":
            let addresses = state?["addresses"] as? [String] ?? []
            return urls ? addresses.map { "https://\($0):\(port)/" }.joined(separator: ", ") : "on at " + addresses.joined(separator: ", ")
        case "waiting": return "waiting: \(state?["reason"] as? String ?? "")"
        case "off": return "off"
        default: return "?"
        }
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
