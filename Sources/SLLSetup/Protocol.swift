// The protocol between the daemon and the setup app (docs/DESIGN.md 2, 6). Adapted from smgw's
// SMGApprove/Protocol.swift (37d8c24): one session kind, `enroll`, and nothing signed.
//
// The daemon runs its own installed executable, `/usr/local/libexec/secure-local-loophole/Secure Localhost
// Loophole.app/Contents/MacOS/loophole setup-window`, directly (never through `open`), with stdin and stdout as pipes
// and nothing else in argv: the setup window is the app bundle's main executable too, so the Touch ID sheet names the
// app. Both directions are
// JSON lines: one object per line, UTF-8, at most 64 KiB, every object with a `type`, keys sorted. Lines are read
// strictly both ways: an unknown key, a wrong `type`, a missing field, a field the event doesn't take, or a second
// object on a line is refused, never ignored.
//
//   daemon to app (stdin)                          app to daemon (stdout)
//   {"type":"enroll", ...}       first, once  ──►
//                                              ◄── after Touch ID: {"type":"started","code_sha256",address}
//                                                  or {"type":"error","error":<code>,"message"} and exit 1
//   {"type":"event","event":...} the steps    ──►
//                                              ◄── {"type":"event","event":"cancel"} or "address", from the window
//   {"type":"event","event":"redeemed",...}   ──►
//                                              ◄── {"type":"event","event":"approve"} or "reject": once, and only
//                                                  after "redeemed"; anything else out of turn ends the session
//   EOF, or "closed"             the end      ──►
//                                              ◄── {"type":"event","event":"closed","why"}, once, last; then it exits
//
// The code never crosses: the app sends only its SHA-256, and the device brings the code itself at redemption. Nothing
// is issued for a redemption until the user approves it in the window (docs/DESIGN.md 6).

import Foundation
import SLLCore

public enum SetupWire {
    /// The longest line either side accepts, without its `\n`.
    public static let maxLineBytes = 64 * 1024
    /// The setup window's command: `loophole setup-window`, its only argument.
    public static let command = "setup-window"

    /// One line: compact JSON with sorted keys and `/` unescaped, then `\n`.
    public static func encodeLine(_ value: some Encodable) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        var data = try encoder.encode(value)
        guard data.count <= maxLineBytes else { throw SetupAppError(.internal, "the line would be longer than 64 KiB") }
        data.append(0x0a)
        return data
    }

    /// One line, with or without its `\n`. Refuses anything longer than `maxLineBytes`, holding another line, or holding
    /// a second object after the first.
    public static func decodeLine<T: Decodable>(_ type: T.Type, from line: Data) throws(SetupAppError) -> T {
        var body = line
        if body.last == 0x0a { body.removeLast() }
        guard body.count <= maxLineBytes else { throw SetupAppError(.badRequest, "the line is longer than 64 KiB") }
        guard !body.contains(0x0a), !body.contains(0x0d) else { throw SetupAppError(.badRequest, "one JSON object per line") }
        do {
            return try JSONDecoder().decode(type, from: body)
        } catch let e as SetupAppError {
            throw e
        } catch {
            throw SetupAppError(.badRequest, describe(error))
        }
    }

    /// The `type` of a line, to pick what to decode it as.
    public static func type(of line: Data) throws(SetupAppError) -> String {
        try decodeLine(TypeOnly.self, from: line).type
    }

    private struct TypeOnly: Decodable { let type: String }

    /// A short account of a decoding error: the path and what was wrong, never the line's values.
    static func describe(_ error: any Error) -> String {
        func path(_ c: DecodingError.Context) -> String {
            let p = c.codingPath.map { $0.intValue.map { "[\($0)]" } ?? ".\($0.stringValue)" }.joined()
            return p.hasPrefix(".") ? String(p.dropFirst()) : p
        }
        guard let e = error as? DecodingError else { return "malformed line" }
        switch e {
        case .keyNotFound(let key, let c):
            let at = path(c)
            return "missing \(at.isEmpty ? "" : at + ".")\(key.stringValue)"
        case .typeMismatch(_, let c): return "wrong type at \(path(c))"
        case .valueNotFound(_, let c): return "null at \(path(c))"
        case .dataCorrupted(let c):
            let at = path(c)
            return at.isEmpty ? "not one JSON object" : "\(at): \(c.debugDescription)"
        @unknown default: return "malformed line"
        }
    }
}

// MARK: Strict decoding

struct WireKey: CodingKey {
    var stringValue: String
    var intValue: Int? { nil }
    init(_ s: String) { stringValue = s }
    init(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { nil }
}

extension Decoder {
    /// The object's keys, refusing any that isn't in `allowed`: a field this version doesn't know is refused, not
    /// dropped. With a `type`, that's checked first: another message is refused as such.
    func strictKeys(_ allowed: [String], type: String? = nil) throws -> KeyedDecodingContainer<WireKey> {
        let c = try container(keyedBy: WireKey.self)
        if let type { try c.expectType(type) }
        if let extra = c.allKeys.map(\.stringValue).sorted().first(where: { !allowed.contains($0) }) {
            throw DecodingError.dataCorrupted(
                .init(codingPath: codingPath + [WireKey(extra)], debugDescription: "unknown key \(extra)"))
        }
        return c
    }
}

extension KeyedDecodingContainer where Key == WireKey {
    func decode<T: Decodable>(_ key: String, as type: T.Type = T.self) throws -> T {
        try decode(T.self, forKey: WireKey(key))
    }

    /// Checks that `type` is `expected`.
    func expectType(_ expected: String) throws {
        let t = try decode(String.self, forKey: WireKey("type"))
        if t != expected {
            throw DecodingError.dataCorruptedError(
                forKey: WireKey("type"), in: self, debugDescription: "is \"\(t)\", expected \"\(expected)\"")
        }
    }

    /// Refuses a key the object may have, but not with this `event`: only `keys` are allowed.
    func allowOnly(_ keys: [String], forEvent event: String) throws {
        if let k = allKeys.map(\.stringValue).sorted().first(where: { !keys.contains($0) }) {
            throw DecodingError.dataCorruptedError(
                forKey: WireKey(k), in: self, debugDescription: "the \(event) event doesn't take \(k)")
        }
    }

    func check(_ ok: Bool, _ key: String, _ why: String) throws {
        if !ok { throw DecodingError.dataCorruptedError(forKey: WireKey(key), in: self, debugDescription: why) }
    }
}

extension KeyedEncodingContainer where Key == WireKey {
    mutating func encode(_ value: some Encodable, _ key: String) throws { try encode(value, forKey: WireKey(key)) }
}

// MARK: Daemon to app

/// The first line: start an enrollment. The app checks it, asks for Touch ID, makes the code, and shows the QR for
/// `address`.
public struct EnrollRequest: Codable, Equatable, Sendable {
    public static let type = "enroll"
    /// The most choices a request may offer.
    public static let maxChoices = 16
    /// How long the code may stay unredeemed, at most.
    public static let maxExpiresIn = 3600

    /// The CA covering a choice's address: the window shows it, so the user can compare its fingerprint with the
    /// device's.
    public struct CA: Codable, Equatable, Sendable {
        public var number: Int
        /// `Example MacBook Pro, SLL CA 1`, as the device's profile names it.
        public var name: String
        public var ranges: [IPv4CIDR]
        /// The CA certificate's SHA-256.
        public var sha256: SHA256Fingerprint

        public init(number: Int, name: String, ranges: [IPv4CIDR], sha256: SHA256Fingerprint) {
            self.number = number
            self.name = name
            self.ranges = ranges
            self.sha256 = sha256
        }

        static let keys = ["number", "name", "ranges", "sha256"]

        public init(from decoder: Decoder) throws {
            let c = try decoder.strictKeys(Self.keys)
            number = try c.decode("number")
            name = try c.decode("name")
            ranges = try c.decode("ranges")
            sha256 = try c.decode("sha256")
        }

        public func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: WireKey.self)
            try c.encode(number, "number")
            try c.encode(name, "name")
            try c.encode(ranges, "ranges")
            try c.encode(sha256, "sha256")
        }

        public func covers(_ a: IPv4Address) -> Bool { ranges.contains { $0.contains(a) } }
    }

    /// One address the QR may point at, with the words the window writes for it and the CA covering it.
    public struct Choice: Codable, Equatable, Sendable {
        public var address: IPv4Address
        /// `Office Wi-Fi (en0 · Wi-Fi)`, as SLLCore's InterfaceLabel writes it.
        public var label: String
        public var ca: CA

        public init(address: IPv4Address, label: String, ca: CA) {
            self.address = address
            self.label = label
            self.ca = ca
        }

        static let keys = ["address", "label", "ca"]

        public init(from decoder: Decoder) throws {
            let c = try decoder.strictKeys(Self.keys)
            address = try c.decode("address")
            label = try c.decode("label")
            ca = try c.decode("ca")
        }

        public func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: WireKey.self)
            try c.encode(address, "address")
            try c.encode(label, "label")
            try c.encode(ca, "ca")
        }
    }

    /// The host label, for the window's heading.
    public var hostLabel: String
    /// Where the setup listener opens first: one of `choices`.
    public var address: IPv4Address
    /// Seconds the code may stay unredeemed: the app closes the setup then.
    public var expiresIn: Int
    public var choices: [Choice]

    public init(hostLabel: String, address: IPv4Address, expiresIn: Int, choices: [Choice]) {
        self.hostLabel = hostLabel
        self.address = address
        self.expiresIn = expiresIn
        self.choices = choices
    }

    static let keys = ["type", "host_label", "address", "expires_in", "choices"]

    public init(from decoder: Decoder) throws {
        let c = try decoder.strictKeys(Self.keys, type: Self.type)
        hostLabel = try c.decode("host_label")
        address = try c.decode("address")
        expiresIn = try c.decode("expires_in")
        choices = try c.decode("choices")
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: WireKey.self)
        try c.encode(Self.type, "type")
        try c.encode(hostLabel, "host_label")
        try c.encode(address, "address")
        try c.encode(expiresIn, "expires_in")
        try c.encode(choices, "choices")
    }

    /// The choice for `a`, if offered.
    public func choice(_ a: IPv4Address) -> Choice? { choices.first { $0.address == a } }

    /// What decoding can't check: `address` is offered; each choice once, at an address the setup can listen on, under
    /// a CA covering it; one CA number means one CA; the strings aren't empty; the expiry is sane.
    public func validate() throws(SetupAppError) {
        func refuse(_ why: String) -> SetupAppError { SetupAppError(.badRequest, "the enroll request: \(why)") }
        guard !hostLabel.isEmpty else { throw refuse("host_label is empty") }
        guard (1...Self.maxExpiresIn).contains(expiresIn) else {
            throw refuse("expires_in must be 1 to \(Self.maxExpiresIn) seconds")
        }
        guard (1...Self.maxChoices).contains(choices.count) else {
            throw refuse("choices must hold 1 to \(Self.maxChoices) addresses")
        }
        guard Set(choices.map(\.address)).count == choices.count else { throw refuse("an address is offered twice") }
        guard choice(address) != nil else { throw refuse("address \(address) isn't one of the choices") }
        var cas: [Int: CA] = [:]
        for ch in choices {
            let a = ch.address
            guard a.value != 0, !a.isLoopback, !a.isLinkLocal, a.value != UInt32.max else {
                throw refuse("\(a) isn't an address the setup can listen on")
            }
            guard !ch.label.isEmpty else { throw refuse("the label of \(a) is empty") }
            guard ch.ca.number >= 1 else { throw refuse("a CA's number starts at 1") }
            guard !ch.ca.name.isEmpty else { throw refuse("CA \(ch.ca.number) has no name") }
            guard (1...CACaps.maxRanges).contains(ch.ca.ranges.count) else {
                throw refuse("CA \(ch.ca.number) must name 1 to \(CACaps.maxRanges) ranges")
            }
            guard ch.ca.covers(a) else { throw refuse("CA \(ch.ca.number) doesn't cover \(a)") }
            if let seen = cas[ch.ca.number], seen != ch.ca {
                throw refuse("CA \(ch.ca.number) is described two ways")
            }
            cas[ch.ca.number] = ch.ca
        }
    }
}

/// The daemon's news during the session, for the window's steps.
public enum DaemonEvent: Codable, Equatable, Sendable {
    /// The device downloaded the CA profile over plain HTTP.
    case caDownloaded
    /// The device's HTTPS probe succeeded: it trusts the CA.
    case caTrusted
    /// The code was redeemed by `name` (typed on the device), a `model`, from `from`. Nothing is issued yet: the window
    /// asks the user to approve or reject it. `caFrom` holds the addresses that downloaded the CA profile during this
    /// setup, at most `maxCAFrom`, in order: a redeemer not among them, or more than one, is worth a warning. The app
    /// drops the code.
    case redeemed(name: String, model: String, from: IPv4Address, caFrom: [IPv4Address])
    /// The device downloaded its identity profile.
    case profileFetched
    /// The new certificate's first request, on `port`.
    case enrolled(port: Int)
    /// The setup listens at this address now: after a move the app asked for, or to correct it.
    case address(IPv4Address)
    /// The daemon ended the setup, `why`.
    case closed(why: String)

    public static let type = "event"
    /// The most addresses `redeemed` names as having downloaded the CA profile.
    public static let maxCAFrom = 8

    public var name: String {
        switch self {
        case .caDownloaded: return "ca-downloaded"
        case .caTrusted: return "ca-trusted"
        case .redeemed: return "redeemed"
        case .profileFetched: return "profile-fetched"
        case .enrolled: return "enrolled"
        case .address: return "address"
        case .closed: return "closed"
        }
    }

    static let keys = ["type", "event", "name", "model", "from", "ca_from", "port", "address", "why"]

    public init(from decoder: Decoder) throws {
        let c = try decoder.strictKeys(Self.keys, type: Self.type)
        let event: String = try c.decode("event")
        func only(_ keys: String...) throws { try c.allowOnly(["type", "event"] + keys, forEvent: event) }
        switch event {
        case "ca-downloaded":
            try only()
            self = .caDownloaded
        case "ca-trusted":
            try only()
            self = .caTrusted
        case "redeemed":
            try only("name", "model", "from", "ca_from")
            let caFrom: [IPv4Address] = try c.decode("ca_from")
            try c.check(caFrom.count <= Self.maxCAFrom, "ca_from", "names more than \(Self.maxCAFrom) addresses")
            try c.check(Set(caFrom).count == caFrom.count, "ca_from", "names an address twice")
            self = .redeemed(
                name: try c.decode("name"), model: try c.decode("model"), from: try c.decode("from"), caFrom: caFrom)
        case "profile-fetched":
            try only()
            self = .profileFetched
        case "enrolled":
            try only("port")
            let port: Int = try c.decode("port")
            try c.check((1...65535).contains(port), "port", "isn't a TCP port")
            self = .enrolled(port: port)
        case "address":
            try only("address")
            self = .address(try c.decode("address"))
        case "closed":
            try only("why")
            self = .closed(why: try c.decode("why"))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: WireKey("event"), in: c, debugDescription: "no event \"\(event)\" goes to the setup app")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: WireKey.self)
        try c.encode(Self.type, "type")
        try c.encode(name, "event")
        switch self {
        case .caDownloaded, .caTrusted, .profileFetched: break
        case .redeemed(let name, let model, let from, let caFrom):
            try c.encode(name, "name")
            try c.encode(model, "model")
            try c.encode(from, "from")
            try c.encode(caFrom, "ca_from")
        case .enrolled(let port): try c.encode(port, "port")
        case .address(let a): try c.encode(a, "address")
        case .closed(let why): try c.encode(why, "why")
        }
    }
}

// MARK: App to daemon

/// After Touch ID: the code exists, and this is all the daemon gets of it.
public struct Started: Codable, Equatable, Sendable {
    public static let type = "started"
    /// What the daemon compares the device's code with, at redemption.
    public var codeSHA256: SHA256Fingerprint
    /// Where the QR points: the request's address.
    public var address: IPv4Address

    public init(codeSHA256: SHA256Fingerprint, address: IPv4Address) {
        self.codeSHA256 = codeSHA256
        self.address = address
    }

    static let keys = ["type", "code_sha256", "address"]

    public init(from decoder: Decoder) throws {
        let c = try decoder.strictKeys(Self.keys, type: Self.type)
        codeSHA256 = try c.decode("code_sha256")
        address = try c.decode("address")
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: WireKey.self)
        try c.encode(Self.type, "type")
        try c.encode(codeSHA256, "code_sha256")
        try c.encode(address, "address")
    }
}

/// What the app sends unasked, after `started`: the user's actions in the window, and the end.
public enum AppEvent: Codable, Equatable, Sendable {
    /// The user cancelled, or closed the window. `closed` follows.
    case cancel
    /// The user picked another choice, before redemption: move the setup listener there. The code stays the same.
    case address(IPv4Address)
    /// The user approved the redemption the daemon reported: the device may be listed and get its identity. Once, and
    /// only after `redeemed`.
    case approve
    /// The user rejected the redemption: nothing is issued, and the setup closes. Once, and only after `redeemed`;
    /// `closed` follows.
    case reject
    /// The session is over, `why`; the app exits. Sent once, last.
    case closed(why: String)

    public static let type = "event"

    public var name: String {
        switch self {
        case .cancel: return "cancel"
        case .address: return "address"
        case .approve: return "approve"
        case .reject: return "reject"
        case .closed: return "closed"
        }
    }

    /// The user's answer to a redemption: in turn only after `redeemed`, and only once.
    public var isDecision: Bool { self == .approve || self == .reject }

    static let keys = ["type", "event", "address", "why"]

    public init(from decoder: Decoder) throws {
        let c = try decoder.strictKeys(Self.keys, type: Self.type)
        let event: String = try c.decode("event")
        func only(_ keys: String...) throws { try c.allowOnly(["type", "event"] + keys, forEvent: event) }
        switch event {
        case "cancel":
            try only()
            self = .cancel
        case "address":
            try only("address")
            self = .address(try c.decode("address"))
        case "approve":
            try only()
            self = .approve
        case "reject":
            try only()
            self = .reject
        case "closed":
            try only("why")
            self = .closed(why: try c.decode("why"))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: WireKey("event"), in: c, debugDescription: "the setup app sends no event \"\(event)\"")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: WireKey.self)
        try c.encode(Self.type, "type")
        try c.encode(name, "event")
        switch self {
        case .cancel, .approve, .reject: break
        case .address(let a): try c.encode(a, "address")
        case .closed(let why): try c.encode(why, "why")
        }
    }
}

/// Why a setup didn't start, or ended badly. On the wire, the app's `error` line: `{"type":"error","error":<code>,
/// "message"}`, written instead of `started`, before it exits 1. The daemon's client also uses it for what goes wrong
/// on its side (a launch that fails, a malformed line, a timeout).
public struct SetupAppError: Error, Codable, Equatable, Sendable, CustomStringConvertible {
    /// Stable codes: the daemon maps them to the page's answers.
    public enum Code: String, Codable, Sendable, CaseIterable {
        /// The user declined, or authentication failed.
        case denied
        /// The user cancelled the sheet, or the system withdrew it.
        case cancelled
        /// Nobody answered within 60 s; or, on the daemon's side, the app didn't answer in time.
        case timedOut = "timed-out"
        /// No way to ask the user now: no password set, Touch ID locked out with no fallback, not interactive.
        case unavailable
        /// The request doesn't parse or validate.
        case badRequest = "bad-request"
        /// Not the root-owned installed copy; or, on the daemon's side, the app can't be started.
        case notInstalled = "not-installed"
        case `internal`
    }

    public static let type = "error"

    public let code: Code
    public let message: String

    public init(_ code: Code, _ message: String) {
        self.code = code
        self.message = message
    }

    public var description: String { "\(code.rawValue): \(message)" }

    static let keys = ["type", "error", "message"]

    public init(from decoder: Decoder) throws {
        let c = try decoder.strictKeys(Self.keys, type: Self.type)
        code = try c.decode("error")
        message = try c.decode("message")
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: WireKey.self)
        try c.encode(Self.type, "type")
        try c.encode(code, "error")
        try c.encode(message, "message")
    }
}

/// Every line the app writes.
public enum AppOutput: Equatable, Sendable {
    case started(Started)
    case event(AppEvent)
    case failure(SetupAppError)

    public func line() throws -> Data {
        switch self {
        case .started(let v): return try SetupWire.encodeLine(v)
        case .event(let v): return try SetupWire.encodeLine(v)
        case .failure(let v): return try SetupWire.encodeLine(v)
        }
    }

    /// The daemon's reading of a line.
    public static func decode(_ line: Data) throws(SetupAppError) -> AppOutput {
        switch try SetupWire.type(of: line) {
        case Started.type: return .started(try SetupWire.decodeLine(Started.self, from: line))
        case AppEvent.type: return .event(try SetupWire.decodeLine(AppEvent.self, from: line))
        case SetupAppError.type: return .failure(try SetupWire.decodeLine(SetupAppError.self, from: line))
        case let other: throw SetupAppError(.badRequest, "the setup app writes no \"\(other)\"")
        }
    }
}
