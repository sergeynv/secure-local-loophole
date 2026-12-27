// `ipconfig getsummary <if>` (docs/DESIGN.md 4): the one source that shows a Wi-Fi interface's SSID without
// Location permission, even sandboxed, along with its IPv4 configuration and the DHCP server's options.
//
// It prints a CFDictionary-style tree, two spaces of indentation per level:
//
//     <dictionary> {
//       IPv4 : <array> {
//         0 : <dictionary> {
//           Addresses : <array> {
//             0 : 192.168.1.20
//           }
//           DHCP : <dictionary> {
//             Packet : op = BOOTREPLY
//     htype = 1                          <- the DHCP packet's own lines, unindented, up to a blank line
//     ...
//     domain_name (string): home.arpa
//     end (none):
//
//             State : BOUND
//           }
//     ...
//       SSID : Home Wi-Fi
//       Security : WPA2_PSK
//     }
//
// Parsed strictly, because some of what it prints comes from the network: the SSID and every DHCP option. A string
// with a newline in it could forge a line. So entries count only at their exact indentation, a key seen twice in one
// dictionary is an error (a forged `Security : WPA2_PSK` can't override the real one), and any error makes the
// interface untrusted: fail closed. Copied from smgw's SMGNet/IPConfigSummary.swift.

import Foundation
import SLLCore

/// A node of the printed tree.
public indirect enum SummaryNode: Equatable, Sendable {
    case scalar(String)
    case array([SummaryNode])
    case dictionary([String: SummaryNode])

    public subscript(key: String) -> SummaryNode? {
        if case .dictionary(let d) = self { return d[key] }
        return nil
    }

    public var scalar: String? {
        if case .scalar(let s) = self { return s }
        return nil
    }

    public var array: [SummaryNode]? {
        if case .array(let a) = self { return a }
        return nil
    }
}

public enum SummaryParseError: Error, Equatable, CustomStringConvertible {
    case notADictionary
    /// A line that is neither an entry at the current depth, a closing brace, nor the continuation of a value.
    case unexpectedLine(Int)
    case duplicateKey(line: Int, key: String)
    case badArrayIndex(line: Int)
    case unterminated
    case trailingText(Int)
    /// A value that should be an address, a list or a dictionary isn't one.
    case badValue(key: String)

    public var description: String {
        switch self {
        case .notADictionary: return "the summary doesn't start with a dictionary"
        case .unexpectedLine(let n): return "line \(n) of the summary isn't understood"
        case .duplicateKey(let n, let key): return "line \(n) of the summary repeats \(key)"
        case .badArrayIndex(let n): return "line \(n) of the summary has an array entry out of order"
        case .unterminated: return "the summary ends inside a dictionary"
        case .trailingText(let n): return "line \(n) of the summary follows its end"
        case .badValue(let key): return "the summary's \(key) isn't what it should be"
        }
    }
}

public enum SummaryParser {
    private final class Frame {
        let isArray: Bool
        let key: String?
        var dictionary: [String: SummaryNode] = [:]
        var order: [String] = []
        var items: [SummaryNode] = []
        init(isArray: Bool, key: String?) {
            self.isArray = isArray
            self.key = key
        }
        var node: SummaryNode { isArray ? .array(items) : .dictionary(dictionary) }
    }

    public static func parse(_ text: String) throws -> SummaryNode {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map { line -> Substring in
            line.last == "\r" ? line.dropLast() : line
        }
        var i = 0
        while i < lines.count, lines[i].allSatisfy({ $0 == " " }) { i += 1 }
        guard i < lines.count, lines[i] == "<dictionary> {" else { throw SummaryParseError.notADictionary }

        var stack = [Frame(isArray: false, key: nil)]
        var root: SummaryNode?
        /// The scalar a continuation line extends: its frame and key.
        var continuing: (frame: Frame, key: String)?

        func add(_ node: SummaryNode, key: String, to frame: Frame, line: Int) throws {
            if frame.isArray {
                guard key == String(frame.items.count) else { throw SummaryParseError.badArrayIndex(line: line) }
                frame.items.append(node)
            } else {
                guard frame.dictionary[key] == nil else { throw SummaryParseError.duplicateKey(line: line, key: key) }
                frame.dictionary[key] = node
                frame.order.append(key)
            }
        }

        i += 1
        while i < lines.count {
            let line = lines[i]
            let number = i + 1
            i += 1
            guard let top = stack.last else {
                if line.allSatisfy({ $0 == " " }) { continue }
                throw SummaryParseError.trailingText(number)
            }
            let depth = stack.count
            let indent = line.prefix { $0 == " " }.count
            let body = line.dropFirst(indent)

            if indent == 2 * (depth - 1), body == "}" {
                stack.removeLast()
                continuing = nil
                if let parent = stack.last {
                    try add(top.node, key: top.key ?? "", to: parent, line: number)
                } else {
                    root = top.node
                }
                continue
            }
            if indent == 2 * depth, let sep = body.range(of: " : ") {
                let key = String(body[..<sep.lowerBound].reversed().drop { $0 == " " }.reversed())
                if !key.isEmpty, !key.contains(" : ") {
                    let value = String(body[sep.upperBound...])
                    switch value {
                    case "<dictionary> {":
                        stack.append(Frame(isArray: false, key: key))
                        continuing = nil
                    case "<array> {":
                        stack.append(Frame(isArray: true, key: key))
                        continuing = nil
                    default:
                        try add(.scalar(value), key: key, to: top, line: number)
                        continuing = top.isArray ? nil : (top, key)
                    }
                    continue
                }
            }
            // Anything else continues the last scalar (the DHCP packet's lines), or is an error.
            guard let (frame, key) = continuing, case .scalar(let s)? = frame.dictionary[key] else {
                throw SummaryParseError.unexpectedLine(number)
            }
            frame.dictionary[key] = .scalar(s + "\n" + line)
        }
        guard stack.isEmpty, let root else { throw SummaryParseError.unterminated }
        return root
    }
}

/// What SLL needs from one `ipconfig getsummary`.
public struct IPConfigSummary: Equatable, Sendable {
    /// `WiFi`, `Ethernet`, ...
    public var interfaceType: String?
    public var ssid: String?
    public var security: String?
    public var linkActive: Bool?
    /// One per IPv4 configuration of the interface, in order: DHCP, LinkLocal, Manual, ...
    public var ipv4: [IPv4Config]

    public struct IPv4Config: Equatable, Sendable {
        /// `DHCP`, `LinkLocal`, `Manual`, `INFORM`, `BOOTP`.
        public var configMethod: String?
        public var addresses: [IPv4Address]
        public var subnetMasks: [IPv4Address]
        public var router: IPv4Address?
        public var isPublished: Bool
        public var dhcp: DHCPState?
        /// The service it configures: its IPv4 state in the dynamic store, with the network signature, is
        /// `State:/Network/Service/<ServiceID>/IPv4` (RouterHardwareAddress.swift).
        public var serviceID: String?

        public init(
            configMethod: String?, addresses: [IPv4Address] = [], subnetMasks: [IPv4Address] = [],
            router: IPv4Address? = nil, isPublished: Bool = false, dhcp: DHCPState? = nil, serviceID: String? = nil
        ) {
            self.configMethod = configMethod
            self.addresses = addresses
            self.subnetMasks = subnetMasks
            self.router = router
            self.isPublished = isPublished
            self.dhcp = dhcp
            self.serviceID = serviceID
        }
    }

    public struct DHCPState: Equatable, Sendable {
        /// `BOUND`, `RENEW`, `REBIND`, `INIT`, `INACTIVE`, ...
        public var state: String?
        /// From the last packet the server sent; nil when there's none.
        public var options: DHCPOptions?

        public init(state: String?, options: DHCPOptions?) {
            self.state = state
            self.options = options
        }

        /// The lease is held: its address and options are the server's word right now.
        public var isLeaseHeld: Bool {
            ["BOUND", "RENEW", "REBIND"].contains(state ?? "") && options?.messageType == "ACK"
        }
    }

    public struct DHCPOptions: Equatable, Sendable {
        /// `ACK`, `OFFER`, `NAK`, ...
        public var messageType: String?
        public var serverIdentifier: IPv4Address?
        public var subnetMask: IPv4Address?
        public var routers: [IPv4Address]
        public var domainName: String?

        public init(
            messageType: String? = nil, serverIdentifier: IPv4Address? = nil, subnetMask: IPv4Address? = nil,
            routers: [IPv4Address] = [], domainName: String? = nil
        ) {
            self.messageType = messageType
            self.serverIdentifier = serverIdentifier
            self.subnetMask = subnetMask
            self.routers = routers
            self.domainName = domainName
        }
    }

    public init(
        interfaceType: String?, ssid: String? = nil, security: String? = nil, linkActive: Bool? = nil,
        ipv4: [IPv4Config] = []
    ) {
        self.interfaceType = interfaceType
        self.ssid = ssid
        self.security = security
        self.linkActive = linkActive
        self.ipv4 = ipv4
    }

    /// Parses the output of `ipconfig getsummary <if>`. Throws on anything malformed.
    public init(parsing text: String) throws {
        let root = try SummaryParser.parse(text)
        interfaceType = try Self.string(root, "InterfaceType")
        ssid = try Self.string(root, "SSID")
        // Some macOS releases print this in place of the SSID unless `ipconfig setverbose 1` was run: no SSID at all,
        // never a name a rule could match.
        if ssid == NetworkRule.redactedSSID { ssid = nil }
        security = try Self.string(root, "Security")
        linkActive = try Self.bool(root, "LinkStatusActive")
        ipv4 = []
        if let list = root["IPv4"] {
            guard let items = list.array else { throw SummaryParseError.badValue(key: "IPv4") }
            ipv4 = try items.map(Self.ipv4Config)
        }
    }

    private static func ipv4Config(_ node: SummaryNode) throws -> IPv4Config {
        guard case .dictionary = node else { throw SummaryParseError.badValue(key: "IPv4") }
        var c = IPv4Config(configMethod: try string(node, "ConfigMethod"))
        c.addresses = try addresses(node, "Addresses")
        c.subnetMasks = try addresses(node, "SubnetMasks")
        c.router = try string(node, "Router").map { try address($0, "Router") }
        c.isPublished = try bool(node, "IsPublished") ?? false
        c.serviceID = try string(node, "ServiceID")
        if let dhcp = node["DHCP"] {
            guard case .dictionary = dhcp else { throw SummaryParseError.badValue(key: "DHCP") }
            c.dhcp = DHCPState(
                state: try string(dhcp, "State"), options: try string(dhcp, "Packet").map(Self.packetOptions))
        }
        return c
    }

    private static func string(_ node: SummaryNode, _ key: String) throws -> String? {
        guard let v = node[key] else { return nil }
        guard let s = v.scalar else { throw SummaryParseError.badValue(key: key) }
        return s
    }

    private static func bool(_ node: SummaryNode, _ key: String) throws -> Bool? {
        switch try string(node, key) {
        case nil: return nil
        case "TRUE": return true
        case "FALSE": return false
        default: throw SummaryParseError.badValue(key: key)
        }
    }

    private static func address(_ s: String, _ key: String) throws -> IPv4Address {
        do { return try IPv4Address(s) } catch { throw SummaryParseError.badValue(key: key) }
    }

    private static func addresses(_ node: SummaryNode, _ key: String) throws -> [IPv4Address] {
        guard let v = node[key] else { return [] }
        guard let items = v.array else { throw SummaryParseError.badValue(key: key) }
        return try items.map { item in
            guard let s = item.scalar else { throw SummaryParseError.badValue(key: key) }
            return try address(s, key)
        }
    }

    /// The options of the printed packet, from the lines after `options:`, each `name (type): value`. The ones used
    /// here may appear once only.
    static func packetOptions(_ packet: String) throws -> DHCPOptions {
        var o = DHCPOptions()
        var seen = Set<String>()
        var inOptions = false
        for raw in packet.split(separator: "\n", omittingEmptySubsequences: false) {
            if !inOptions {
                if raw == "options:" { inOptions = true }
                continue
            }
            guard let open = raw.range(of: " ("), let close = raw.range(of: "): ", range: open.upperBound..<raw.endIndex)
                ?? (raw.hasSuffix("):") ? raw.range(of: "):", options: .backwards) : nil)
            else { continue }
            let name = String(raw[..<open.lowerBound])
            let value = String(raw[close.upperBound...])
            let used = ["dhcp_message_type", "server_identifier", "subnet_mask", "router", "domain_name"]
            guard used.contains(name) else { continue }
            guard seen.insert(name).inserted else { throw SummaryParseError.badValue(key: "DHCP option \(name)") }
            switch name {
            case "dhcp_message_type":
                o.messageType = value.split(separator: " ").first.map(String.init)
            case "server_identifier":
                o.serverIdentifier = try address(value, "DHCP option \(name)")
            case "subnet_mask":
                o.subnetMask = try address(value, "DHCP option \(name)")
            case "router":
                guard value.hasPrefix("{"), value.hasSuffix("}") else { throw SummaryParseError.badValue(key: "DHCP option router") }
                o.routers = try value.dropFirst().dropLast().split(separator: ",").map {
                    try address($0.trimmingCharacters(in: .whitespaces), "DHCP option router")
                }
            case "domain_name":
                o.domainName = value
            default:
                break
            }
        }
        return o
    }
}
