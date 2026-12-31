// The rules a config must meet before anything opens (docs/DESIGN.md 4, 5). Validation collects every problem, each
// with the path to the offending field, so the page can show them all at once. Adapted from smgw's
// SMGCore/PolicyValidation.swift: one tier, checked at load and on every change, since a config is never migrated.

import Foundation

public struct ValidationIssue: Equatable, Sendable, CustomStringConvertible {
    /// Where, e.g. `services[notes].port`.
    public let path: String
    public let message: String

    public init(_ path: String, _ message: String) {
        self.path = path
        self.message = message
    }

    public var description: String { "\(path): \(message)" }
}

public struct ValidationError: Error, Equatable, CustomStringConvertible {
    /// The file or the thing checked: "config.json".
    public let what: String
    public let issues: [ValidationIssue]

    public init(what: String, issues: [ValidationIssue]) {
        self.what = what
        self.issues = issues
    }

    public var description: String { "\(what) is invalid: " + issues.map(\.description).joined(separator: "; ") }
}

public enum Ports {
    /// The admin page, on 127.0.0.1 and [::1].
    public static let ui = 9171
    /// The setup listener, open only during an enrollment, on the QR's address: 9171 too, in its second role. The two
    /// never share a socket: the admin page binds loopback only, the setup listener one trusted address.
    public static let setup = ui
    /// The home page's default port (docs/DESIGN.md 9).
    public static let home = 8443
    /// The device spikes' ports, kept clear so the spikes can run beside an install.
    public static let spikes = 47100...47400
    /// Service ports must be unprivileged: macOS lets a process without root bind one address only above 1023.
    public static let serviceRange = 1024...65535

    /// Whether a service may listen on `port`, given the home page's: unprivileged, and none of SLL's own.
    public static func isAllowedServicePort(_ port: Int, homePort: Int = home) -> Bool {
        serviceRange.contains(port) && port != ui && port != homePort && !spikes.contains(port)
    }

    /// "9171, 8443 or 47100 to 47400": how the messages name the ports a service can't have.
    static func reservedText(homePort: Int) -> String { "\(ui), \(homePort) or \(spikes.lowerBound) to \(spikes.upperBound)" }
}

/// How much a CA may vouch for (docs/DESIGN.md 4, 16).
public enum CACaps {
    /// No subnet wider than a /16, in a rule or a CA's ranges.
    public static let widestPrefix = 16
    /// At most 8 ranges per CA.
    public static let maxRanges = 8
}

extension Config {
    /// Every rule a config must meet. Returns no issues for a valid config.
    public func validationIssues() -> [ValidationIssue] {
        var issues: [ValidationIssue] = []
        func fail(_ path: String, _ message: String) { issues.append(ValidationIssue(path, message)) }

        if format != Config.currentFormat { fail("format", "is \"\(format)\", this version reads \"\(Config.currentFormat)\" only") }
        if !CertificateName.isSanitized(hostLabel) {
            fail("host_label", "must be 1 to 40 of A-Z a-z 0-9 space . _ -, with no leading or trailing space")
        }

        var ruleIDs = Set<String>()
        for (i, rule) in rules.enumerated() {
            let p = "rules[\(Identifier.isValid(rule.id) ? rule.id : String(i))]"
            if !Identifier.isValid(rule.id) { fail("\(p).id", "must be lowercase letters, digits and -, at most 32") }
            if !ruleIDs.insert(rule.id).inserted { fail("\(p).id", "is used twice") }
            issues += rule.validationIssues(path: p)
        }

        if !Ports.serviceRange.contains(homePort) || homePort == Ports.ui || Ports.spikes.contains(homePort) {
            fail("home_port", "\(homePort) can't be the home page's port: it must be 1024-65535, and not \(Ports.ui) or \(Ports.spikes.lowerBound) to \(Ports.spikes.upperBound)")
        }
        var serviceIDs = Set<String>()
        var ports: [Int: String] = [:]
        for (i, s) in services.enumerated() {
            let p = "services[\(Identifier.isValid(s.id) ? s.id : String(i))]"
            if !Identifier.isValid(s.id) { fail("\(p).id", "must be lowercase letters, digits and -, at most 32") }
            if !serviceIDs.insert(s.id).inserted { fail("\(p).id", "is used twice") }
            if !DisplayName.isValid(s.name) { fail("\(p).name", "must be 1 to 64 characters, with no control characters") }
            if !Ports.isAllowedServicePort(s.port, homePort: homePort) {
                fail("\(p).port", "\(s.port) can't be a service port: it must be 1024-65535, and not \(Ports.reservedText(homePort: homePort))")
            } else if let other = ports[s.port] {
                fail("\(p).port", "\(s.port) is already service \(other)'s")
            } else {
                ports[s.port] = s.id
            }
        }

        issues += caIssues()
        return issues
    }

    /// Throws `ValidationError` with every issue, or returns.
    public func validate() throws {
        let issues = validationIssues()
        if !issues.isEmpty { throw ValidationError(what: "config.json", issues: issues) }
    }

    /// The CAs' numbers and ranges, and the invariant that no address is covered by two active CAs.
    func caIssues() -> [ValidationIssue] {
        var issues: [ValidationIssue] = []
        if nextCANumber < 1 { issues.append(.init("next_ca_number", "must be 1 or more")) }
        var numbers = Set<Int>()
        for (i, ca) in cas.enumerated() {
            let p = "cas[\(ca.number >= 1 ? String(ca.number) : String(i))]"
            if ca.number < 1 { issues.append(.init("\(p).number", "must be 1 or more")) }
            if !numbers.insert(ca.number).inserted { issues.append(.init("\(p).number", "is used twice")) }
            if ca.number >= nextCANumber { issues.append(.init("\(p).number", "must be below next_ca_number \(nextCANumber)")) }
            if ca.ranges.isEmpty { issues.append(.init("\(p).ranges", "a CA names at least one subnet")) }
            if ca.ranges.count > CACaps.maxRanges {
                issues.append(.init("\(p).ranges", "a CA names at most \(CACaps.maxRanges) subnets, not \(ca.ranges.count)"))
            }
            for (j, range) in ca.ranges.enumerated() {
                if range.prefixLength < CACaps.widestPrefix {
                    issues.append(.init("\(p).ranges", "\(range) is wider than a /\(CACaps.widestPrefix)"))
                }
                if let other = ca.ranges[..<j].first(where: { $0.overlaps(range) }) {
                    issues.append(.init("\(p).ranges", "\(range) overlaps \(other)"))
                }
            }
        }
        let active = activeCAs
        for (i, a) in active.enumerated() {
            for b in active[..<i] {
                for range in a.ranges {
                    if let other = b.ranges.first(where: { $0.overlaps(range) }) {
                        issues.append(.init(
                            "cas[\(a.number)].ranges", "\(range) overlaps CA \(b.number)'s \(other): no address may be covered by two CAs"))
                    }
                }
            }
        }
        return issues
    }
}

extension NetworkRule {
    /// What ipconfig shows in place of the SSID on a macOS that hides it: no SSID at all.
    public static let redactedSSID = "<redacted>"

    /// What `ipconfig getsummary` reports as the security of a network anyone can join or impersonate, or one it
    /// can't name: a rule's `security` may match none of them. WEP's key can be recovered by anyone in range, so it
    /// counts as open.
    public static let openSecurity = ["NONE", "OPEN", "OWE", "WEP", "UNKNOWN", "UNRECOGNIZED"]

    /// A rule's `security`: one or more alternatives separated by `|`, each a substring the reported security must
    /// contain (`PSK|SAE`: WPA2 or WPA3 Personal, either side of a router's move between them).
    public var securityAlternatives: [String] {
        (security ?? "").split(separator: "|", omittingEmptySubsequences: false).map(String.init)
    }

    /// Whether `reported` (ipconfig's `Security`) meets this rule's `security`.
    public func securityMatches(_ reported: String) -> Bool {
        securityAlternatives.contains { !$0.isEmpty && reported.contains($0) }
    }

    /// Characters a rule's text may not hold: they don't show on the page as they are, so two rules could read the
    /// same there: control and format characters (zero-width, bidi), and every space but U+0020.
    static func hiddenCharacter(in s: String) -> Unicode.Scalar? {
        s.unicodeScalars.first { u in
            switch u.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned: return true
            case .spaceSeparator: return u != " "
            default: return false
            }
        }
    }

    func validationIssues(path p: String) -> [ValidationIssue] {
        var issues: [ValidationIssue] = []
        func need(_ present: Bool, _ key: String) {
            if !present { issues.append(.init("\(p).\(key)", "is required for a \(kind.rawValue) rule")) }
        }
        func forbid(_ present: Bool, _ key: String) {
            if present { issues.append(.init("\(p).\(key)", "doesn't apply to a \(kind.rawValue) rule")) }
        }
        // A rule that matches too much fails open, so each kind must state what identifies its network.
        switch kind {
        case .wifi:
            // The SSID alone can be spoofed; the security is what an evil twin must also match: it needs the network's
            // password for WPA2 or WPA3 Personal, and can't complete 802.1X at all.
            need(ssid.map { !$0.isEmpty } ?? false, "ssid")
            need(security.map { !$0.isEmpty } ?? false, "security")
            forbid(routerIn != nil, "router_in")
            forbid(routerMAC != nil, "router_mac")
            if ssid == Self.redactedSSID {
                issues.append(.init("\(p).ssid", "is what ipconfig shows when macOS hides the SSID, not the network's name"))
            }
            if let s = security, !s.isEmpty {
                for alt in securityAlternatives {
                    if alt.isEmpty || !alt.utf8.allSatisfy({ (0x41...0x5a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x5f }) {
                        issues.append(.init(
                            "\(p).security", "\"\(alt)\" isn't a security as ipconfig writes it (A-Z, 0-9, _), with | between alternatives"))
                    } else if let open = Self.openSecurity.first(where: { $0.contains(alt) }) {
                        issues.append(.init(
                            "\(p).security", "\"\(alt)\" matches \(open), an open network's security: anyone can make one with this SSID"))
                    }
                }
            }
        case .ethernet:
            need(routerIn != nil, "router_in")
            forbid(ssid != nil, "ssid")
            forbid(security != nil, "security")
            // A router block that holds the subnet says nothing more about the network than the subnet does.
            if let r = routerIn, r.contains(subnet) {
                issues.append(.init("\(p).router_in", "\(r) holds all of the subnet \(subnet), so it adds nothing: name the router itself, its /32"))
            }
            // Optional, so a rule from before it still loads: such a rule doesn't check the router's hardware address.
            if let m = routerMAC, !m.isStation {
                issues.append(.init(
                    "\(p).router_mac", "\(m) can't be a router's: " + (m.isZero ? "it is all zeros" : "it is a multicast or broadcast address")))
            }
        }
        for (key, value) in [("ssid", ssid), ("security", security), ("dhcp_domain", dhcpDomain)] {
            if let v = value, let u = Self.hiddenCharacter(in: v) {
                let code = "U+" + String(u.value, radix: 16, uppercase: true).leftPadded(to: 4)
                issues.append(.init("\(p).\(key)", "holds \(code), which the page can't show as it is"))
            }
        }
        if let d = dhcpDomain, d.isEmpty || d.contains(where: { $0.isWhitespace }) {
            issues.append(.init("\(p).dhcp_domain", "must be a domain name"))
        }
        if subnet.prefixLength < CACaps.widestPrefix {
            issues.append(.init("\(p).subnet", "\(subnet) is wider than a /\(CACaps.widestPrefix)"))
        }
        if let off = switchedOff {
            if off.isEmpty { issues.append(.init("\(p).switched_off", "names no interface: leave it out")) }
            if off.count > Self.maxSwitchedOff {
                issues.append(.init("\(p).switched_off", "names more than \(Self.maxSwitchedOff) interfaces"))
            }
            if let bad = off.first(where: { !Self.isInterfaceName($0) }) {
                issues.append(.init("\(p).switched_off", "\"\(bad.prefix(20))\" isn't an interface's name such as en0"))
            }
            if Set(off).count != off.count { issues.append(.init("\(p).switched_off", "names an interface twice")) }
        }
        return issues
    }
}

extension String {
    func leftPadded(to n: Int) -> String { count >= n ? self : String(repeating: "0", count: n - count) + self }
}
