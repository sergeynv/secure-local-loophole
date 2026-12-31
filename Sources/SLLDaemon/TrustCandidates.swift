// What Trust a network offers (docs/DESIGN.md 4), as a pure function: each Wi-Fi and Ethernet interface with an address
// that isn't trusted yet, and the rule its network gets, read from what the interface reports, never typed. Ported
// from smgw's web/ui/model/networks.js (`trustOffers`, `ruleSecurity`, `suggestNetworkID`), which the daemon now
// decides itself.
//
//   Wi-Fi     the SSID, the security class (PSK|SAE for WPA2 or WPA3 Personal, 8021X), the subnet
//   Ethernet  the router's /32 and hardware address, the subnet; the DHCP domain, when DHCP gave one. Not the DHCP
//             server: an office's redundant servers take turns, and a renewal from the other one would close every
//             port (docs/DESIGN.md 4)
//   never     open or WEP Wi-Fi, no SSID (macOS hides it until the app may use Location, on releases before 26),
//             no router, a router whose hardware address isn't known yet, a subnet wider than /16, an interface
//             SLLNet can't vouch for

import Foundation
import SLLAdmin
import SLLCore
import SLLNet

public enum TrustCandidates {
    /// What an Ethernet rule can't tell apart, and what stops it matching, said beside it.
    public static let ethernetLimit = "An Ethernet rule identifies this network, it doesn't authenticate it: the subnet, "
        + "the router's address and hardware address and the domain are all anyone needs to copy it, and the device "
        + "certificate still guards every port. A new router stops it matching: then trust the network again."

    /// The `security` a Wi-Fi rule keeps for what ipconfig reports, or why there's none: a password network's,
    /// whichever of WPA2 or WPA3 Personal it uses now (`PSK|SAE`, so a router moving between them stays trusted);
    /// 802.1X's; another as reported; none for an open network, which can't be trusted.
    public static func security(_ reported: String?) -> (security: String?, problem: String?) {
        let s = reported ?? ""
        if s.isEmpty || NetworkRule.openSecurity.contains(where: { $0.contains(s) || s.contains($0) }) {
            return (nil, "an open network (security \(s.isEmpty ? "unknown" : s)): anyone can broadcast one with this name")
        }
        if s.contains("8021X") { return ("8021X", nil) }
        if s.contains("PSK") || s.contains("SAE") { return ("PSK|SAE", nil) }
        return (s, nil)
    }

    /// Why a Wi-Fi interface has no name to trust when macOS hides it, by what Location says (docs/DESIGN.md 4).
    public static func hiddenName(_ location: LocationAuthorization) -> String {
        let settings = "System Settings › Privacy & Security › Location Services"
        switch location {
        case .unknown, .notDetermined:
            return "macOS hides this Wi-Fi's name (SSID) until Secure Localhost Loophole may use Location: allow it "
                + "when macOS asks, or from Networks"
        case .authorized: return "macOS hides this Wi-Fi's name (SSID), even with Location allowed"
        case .denied:
            return "macOS hides this Wi-Fi's name (SSID): Location is off for Secure Localhost Loophole; turn it on "
                + "in \(settings)"
        case .restricted: return "macOS hides this Wi-Fi's name (SSID), and Location is restricted on this Mac"
        case .off: return "macOS hides this Wi-Fi's name (SSID): Location Services are off; turn them on in \(settings)"
        }
    }

    /// Every interface Trust a network lists, by BSD name, each with its rule or why it can't have one. `location`
    /// words why a hidden Wi-Fi name can't be read.
    public static func candidates(
        _ observations: [InterfaceObservation], config: Config, location: LocationAuthorization = .unknown
    ) -> [TrustCandidate] {
        var taken = Set(config.rules.map(\.id))
        var out: [TrustCandidate] = []
        for o in observations.sorted(by: { $0.bsdName < $1.bsdName }) {
            guard o.kind == .wifi || o.kind == .ethernet, let address = o.ipv4, !address.isLinkLocal, !address.isLoopback,
                let subnet = o.subnet
            else { continue }
            let verdict = config.trust(of: o)
            guard !verdict.isTrusted else { continue }
            let kind: NetworkKind = o.kind == .wifi ? .wifi : .ethernet
            let label = InterfaceLabel.text(InterfaceFacts(o, verdict))
            var rule: NetworkRule?
            var problem: String?
            var warning: String?
            if let why = o.excludedReason {
                problem = why
            } else if o.index == nil {
                problem = "it has no interface index to pin a listener to"
            } else if subnet.prefixLength < CACaps.widestPrefix {
                problem = "its subnet \(subnet) is wider than a /\(CACaps.widestPrefix): a CA naming it could vouch for too much"
            } else {
                let id = suggestID(o, taken: taken)
                switch kind {
                case .wifi:
                    if let ssid = o.ssid, !ssid.isEmpty, ssid != NetworkRule.redactedSSID {
                        let s = security(o.security)
                        if let p = s.problem {
                            problem = "“\(ssid)” is \(p)"
                        } else {
                            rule = NetworkRule(id: id, kind: .wifi, subnet: subnet, ssid: ssid, security: s.security)
                        }
                    } else {
                        problem = o.ssidHidden ? hiddenName(location) : "macOS doesn't report this Wi-Fi's name (SSID)"
                    }
                case .ethernet:
                    if let router = o.router, let routerIn = try? IPv4CIDR(network: router, prefixLength: 32) {
                        if let mac = o.routerMAC {
                            let domain = o.viaDHCP ? o.dhcpDomain.flatMap(plainDomain) : nil
                            rule = NetworkRule(
                                id: id, kind: .ethernet, subnet: subnet, routerIn: routerIn, routerMAC: mac, dhcpDomain: domain)
                            warning = ethernetLimit
                        } else {
                            problem = "its router's hardware address isn't known yet: look again in a moment"
                        }
                    } else {
                        problem = "it reports no router, so its network can't be told apart"
                    }
                }
                if let r = rule {
                    // The rule must be valid as config.json takes it, and must trust this interface.
                    var c = config
                    c.rules.append(r)
                    let issues = c.validationIssues().filter { $0.path.hasPrefix("rules[\(r.id)]") }
                    if !issues.isEmpty {
                        problem = issues.map(\.message).joined(separator: "; ")
                        rule = nil
                    } else if c.trust(of: o).networkID != r.id {
                        problem = "a rule read from it wouldn't trust it: \(c.trust(of: o).reason)"
                        rule = nil
                    } else {
                        taken.insert(r.id)
                    }
                }
            }
            out.append(TrustCandidate(
                interface: o.bsdName, label: label, kind: kind, subnet: subnet, rule: rule, problem: problem,
                warning: rule == nil ? nil : warning))
        }
        return out
    }

    /// A rule's id from the network: the SSID's words, punctuation dropped ("Office Wi-Fi" → "office-wifi"), else
    /// "ethernet-en8"; then "-2", "-3" while another rule has it.
    public static func suggestID(_ o: InterfaceObservation, taken: Set<String>) -> String {
        var base = ""
        if o.kind == .wifi, let ssid = o.ssid {
            let folded = ssid.applyingTransform(.stripDiacritics, reverse: false) ?? ssid
            var words = ""
            for u in folded.lowercased().unicodeScalars {
                if (0x61...0x7a).contains(u.value) || (0x30...0x39).contains(u.value) {
                    words.unicodeScalars.append(u)
                } else if u == " " || u == "_" || u == "\t" {
                    words.append(" ")
                }
            }
            base = words.split(separator: " ").joined(separator: "-")
            base = String(base.prefix(32))
            while base.hasSuffix("-") { base.removeLast() }
        }
        if base.isEmpty { base = (o.kind == .wifi ? "wifi-" : "ethernet-") + o.bsdName.lowercased() }
        if !Identifier.isValid(base) { base = o.kind == .wifi ? "wifi" : "ethernet" }
        var id = base
        var n = 2
        while taken.contains(id) {
            let suffix = "-\(n)"
            var stem = String(base.prefix(32 - suffix.count))
            while stem.hasSuffix("-") { stem.removeLast() }
            id = stem + suffix
            n += 1
        }
        return id
    }

    /// A DHCP domain a rule can hold: printable, no spaces; else none (the rule then doesn't check it).
    static func plainDomain(_ d: String) -> String? {
        guard !d.isEmpty, d.count <= 253, d.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value < 0x7f }) else { return nil }
        return d
    }
}
