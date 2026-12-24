// How SLL names an interface in the words it writes (the log, `loophole status`): `<title> (<BSD name> · <name>)`, the
// plain text of the 9171 page's label, by the page's own rule. The title is the Wi-Fi's SSID, else the trusted network
// the interface is on, else a word for what it is; the name is what macOS calls it (a hardware port's name), left out
// when there's none or it repeats the title. The page draws a badge before it; the text has none:
// "Home Wi-Fi (en0 · Wi-Fi)", "home-ethernet (en8 · USB 10/100/1000 LAN)", "loopback (lo0)". Adapted from smgw's
// SMGCore/InterfaceLabel.swift, without VPNs.
//
// One rule in two languages: SLLCoreTests' InterfaceLabelTests holds its cases until the web side (docs/PLAN.md step
// 8) shares them as a fixture both sides check.

import Foundation

/// An interface's facts, as `/api/v1/state`'s `interfaces[]` has them: what its label is made of.
public struct InterfaceFacts: Equatable, Sendable {
    /// `en0`.
    public var bsd: String
    /// The daemon's word for it: `wifi`, `ethernet`, `loopback` or `other`.
    public var kind: String
    /// The hardware port's name as macOS gives it ("Ethernet Adapter (en3)"); "" for none.
    public var label: String
    /// `label` without a trailing "(<bsd>)" (InterfaceLabel.portName), or SLL's own word for one macOS doesn't name
    /// (Loopback, Tunnel).
    public var name: String?
    public var ssid: String?
    /// The id of the network rule that trusts it now.
    public var network: String?
    /// Its IPv4 address, if it has one.
    public var address: String?

    public init(
        bsd: String, kind: String, label: String = "", name: String? = nil, ssid: String? = nil, network: String? = nil,
        address: String? = nil
    ) {
        self.bsd = bsd
        self.kind = kind
        self.label = label
        self.name = name
        self.ssid = ssid
        self.network = network
        self.address = address
    }

    /// An observed interface and its trust now, as the state reports it.
    public init(_ o: InterfaceObservation, _ v: TrustVerdict) {
        self.init(
            bsd: o.bsdName, kind: o.kind.rawValue, label: o.label, name: InterfaceLabel.portName(o.label, bsd: o.bsdName),
            ssid: o.ssid, network: v.networkID, address: o.ipv4?.description)
    }

    /// An entry of the state's `interfaces[]`, as JSON: what `loophole status` reads. Nil without a `bsd`.
    public init?(json i: [String: Any]) {
        guard let bsd = i["bsd"] as? String else { return nil }
        self.init(
            bsd: bsd, kind: i["kind"] as? String ?? "other", label: i["label"] as? String ?? "", name: i["name"] as? String,
            ssid: i["ssid"] as? String, network: i["network"] as? String, address: i["address"] as? String)
    }
}

public enum InterfaceLabel {
    /// What an interface is, as the label's title says when no network names it (model/iface.js's KINDS).
    public static let words: [String: String] = [
        "wifi": "Wi-Fi", "ethernet": "Ethernet", "loopback": "loopback", "device": "device link",
        "tunnel": "tunnel", "awdl": "AWDL", "llw": "low-latency WLAN", "bridge": "bridge", "other": "other",
        "absent": "not present",
    ]

    /// `en` of en8, `utun` of utun4; "" for an interface known only by its index.
    static func family(_ bsd: String) -> String {
        let letters = bsd.prefix { $0.isASCII && $0.isLowercase }
        let rest = bsd.dropFirst(letters.count)
        guard !letters.isEmpty, !rest.isEmpty, rest.allSatisfy({ $0.isASCII && $0.isNumber }) else { return "" }
        return String(letters)
    }

    /// What macOS's Network settings call it: a hardware port's name ("USB 10/100/1000 LAN"). "" for the rest, whose
    /// `name` is SLL's own word (Loopback, Tunnel) or absent.
    public static func macName(_ f: InterfaceFacts) -> String {
        !f.label.isEmpty && f.kind != "loopback" ? f.name ?? "" : ""
    }

    /// Which of `words` it is: the daemon's kind where it read one (wifi, ethernet, loopback); else by its BSD name's
    /// family and its port: a tunnel (a VPN's among them), AWDL, a bridge, a device's link (an iPhone or iPad port, or
    /// an `en` that isn't one of this Mac's hardware ports), or other.
    public static func kind(of f: InterfaceFacts) -> String {
        let family = family(f.bsd), port = macName(f)
        if f.kind == "loopback" || family == "lo" { return "loopback" }
        if ["wifi", "ethernet"].contains(f.kind) { return f.kind }
        if ["utun", "ipsec", "ppp"].contains(family) { return "tunnel" }
        if family == "awdl" || family == "llw" { return family }
        if family == "bridge" || isThunderboltBridge(port) { return "bridge" }
        if family == "anpi" || isDevicePort(port) || (family == "en" && port.isEmpty) { return "device" }
        return "other"
    }

    /// `^Thunderbolt (Bridge|\d+)$`.
    static func isThunderboltBridge(_ port: String) -> Bool {
        guard port.hasPrefix("Thunderbolt ") else { return false }
        let rest = port.dropFirst("Thunderbolt ".count)
        return rest == "Bridge" || (!rest.isEmpty && rest.allSatisfy { $0.isASCII && $0.isNumber })
    }

    /// `^(iPhone|iPad)\b`.
    static func isDevicePort(_ port: String) -> Bool {
        for word in ["iPhone", "iPad"] where port.hasPrefix(word) {
            guard let next = port.dropFirst(word.count).first else { return true }
            if !(next.isASCII && (next.isLetter || next.isNumber || next == "_")) { return true }
        }
        return false
    }

    /// The title: the Wi-Fi's SSID, trusted or not; else the trusted network it's on; else what it is, and for one of
    /// no known kind, that it has no IPv4 address when it has none.
    public static func title(_ f: InterfaceFacts, kind: String) -> String {
        if let ssid = f.ssid, !ssid.isEmpty { return ssid }
        if let network = f.network, !network.isEmpty { return network }
        if kind == "other" && (f.address ?? "").isEmpty { return "no IPv4 address" }
        return words[kind] ?? kind
    }

    /// The name, beside the title: not one that repeats it.
    public static func name(_ f: InterfaceFacts, title: String) -> String {
        let name = macName(f)
        return !name.isEmpty && name.lowercased() != title.lowercased() ? name : ""
    }

    /// The label's plain text: "Home Wi-Fi (en0 · Wi-Fi)", "device link (en16)".
    public static func text(_ f: InterfaceFacts) -> String {
        let title = title(f, kind: kind(of: f))
        let name = name(f, title: title)
        return title + " (" + f.bsd + (name.isEmpty ? "" : " · " + name) + ")"
    }

    /// An interface that isn't on this Mac now, named where something still refers to it: "not present (en5)".
    public static func absent(_ bsd: String) -> String { "\(words["absent"]!) (\(bsd))" }

    /// A port's name as a label's name: a trailing "(<bsd>)" that repeats the BSD name dropped, so "Ethernet Adapter
    /// (en3)" on en3 reads "Ethernet Adapter"; nil when nothing is left.
    public static func portName(_ label: String, bsd: String) -> String? {
        var name = label.trimmingCharacters(in: .whitespaces)
        let suffix = "(\(bsd))"
        if !bsd.isEmpty, name.hasSuffix(suffix) {
            name = String(name.dropLast(suffix.count)).trimmingCharacters(in: .whitespaces)
        }
        return name.isEmpty ? nil : name
    }

    /// What a hardware port is from SystemConfiguration alone, its type and its name, as `interfaces[].kind` says once
    /// ipconfig has read the port: `wifi` for IEEE80211, `ethernet` for Ethernet, `other` for the rest and for a port
    /// that's never trusted (PortExclusion). For a reader that runs no ipconfig.
    public static func portKind(type: String?, label: String) -> String {
        if PortExclusion.reason(label: label, type: type) != nil { return "other" }
        switch type {
        case "IEEE80211": return "wifi"
        case "Ethernet": return "ethernet"
        default: return "other"
        }
    }

    /// An interface's trust, on one line, for the log's "trust changed" and `loophole status`: its label, its address,
    /// then the verdict and why. "Home Wi-Fi (en0 · Wi-Fi) 192.168.1.20: trusted, network home-wifi, on
    /// Home Wi-Fi (WPA2_PSK)"; "device link (en16) 169.254.217.160: not trusted, it isn't one of this Mac's
    /// hardware ports". The BSD name is in every line, so grep finds it.
    public static func trustLine(_ f: InterfaceFacts, trusted: Bool, reason: String) -> String {
        let at = (f.address ?? "").isEmpty ? "" : " \(f.address!)"
        let verdict = trusted ? "trusted, network \(f.network ?? "?"), \(reason)" : "not trusted, \(reason)"
        return "\(text(f))\(at): \(verdict)"
    }

    /// A place on an interface, as the page writes it: "192.168.1.20 · Home Wi-Fi (en0 · Wi-Fi)".
    public static func at(_ place: String, _ label: String) -> String { "\(place) · \(label)" }
}
