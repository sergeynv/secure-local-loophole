// The admin API's request bodies (docs/DESIGN.md 8; web/api/v1/schema.json's `*Request` definitions), read strictly:
// a JSON object with only the keys a route takes, each of its type, or 400 `malformed`. What the values mean (a port
// in range, a name that's allowed, a subnet the Mac reports) is the daemon's to decide, through the config's own
// validation. Adapted from smgw's SMGLocalAPI/V1/Requests.swift: one action per request, no staged batch.

import Foundation
import SLLCore

/// A body the API refuses, and why: answered 400 `malformed`.
public struct MalformedRequest: Error, Equatable, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}

/// A body's top-level object, its keys checked.
struct BodyObject {
    let values: [String: Any]

    /// An empty body counts as `{}`.
    init(_ data: Data, allowed: Set<String>) throws(MalformedRequest) {
        if data.isEmpty || data.allSatisfy({ $0 == 0x20 || $0 == 0x0a || $0 == 0x0d || $0 == 0x09 }) {
            values = [:]
            return
        }
        guard let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw MalformedRequest("the body isn't a JSON object")
        }
        if let stranger = object.keys.sorted().first(where: { !allowed.contains($0) }) {
            throw MalformedRequest(
                allowed.isEmpty ? "this action takes no fields: \(stranger)" : "\(stranger) isn't a field of this action "
                    + "(it takes \(allowed.sorted().joined(separator: ", ")))")
        }
        values = object
    }

    func string(_ key: String) throws(MalformedRequest) -> String? {
        guard let v = values[key] else { return nil }
        guard let s = v as? String else { throw MalformedRequest("\(key) must be a string") }
        return s
    }

    func requiredString(_ key: String) throws(MalformedRequest) -> String {
        guard let s = try string(key) else { throw MalformedRequest("\(key) is missing") }
        return s
    }

    /// A JSON integer: not a fraction, not a boolean, not a string of digits.
    func int(_ key: String) throws(MalformedRequest) -> Int? {
        guard let v = values[key] else { return nil }
        guard let n = v as? NSNumber, !Self.isBoolean(n), let i = Int(exactly: n.doubleValue), Double(i) == n.doubleValue
        else { throw MalformedRequest("\(key) must be a whole number") }
        return i
    }

    func bool(_ key: String) throws(MalformedRequest) -> Bool? {
        guard let v = values[key] else { return nil }
        guard let n = v as? NSNumber, Self.isBoolean(n) else { throw MalformedRequest("\(key) must be true or false") }
        return n.boolValue
    }

    func strings(_ key: String, max: Int) throws(MalformedRequest) -> [String]? {
        guard let v = values[key] else { return nil }
        guard let list = v as? [Any], list.count <= max else {
            throw MalformedRequest("\(key) must be a list of at most \(max) strings")
        }
        var out: [String] = []
        for item in list {
            guard let s = item as? String else { throw MalformedRequest("\(key) must be a list of strings") }
            out.append(s)
        }
        return out
    }

    static func isBoolean(_ n: NSNumber) -> Bool { CFGetTypeID(n) == CFBooleanGetTypeID() }
}

/// `POST /api/v1/networks/trust`: `{interfaces, subnets}`, as the proposal showed them, and `ids`, the id chosen for
/// each new rule by its interface's name, which must be one of `interfaces`. Whether each can be a rule's id is the
/// daemon's to say (422 or 409).
enum TrustBody {
    static func parse(_ data: Data) throws(MalformedRequest) -> TrustRequest {
        let o = try BodyObject(data, allowed: ["interfaces", "subnets", "ids"])
        guard let interfaces = try o.strings("interfaces", max: 16), let subnets = try o.strings("subnets", max: 16) else {
            throw MalformedRequest("expected {\"interfaces\": [\"en0\"], \"subnets\": [\"a.b.c.d/n\"]}")
        }
        for name in interfaces where !isInterfaceName(name) {
            throw MalformedRequest("\(name.prefix(20)) isn't an interface's name")
        }
        var ids: [String: String] = [:]
        if let v = o.values["ids"] {
            guard let map = v as? [String: Any], map.count <= 16 else {
                throw MalformedRequest("ids must be an object of at most 16 ids, by interface: {\"en0\": \"office-wifi\"}")
            }
            for (name, id) in map {
                guard interfaces.contains(name) else {
                    throw MalformedRequest("ids names \(name.prefix(20)), which isn't among the interfaces to trust")
                }
                guard let id = id as? String else { throw MalformedRequest("ids.\(name) must be a string") }
                ids[name] = id
            }
        }
        return TrustRequest(interfaces: interfaces, subnets: try parseSubnets(subnets), ids: ids)
    }

    /// `en0`, `en16`: letters then digits, short.
    static func isInterfaceName(_ s: String) -> Bool { NetworkRule.isInterfaceName(s) }
}

func parseSubnets(_ texts: [String]) throws(MalformedRequest) -> [IPv4CIDR] {
    var out: [IPv4CIDR] = []
    for t in texts {
        guard let c = try? IPv4CIDR(t) else { throw MalformedRequest("\(t.prefix(20)) isn't a subnet such as 192.168.1.0/24") }
        out.append(c)
    }
    return out
}

/// `POST /api/v1/cas/replace`: `{subnets}`.
enum ReplaceBody {
    static func parse(_ data: Data) throws(MalformedRequest) -> [IPv4CIDR] {
        let o = try BodyObject(data, allowed: ["subnets"])
        guard let subnets = try o.strings("subnets", max: CACaps.maxRanges), !subnets.isEmpty else {
            throw MalformedRequest("expected {\"subnets\": [\"a.b.c.d/n\", …]}, at most \(CACaps.maxRanges)")
        }
        return try parseSubnets(subnets)
    }
}

/// `POST /api/v1/services`: `{name, port, id?, enabled?, websocket?}`. On by default, as Expose makes it; the id is
/// made from the name when it isn't given.
struct AddServiceBody: Equatable {
    var id: String?
    var name: String
    var port: Int
    var enabled: Bool
    var websocket: Bool

    static func parse(_ data: Data) throws(MalformedRequest) -> AddServiceBody {
        let o = try BodyObject(data, allowed: ["id", "name", "port", "enabled", "websocket"])
        guard let port = try o.int("port") else { throw MalformedRequest("port is missing") }
        return AddServiceBody(
            id: try o.string("id"), name: try o.requiredString("name"), port: port, enabled: try o.bool("enabled") ?? true,
            websocket: try o.bool("websocket") ?? false)
    }

    /// The id for a name: its letters and digits, lowercased, words joined by `-` ("Build Logs" → "build-logs"), else
    /// `service-<port>`; then `-2`, `-3` while another service has it.
    static func suggestID(name: String, port: Int, taken: Set<String>) -> String {
        let folded = name.applyingTransform(.stripDiacritics, reverse: false) ?? name
        var words = ""
        for u in folded.lowercased().unicodeScalars {
            if (0x61...0x7a).contains(u.value) || (0x30...0x39).contains(u.value) {
                words.unicodeScalars.append(u)
            } else {
                words.append(" ")
            }
        }
        var base = String(words.split(separator: " ").joined(separator: "-").prefix(28))
        while base.hasSuffix("-") { base.removeLast() }
        if !Identifier.isValid(base) { base = "service-\(port)" }
        var id = base
        var n = 2
        while taken.contains(id) {
            id = "\(base)-\(n)"
            n += 1
        }
        return id
    }
}

/// `POST /api/v1/services/<id>`: `{name?, port?, enabled?, websocket?}`, at least one.
enum ChangeServiceBody {
    static func parse(_ data: Data) throws(MalformedRequest) -> ServiceChange {
        let o = try BodyObject(data, allowed: ["name", "port", "enabled", "websocket"])
        let change = ServiceChange(
            name: try o.string("name"), port: try o.int("port"), enabled: try o.bool("enabled"),
            websocket: try o.bool("websocket"))
        guard change != ServiceChange() else { throw MalformedRequest("nothing to change: give name, port, enabled or websocket") }
        return change
    }
}

/// `POST /api/v1/setup`: `{address?}`; without it, the daemon picks (Wi-Fi's, else the first trusted).
enum SetupBody {
    static func parse(_ data: Data) throws(MalformedRequest) -> IPv4Address? {
        let o = try BodyObject(data, allowed: ["address"])
        guard let text = try o.string("address") else { return nil }
        guard let a = try? IPv4Address(text) else { throw MalformedRequest("address must be an IPv4 address such as 192.168.1.20") }
        return a
    }
}

/// `POST /api/v1/devices/<id>/name`: `{name}`.
enum NameBody {
    static func parse(_ data: Data) throws(MalformedRequest) -> String {
        let o = try BodyObject(data, allowed: ["name"])
        return try o.requiredString("name")
    }
}

/// `POST /api/v1/networks/<id>/rename`: `{id}`, the rule's new id. Whether it can be one is the daemon's to say (422).
enum RenameBody {
    static func parse(_ data: Data) throws(MalformedRequest) -> String {
        let o = try BodyObject(data, allowed: ["id"])
        return try o.requiredString("id")
    }
}

/// `POST /api/v1/networks/<id>/sll`: `{interface, on}`, both given: SLL on or off on that interface.
struct SLLBody: Equatable {
    var interface: String
    var on: Bool

    static func parse(_ data: Data) throws(MalformedRequest) -> SLLBody {
        let o = try BodyObject(data, allowed: ["interface", "on"])
        let interface = try o.requiredString("interface")
        guard TrustBody.isInterfaceName(interface) else { throw MalformedRequest("\(interface.prefix(20)) isn't an interface's name") }
        guard let on = try o.bool("on") else { throw MalformedRequest("on is missing") }
        return SLLBody(interface: interface, on: on)
    }
}

/// The removals and cancel: `{}` or nothing.
enum EmptyBody {
    static func parse(_ data: Data) throws(MalformedRequest) {
        _ = try BodyObject(data, allowed: [])
    }
}
