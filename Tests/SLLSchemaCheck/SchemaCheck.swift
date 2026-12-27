// The schema check: exactly the profile of JSON Schema 2020-12 that web/api/v1/schema.json may use, nothing more. A
// schema that uses any other keyword is refused when it's loaded. Its twin is web/test/lib/schema-check.js, and both
// run web/api/v1/profile-tests.json. Copied from smgw's Tests/SMGSchemaCheck/SchemaCheck.swift (37d8c24): a target of
// its own that only the test targets depend on, never part of a product.

import CoreFoundation
import Foundation

public final class SchemaCheck {
    public let root: [String: Any]
    public static let keywords: Set<String> = [
        "$schema", "$id", "$defs", "$ref", "type", "properties", "required", "additionalProperties", "items", "minItems",
        "maxItems", "enum", "const", "oneOf", "minimum", "maximum", "minLength", "maxLength", "pattern", "format",
        "description", "title", "deprecated",
    ]

    public struct Unsupported: Error, CustomStringConvertible {
        public let description: String
    }

    public convenience init(file: URL) throws {
        guard let o = try JSONSerialization.jsonObject(with: try Data(contentsOf: file)) as? [String: Any] else {
            throw Unsupported(description: "\(file.lastPathComponent) isn't a JSON object")
        }
        try self.init(schema: o)
    }

    public init(schema: [String: Any]) throws {
        root = schema
        try Self.metaCheck(schema, at: "#")
    }

    /// Every keyword in the profile; `properties` and `$defs` hold schemas by name.
    static func metaCheck(_ s: [String: Any], at path: String) throws {
        for (k, v) in s {
            guard keywords.contains(k) else { throw Unsupported(description: "\(path): \(k) isn't in the profile") }
            switch k {
            case "properties", "$defs":
                for (name, sub) in v as? [String: Any] ?? [:] {
                    guard let sub = sub as? [String: Any] else { throw Unsupported(description: "\(path)/\(k)/\(name)") }
                    try metaCheck(sub, at: "\(path)/\(k)/\(name)")
                }
            case "items", "additionalProperties":
                if let sub = v as? [String: Any] { try metaCheck(sub, at: "\(path)/\(k)") }
            case "oneOf":
                for (i, sub) in (v as? [[String: Any]] ?? []).enumerated() { try metaCheck(sub, at: "\(path)/oneOf/\(i)") }
            case "$ref":
                guard let r = v as? String, r.hasPrefix("#/$defs/") else { throw Unsupported(description: "\(path): local refs only") }
            case "format":
                guard v as? String == "date-time" else { throw Unsupported(description: "\(path): format date-time only") }
            default: break
            }
        }
    }

    /// Problems with `value` against `#/$defs/<definition>` (or the root, for nil), as `<pointer>: <why>`.
    public func check(_ value: Any, against definition: String? = nil) -> [String] {
        let schema = definition.flatMap { (root["$defs"] as? [String: Any])?[$0] as? [String: Any] } ?? root
        if let definition, (root["$defs"] as? [String: Any])?[definition] == nil { return ["no definition \(definition)"] }
        var out: [String] = []
        validate(value, schema, "", &out)
        return out
    }

    func resolve(_ s: [String: Any]) -> [String: Any] {
        guard let ref = s["$ref"] as? String else { return s }
        let name = String(ref.dropFirst("#/$defs/".count))
        return resolve((root["$defs"] as? [String: Any])?[name] as? [String: Any] ?? [:])
    }

    static func isBool(_ v: Any) -> Bool {
        guard let n = v as? NSNumber else { return false }
        return CFGetTypeID(n) == CFBooleanGetTypeID()
    }

    static func typeName(_ v: Any) -> String {
        if v is NSNull { return "null" }
        if isBool(v) { return "boolean" }
        if let n = v as? NSNumber { return n.doubleValue.rounded() == n.doubleValue ? "integer" : "number" }
        if v is String { return "string" }
        if v is [Any] { return "array" }
        if v is [String: Any] { return "object" }
        return "unknown"
    }

    static func equal(_ a: Any, _ b: Any) -> Bool {
        if isBool(a) != isBool(b) { return false }
        return (a as? NSObject)?.isEqual(b) ?? false
    }

    /// Configured once, then only read. ISO8601DateFormatter is thread-safe, but not every SDK marks it Sendable.
    nonisolated(unsafe) static let dateTime: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    func validate(_ v: Any, _ raw: [String: Any], _ at: String, _ out: inout [String]) {
        let s = resolve(raw)
        let here = at.isEmpty ? "/" : at
        if let t = s["type"] {
            let allowed = (t as? [String]) ?? [(t as? String) ?? ""]
            let actual = Self.typeName(v)
            guard allowed.contains(actual) || (actual == "integer" && allowed.contains("number")) else {
                out.append("\(here): is \(actual), not \(allowed.joined(separator: " or "))")
                return
            }
        }
        if let c = s["const"], !Self.equal(v, c) { out.append("\(here): isn't \(c)") }
        if let e = s["enum"] as? [Any], !e.contains(where: { Self.equal(v, $0) }) { out.append("\(here): \(v) isn't one of \(e)") }
        if let branches = s["oneOf"] as? [[String: Any]] {
            var ok = 0
            var reasons: [String] = []
            for b in branches {
                var sub: [String] = []
                validate(v, b, at, &sub)
                if sub.isEmpty { ok += 1 } else { reasons += sub }
            }
            if ok != 1 { out.append("\(here): matches \(ok) of oneOf's \(branches.count)" + (ok == 0 ? " (\(reasons.prefix(3).joined(separator: "; ")))" : "")) }
        }
        if let n = v as? NSNumber, !Self.isBool(v) {
            if let min = s["minimum"] as? NSNumber, n.doubleValue < min.doubleValue { out.append("\(here): below \(min)") }
            if let max = s["maximum"] as? NSNumber, n.doubleValue > max.doubleValue { out.append("\(here): above \(max)") }
        }
        if let str = v as? String {
            if let min = s["minLength"] as? Int, str.count < min { out.append("\(here): shorter than \(min)") }
            if let max = s["maxLength"] as? Int, str.count > max { out.append("\(here): longer than \(max)") }
            if let p = s["pattern"] as? String,
                (try? NSRegularExpression(pattern: p))?.firstMatch(in: str, range: NSRange(str.startIndex..., in: str)) == nil
            {
                out.append("\(here): \"\(str.prefix(40))\" doesn't match \(p)")
            }
            if s["format"] as? String == "date-time", Self.dateTime.date(from: str) == nil {
                out.append("\(here): \"\(str)\" isn't an RFC 3339 date-time")
            }
        }
        if let a = v as? [Any] {
            if let min = s["minItems"] as? Int, a.count < min { out.append("\(here): fewer than \(min) items") }
            if let max = s["maxItems"] as? Int, a.count > max { out.append("\(here): more than \(max) items") }
            if let items = s["items"] as? [String: Any] {
                for (i, x) in a.enumerated() { validate(x, items, "\(at)/\(i)", &out) }
            }
        }
        if let o = v as? [String: Any] {
            let props = s["properties"] as? [String: Any] ?? [:]
            for r in s["required"] as? [String] ?? [] where o[r] == nil { out.append("\(here): \(r) is required") }
            for (k, x) in o.sorted(by: { $0.key < $1.key }) {
                if let p = props[k] as? [String: Any] {
                    validate(x, p, "\(at)/\(k)", &out)
                } else if let extra = s["additionalProperties"] as? [String: Any] {
                    validate(x, extra, "\(at)/\(k)", &out)
                } else if (s["additionalProperties"] as? Bool) == false {
                    out.append("\(here): \(k) isn't in the schema")
                }
            }
        }
    }

    /// Every property path the schema defines, as `Definition.a.b` (for the JS side's coverage check).
    public func propertyPaths() -> [String] {
        var out: [String] = []
        func walk(_ s: [String: Any], _ prefix: String, _ seen: Set<String>) {
            if let ref = s["$ref"] as? String {
                let name = String(ref.dropFirst("#/$defs/".count))
                guard !seen.contains(name) else { return }
                walk((root["$defs"] as? [String: Any])?[name] as? [String: Any] ?? [:], prefix, seen.union([name]))
                return
            }
            for (k, sub) in (s["properties"] as? [String: Any] ?? [:]).sorted(by: { $0.key < $1.key }) {
                out.append(prefix + "." + k)
                if let sub = sub as? [String: Any] { walk(sub, prefix + "." + k, seen) }
            }
            if let items = s["items"] as? [String: Any] { walk(items, prefix + "[]", seen) }
            for b in s["oneOf"] as? [[String: Any]] ?? [] { walk(b, prefix, seen) }
        }
        for (name, def) in (root["$defs"] as? [String: Any] ?? [:]).sorted(by: { $0.key < $1.key }) {
            walk(def as? [String: Any] ?? [:], name, [name])
        }
        return out
    }
}
