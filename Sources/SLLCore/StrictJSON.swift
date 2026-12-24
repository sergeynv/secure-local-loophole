// The state files' JSON (docs/DESIGN.md 12): written by SLL alone, read strictly. A field this version doesn't know,
// anywhere in a file, refuses the whole file, as does a value that doesn't decode: an unknown field is a later
// version's or someone else's, and guessing what it meant could open more than the user asked for.
//
// Swift's JSONDecoder ignores keys a type doesn't list, so the check is done once for every type: the file's object
// tree must hold no key that the decoded value, encoded again, doesn't. Values are then each type's own validation's.

import Foundation

public enum StrictJSON {
    /// Sorted keys, two-space indents, `/` unescaped, a final newline; dates as ISO 8601 in whole seconds, UTC.
    public static func encode(_ value: some Encodable) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(value) + Data("\n".utf8)
    }

    /// Decodes `data` as `T`, refusing a field `T` doesn't have, at any depth.
    ///
    /// - Parameter what: the file's name, for the error.
    public static func decode<T: Codable>(_ type: T.Type, from data: Data, what: String) throws -> T {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let value: T
        do {
            value = try decoder.decode(type, from: data)
        } catch {
            throw StrictJSONError.malformed(what, describe(error))
        }
        guard let given = try? JSONSerialization.jsonObject(with: data),
            let known = try? JSONSerialization.jsonObject(with: try encode(value))
        else { throw StrictJSONError.malformed(what, "not a JSON document") }
        if let path = unknownKey(in: given, against: known, path: "") {
            throw StrictJSONError.unknownField(what, path)
        }
        return value
    }

    /// The path of the first key in `given` that `known` doesn't have, or nil. `null` counts as unknown: nothing SLL
    /// writes holds one.
    static func unknownKey(in given: Any, against known: Any, path: String) -> String? {
        switch (given, known) {
        case (let g as [String: Any], let k as [String: Any]):
            for key in g.keys.sorted() {
                let here = path.isEmpty ? key : "\(path).\(key)"
                guard let next = k[key] else { return here }
                if let found = unknownKey(in: g[key]!, against: next, path: here) { return found }
            }
        case (let g as [Any], let k as [Any]):
            for (i, (a, b)) in zip(g, k).enumerated() {
                if let found = unknownKey(in: a, against: b, path: "\(path)[\(i)]") { return found }
            }
        default:
            break
        }
        return nil
    }

    /// A short account of a decoding error: the path and what was wrong, never the document's values.
    static func describe(_ error: any Error) -> String {
        func path(_ c: DecodingError.Context) -> String {
            let p = c.codingPath.map { $0.intValue.map { "[\($0)]" } ?? ".\($0.stringValue)" }.joined()
            return p.hasPrefix(".") ? String(p.dropFirst()) : p
        }
        guard let e = error as? DecodingError else { return "it can't be read" }
        switch e {
        case .keyNotFound(let key, let c):
            let at = path(c)
            return "\(at.isEmpty ? "" : at + ".")\(key.stringValue) is missing"
        case .typeMismatch(_, let c), .valueNotFound(_, let c):
            return "\(path(c)) has the wrong type"
        case .dataCorrupted(let c):
            let at = path(c)
            return at.isEmpty ? "it isn't JSON" : "\(at) is invalid: \(c.debugDescription)"
        @unknown default:
            return "it can't be read"
        }
    }
}

extension Decoder {
    /// A string, parsed by `parse`; its error becomes a decoding error at this path, worded as `parse` words it.
    func decodeParsed<T>(_ parse: (String) throws -> T) throws -> T {
        let c = try singleValueContainer()
        let text = try c.decode(String.self)
        do {
            return try parse(text)
        } catch {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "\(error)")
        }
    }
}

public enum StrictJSONError: Error, Equatable, CustomStringConvertible {
    case malformed(String, String)
    case unknownField(String, String)

    public var description: String {
        switch self {
        case .malformed(let what, let why): return "\(what) can't be read: \(why)"
        case .unknownField(let what, let path): return "\(what) has a field this version doesn't know: \(path)"
        }
    }
}
