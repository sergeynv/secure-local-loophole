// The device pages' static parts (docs/DESIGN.md 6, 9, 11): HTML templates, one stylesheet and two small scripts, from
// the installed web folder's device/, or the working tree's web/device/ in the tests. A missing or broken file fails
// the load, never a request. Copied from smgw's SMGWeb/WebAssets.swift, without the compiled-in fallback: the daemon
// refuses a web folder it can't load.
//
// Templates hold `{{slot}}` placeholders. A slot is filled with `Markup`: text is always HTML-escaped, and only markup
// this module builds goes in raw. The stylesheet is inlined in every page under a CSP hash, so a page needs no other
// request to look right.

import Crypto
import Foundation

/// A piece of HTML: escaped text, or markup this module built.
public struct Markup: Sendable, Equatable, ExpressibleByStringInterpolation {
    public let html: String

    public init(html: String) { self.html = html }
    /// Literals are this module's own markup.
    public init(stringLiteral value: String) { self.html = value }

    /// Text, escaped for HTML content and quoted attribute values alike.
    public static func text(_ s: String) -> Markup { Markup(html: escape(s)) }

    public static let empty = Markup(html: "")

    public static func + (a: Markup, b: Markup) -> Markup { Markup(html: a.html + b.html) }

    public static func join(_ parts: [Markup], separator: String = "") -> Markup {
        Markup(html: parts.map(\.html).joined(separator: separator))
    }

    /// Escapes `& < > " '`: enough for element content and quoted attributes, which is all the templates use.
    public static func escape(_ s: String) -> String {
        var out = ""
        out.reserveCapacity(s.utf8.count)
        for ch in s.unicodeScalars {
            switch ch {
            case "&": out += "&amp;"
            case "<": out += "&lt;"
            case ">": out += "&gt;"
            case "\"": out += "&quot;"
            case "'": out += "&#39;"
            default: out.unicodeScalars.append(ch)
            }
        }
        return out
    }

    // Interpolation: strings are escaped, Markup goes in as is.
    public struct StringInterpolation: StringInterpolationProtocol {
        var html = ""
        public init(literalCapacity: Int, interpolationCount: Int) { html.reserveCapacity(literalCapacity) }
        public mutating func appendLiteral(_ literal: String) { html += literal }
        public mutating func appendInterpolation(_ text: String) { html += Markup.escape(text) }
        public mutating func appendInterpolation(_ markup: Markup) { html += markup.html }
        public mutating func appendInterpolation(_ number: Int) { html += String(number) }
    }

    public init(stringInterpolation: StringInterpolation) { self.html = stringInterpolation.html }
}

/// A page template with `{{slot}}` placeholders.
struct Template: Sendable {
    enum Segment: Sendable { case literal(String), slot(String) }
    let segments: [Segment]
    let slots: Set<String>

    enum Failure: Error, CustomStringConvertible {
        case unterminatedSlot(String)
        case badSlotName(String)

        var description: String {
            switch self {
            case .unterminatedSlot(let near): return "a template has an unterminated slot near \"\(near)\""
            case .badSlotName(let name): return "a template has a bad slot name \"\(name)\""
            }
        }
    }

    init(_ source: String) throws {
        var segments: [Segment] = []
        var slots = Set<String>()
        var rest = Substring(source)
        while let open = rest.range(of: "{{") {
            segments.append(.literal(String(rest[..<open.lowerBound])))
            let after = rest[open.upperBound...]
            guard let close = after.range(of: "}}") else { throw Failure.unterminatedSlot(String(after.prefix(20))) }
            let name = String(after[..<close.lowerBound])
            guard !name.isEmpty, name.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else {
                throw Failure.badSlotName(name)
            }
            segments.append(.slot(name))
            slots.insert(name)
            rest = after[close.upperBound...]
        }
        segments.append(.literal(String(rest)))
        self.segments = segments
        self.slots = slots
    }

    /// The page, with every slot filled. A slot without a value stays empty (the tests check none is left out).
    func render(_ values: [String: Markup]) -> String {
        var out = ""
        for segment in segments {
            switch segment {
            case .literal(let s): out += s
            case .slot(let name): out += values[name]?.html ?? ""
            }
        }
        return out
    }
}

/// The device pages' files, loaded and checked.
public struct WebAssets: Sendable {
    let setupPage: Template
    let enrollPage: Template
    let homePage: Template
    let messagePage: Template
    /// The stylesheet, exactly as inlined (its CSP hash is of these bytes).
    let css: String
    /// `'sha256-…'`, for `style-src`.
    let cssHashSource: String
    let setupScript: String
    let enrollScript: String

    public enum Failure: Error, CustomStringConvertible, Equatable {
        case missing(String)
        case notUTF8(String)
        case slots(String, missing: [String], unknown: [String])
        case template(String, String)

        public var description: String {
            switch self {
            case .missing(let name): return "the web file \(name) is missing"
            case .notUTF8(let name): return "the web file \(name) isn't UTF-8"
            case .slots(let name, let missing, let unknown):
                return "the template \(name) has the wrong slots"
                    + (missing.isEmpty ? "" : ": missing \(missing.joined(separator: ", "))")
                    + (unknown.isEmpty ? "" : ": unknown \(unknown.joined(separator: ", "))")
            case .template(let name, let why): return "the template \(name) can't be read: \(why)"
            }
        }
    }

    /// The device/ files, by name.
    public static let names = ["setup.html", "enroll.html", "home.html", "message.html", "style.css", "setup.js", "enroll.js"]

    /// Each template's slots: exactly the ones its responder fills.
    public static let slots: [String: Set<String>] = [
        "setup.html": ["caName", "caRanges", "css", "fingerprint", "hostLabel"],
        "enroll.html": [
            "csrf", "css", "homeURL", "hostLabel", "oldAs", "oldHidden", "oldProfileName", "otherCAs", "profileName",
        ],
        "home.html": ["addresses", "cas", "css", "deviceName", "expiry", "expiryWarning", "hostLabel", "services"],
        "message.html": ["body", "css", "onHost", "title"],
    ]

    /// From the device/ files' bytes, by name (`setup.html`, …): every file present, UTF-8, each template's slots as
    /// its responder fills them.
    public init(files: [String: Data]) throws {
        func text(_ name: String) throws -> String {
            guard let data = files[name] else { throw Failure.missing("device/\(name)") }
            guard let text = String(data: data, encoding: .utf8) else { throw Failure.notUTF8("device/\(name)") }
            return text
        }
        func template(_ name: String) throws -> Template {
            let t: Template
            do {
                t = try Template(try text(name))
            } catch let failure as Template.Failure {
                throw Failure.template("device/\(name)", failure.description)
            }
            let want = Self.slots[name] ?? []
            if t.slots != want {
                throw Failure.slots(
                    "device/\(name)", missing: want.subtracting(t.slots).sorted(), unknown: t.slots.subtracting(want).sorted())
            }
            return t
        }
        setupPage = try template("setup.html")
        enrollPage = try template("enroll.html")
        homePage = try template("home.html")
        messagePage = try template("message.html")
        css = try text("style.css")
        cssHashSource = Self.hashSource(css)
        setupScript = try text("setup.js")
        enrollScript = try text("enroll.js")
    }

    /// Reads the device/ files from a folder: the installed web folder's `device/`, or the working tree's `web/device/`.
    public init(directory: URL) throws {
        var files: [String: Data] = [:]
        for name in Self.names {
            guard let data = try? Data(contentsOf: directory.appendingPathComponent(name)) else {
                throw Failure.missing("device/\(name)")
            }
            files[name] = data
        }
        try self.init(files: files)
    }

    static func hashSource(_ css: String) -> String {
        "'sha256-\(Data(SHA256.hash(data: Data(css.utf8))).base64EncodedString())'"
    }

    /// A short page: a title and a few paragraphs, under the inlined stylesheet.
    func message(title: String, body: Markup, hostLabel: String? = nil) -> String {
        messagePage.render([
            "css": Markup(html: css),
            "title": .text(title),
            "onHost": hostLabel.map { " on \($0)" as Markup } ?? .empty,
            "body": body,
        ])
    }
}
