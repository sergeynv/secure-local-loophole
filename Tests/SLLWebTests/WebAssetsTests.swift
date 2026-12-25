// The device pages' files (docs/DESIGN.md 6): the working tree's web/device/ loads; each template's slots are exactly
// the ones its responder fills, every one filled in the fullest state; text is escaped; and a missing, broken or
// mismatched file fails the whole load. Adapted from the device half of smgw's Tests/SMGWebTests/WebBundleTests.swift.

import Foundation
import SLLCerts
import SLLCore
@testable import SLLWeb
import XCTest

final class WebAssetsTests: XCTestCase {
    func testTheWorkingTreesFilesLoad() throws {
        let assets = try SourceWeb.assets()
        XCTAssertEqual(Set(WebAssets.names), Set(try FileManager.default.contentsOfDirectory(atPath: SourceWeb.device.path)
            .filter { !$0.hasPrefix(".") }), "web/device/ holds exactly the files the daemon loads")
        XCTAssertEqual(assets.setupPage.slots, WebAssets.slots["setup.html"])
        XCTAssertEqual(assets.enrollPage.slots, WebAssets.slots["enroll.html"])
        XCTAssertEqual(assets.messagePage.slots, WebAssets.slots["message.html"])
        XCTAssertEqual(Set(WebAssets.slots.keys), Set(WebAssets.names.filter { $0.hasSuffix(".html") }))
        XCTAssertTrue(assets.cssHashSource.hasPrefix("'sha256-"))
        XCTAssertFalse(assets.setupScript.isEmpty)
        XCTAssertFalse(assets.enrollScript.isEmpty)
    }

    /// Each served page, taken apart by its template's own segments: every slot is filled, and nothing is left over.
    /// The states chosen are the fullest: an old named identity and another CA on the enroll page, a host on the
    /// message page.
    func testEachTemplatesSlotsAreExactlyTheOnesItsResponderFills() throws {
        let h = try WebHarness()
        let assets = try SourceWeb.assets()
        // A first device, so the second setup sees an old identity with a name.
        XCTAssertEqual(h.redeem(on: try h.connect())?.status, 200)
        XCTAssertTrue(h.setup.approve())
        let first = try XCTUnwrap(h.issuer.contents.enrolled.first)
        let old = try XCTUnwrap(h.issuer.contents.identities[first.deviceID.rawValue])
        try h.startSetup()

        let setup = try XCTUnwrap(try h.connect(tls: false).get("/setup/"))
        let enroll = try XCTUnwrap(try h.connect(identity: old).get("/enroll/"))
        let message = try XCTUnwrap(try h.connect().get("/nothing"))
        for (name, template, page) in [
            ("setup.html", assets.setupPage, setup), ("enroll.html", assets.enrollPage, enroll),
            ("message.html", assets.messagePage, message),
        ] {
            XCTAssertFalse(page.text.contains("{{"), name)
            let values = try XCTUnwrap(Self.slots(of: page.text, template: template), "\(name): not its template's page")
            XCTAssertEqual(Set(values.keys), WebAssets.slots[name], name)
            // `oldHidden` is the one slot whose fullest state is empty: the remove-it card shown.
            for (slot, value) in values where slot != "oldHidden" {
                XCTAssertFalse(value.isEmpty, "\(name): {{\(slot)}} left empty")
            }
            XCTAssertEqual(values["css"], assets.css, "\(name): the stylesheet, inlined")
            XCTAssertEqual(template.render(values.mapValues { Markup(html: $0) }), page.text, name)
        }
        let enrollValues = try XCTUnwrap(Self.slots(of: enroll.text, template: assets.enrollPage))
        XCTAssertEqual(enrollValues["oldAs"], " (as My iPad)")
        XCTAssertEqual(enrollValues["oldHidden"], "")
        // Without an old identity, the card is hidden.
        let fresh = try XCTUnwrap(try h.connect().get("/enroll/"))
        XCTAssertEqual(Self.slots(of: fresh.text, template: assets.enrollPage)?["oldHidden"], " hidden")
    }

    /// The values of `template`'s slots in `html`, or nil if the page isn't that template's: each slot's value runs up
    /// to the first place the template's next text follows (the responder's values never hold that text).
    static func slots(of html: String, template: Template) -> [String: String]? {
        let segments = template.segments
        guard case .literal(let head)? = segments.first, html.hasPrefix(head) else { return nil }
        var rest = Substring(html).dropFirst(head.count)
        var values: [String: String] = [:]
        var i = 1
        while i + 1 < segments.count {
            guard case .slot(let name) = segments[i], case .literal(let next) = segments[i + 1] else { return nil }
            let value: Substring
            if i + 2 == segments.count {
                guard rest.hasSuffix(next) else { return nil }
                value = rest.dropLast(next.count)
                rest = ""
            } else {
                guard !next.isEmpty, let r = rest.range(of: next) else { return nil }
                value = rest[..<r.lowerBound]
                rest = rest[r.upperBound...]
            }
            if let seen = values[name], seen != String(value) { return nil }
            values[name] = String(value)
            i += 2
        }
        return values
    }

    // MARK: Escaping

    func testTextIsEscapedAndMarkupIsNot() {
        XCTAssertEqual(Markup.text(#"<b>"Home" & 'Office'</b>"#).html, "&lt;b&gt;&quot;Home&quot; &amp; &#39;Office&#39;&lt;/b&gt;")
        let name = "<i>x</i>"
        let built: Markup = "<p>\(name) \(Markup(html: "<b>ok</b>")) \(3)</p>"
        XCTAssertEqual(built.html, "<p>&lt;i&gt;x&lt;/i&gt; <b>ok</b> 3</p>")
        XCTAssertEqual(Markup.join(["<a>", .text("&")], separator: "|").html, "<a>|&amp;")
        let t = try! Template("<p>{{a}}</p>{{b}}{{a}}")
        XCTAssertEqual(t.render(["a": .text("<"), "b": "<br>"]), "<p>&lt;</p><br>&lt;")
        XCTAssertEqual(t.render([:]), "<p></p>", "an unfilled slot stays empty")
    }

    func testThePagesEscapeWhatTheyAreGiven() throws {
        let mac = MacFixture.shared
        let context = try mac.context(hostLabel: #"Example <MacBook> & "Pro""#)
        let h = try WebHarness(context: context)
        let setup = try XCTUnwrap(try h.connect(tls: false).get("/setup/"))
        XCTAssertTrue(setup.text.contains("on Example &lt;MacBook&gt; &amp; &quot;Pro&quot;</p>"), setup.text)
        XCTAssertFalse(setup.text.contains("<MacBook>"))
        let missing = try XCTUnwrap(try h.connect().get("/nothing"))
        XCTAssertTrue(missing.text.contains("Secure Localhost Loophole on Example &lt;MacBook&gt;"))

        // A name from the device list, shown on the remove-it card.
        let identity = try mac.deviceIdentity("Old")
        h.authorizer.enroll(identity.fingerprint, id: "0123456789abcdef0123456789abcdef", name: "<script>x</script>")
        let enroll = try XCTUnwrap(try h.connect(identity: identity).get("/enroll/"))
        XCTAssertTrue(enroll.text.contains("(as &lt;script&gt;x&lt;/script&gt;)"), enroll.text)
        XCTAssertFalse(enroll.text.contains("<script>x"))
    }

    // MARK: Refusals

    func testAMissingFileFailsTheLoad() throws {
        let files = try SourceWeb.files()
        for name in WebAssets.names {
            var without = files
            without[name] = nil
            XCTAssertThrowsError(try WebAssets(files: without), name) {
                XCTAssertEqual($0 as? WebAssets.Failure, .missing("device/\(name)"))
            }
        }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("sll-web-\(UUID().uuidString)")
        XCTAssertThrowsError(try WebAssets(directory: folder)) {
            XCTAssertEqual($0 as? WebAssets.Failure, .missing("device/setup.html"))
        }
    }

    func testABrokenOrMismatchedFileFailsTheLoad() throws {
        let files = try SourceWeb.files()
        func refusal(_ name: String, _ text: String) -> WebAssets.Failure? {
            var changed = files
            changed[name] = Data(text.utf8)
            do {
                _ = try WebAssets(files: changed)
                return nil
            } catch {
                return error as? WebAssets.Failure
            }
        }
        let setup = String(decoding: try XCTUnwrap(files["setup.html"]), as: UTF8.self)
        XCTAssertEqual(refusal("setup.html", setup + "{{extra}}"), .slots("device/setup.html", missing: [], unknown: ["extra"]))
        XCTAssertEqual(refusal("setup.html", setup.replacingOccurrences(of: "{{caRanges}}", with: "")),
                       .slots("device/setup.html", missing: ["caRanges"], unknown: []))
        XCTAssertEqual(refusal("message.html", "<p>{{title}</p>"),
                       .template("device/message.html", #"a template has an unterminated slot near "title}</p>""#))
        XCTAssertEqual(refusal("message.html", "<p>{{bad name}}</p>"),
                       .template("device/message.html", #"a template has a bad slot name "bad name""#))
        var notUTF8 = files
        notUTF8["enroll.js"] = Data([0xff, 0xfe, 0x00])
        XCTAssertThrowsError(try WebAssets(files: notUTF8)) {
            XCTAssertEqual($0 as? WebAssets.Failure, .notUTF8("device/enroll.js"))
        }
    }

    // MARK: The pages' scripts and markup agree

    /// What no browser test checks (the scripts aren't run here): the ids each script reaches for are on its page, the
    /// CSRF meta and header names match, and the pages load only their own scripts.
    func testEachScriptsElementsAreOnItsPage() throws {
        let files = try SourceWeb.files()
        func text(_ name: String) throws -> String { String(decoding: try XCTUnwrap(files[name]), as: UTF8.self) }
        let pairs = [("setup.js", "setup.html"), ("enroll.js", "enroll.html")]
        for (script, page) in pairs {
            let js = try text(script), html = try text(page)
            let ids = Self.matches(#"\$\("([a-z-]+)"\)|(?:show|hide)\("([a-z-]+)"\)"#, in: js)
                .subtracting(["others"])  // enroll.js checks for the other CAs' section, which the responder adds
            XCTAssertFalse(ids.isEmpty, script)
            for id in ids where !id.isEmpty {
                XCTAssertTrue(html.contains(#"id="\#(id)""#), "\(page) has no #\(id), which \(script) uses")
            }
        }
        let enrollJS = try text("enroll.js")
        for kind in ["wrong", "used", "expired", "closed", "busy", "failed", "network", "rejected", "not_approved"] {
            XCTAssertTrue(try text("enroll.html").contains(#"id="err-\#(kind)""#), kind)
            XCTAssertTrue(enrollJS.contains(#""\#(kind)""#), kind)
        }
        XCTAssertTrue(enrollJS.contains(#"meta[name="sll-csrf"]"#))
        XCTAssertTrue(enrollJS.contains(#""X-SLL-CSRF": csrf"#))
        XCTAssertTrue(try text("enroll.html").contains(#"<meta name="sll-csrf" content="{{csrf}}">"#))
        XCTAssertTrue(try text("setup.html").contains(#"<script src="/setup/setup.js" defer></script>"#))
        XCTAssertTrue(try text("enroll.html").contains(#"<script src="/enroll/enroll.js" defer></script>"#))
        for page in ["setup.html", "enroll.html", "home.html", "message.html"] {
            XCTAssertFalse(try text(page).contains("<script>"), "\(page): no inline script")
            XCTAssertTrue(Self.matches(#"\s(on[a-z]+)="#, in: try text(page)).isEmpty, "\(page): no inline handlers")
        }
    }

    static func matches(_ pattern: String, in text: String) -> Set<String> {
        let regex = try! NSRegularExpression(pattern: pattern)
        var out = Set<String>()
        for m in regex.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
            for g in 1..<m.numberOfRanges {
                if let r = Range(m.range(at: g), in: text) { out.insert(String(text[r])) }
            }
        }
        return out
    }
}
