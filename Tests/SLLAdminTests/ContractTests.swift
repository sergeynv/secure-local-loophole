// The contract, from the Swift side (docs/DESIGN.md 8): the profile's triples, which the page's tests run too; every
// fixture valid against its definition; the router serving exactly routes.json's routes; the shared label cases.

import Foundation
import NIOHTTP1
@testable import SLLAdmin
import SLLCore
import SLLSchemaCheck
import XCTest

final class ContractTests: XCTestCase {
    func testTheProfileTests() throws {
        let tests = try XCTUnwrap(try Contract.object(Contract.api.appendingPathComponent("profile-tests.json"))["tests"] as? [[String: Any]])
        XCTAssertGreaterThan(tests.count, 25)
        for t in tests {
            let check = try SchemaCheck(schema: try XCTUnwrap(t["schema"] as? [String: Any]))
            XCTAssertEqual(check.check(t["instance"] ?? NSNull()).isEmpty, t["valid"] as? Bool, "\(t["why"] ?? "?")")
        }
        XCTAssertThrowsError(try SchemaCheck(schema: ["type": "string", "patternProperties": [:]]), "outside the profile")
        XCTAssertThrowsError(try SchemaCheck(schema: ["$ref": "https://elsewhere/schema"]), "remote refs")
    }

    func testTheSchemaIsInTheProfile() throws {
        XCTAssertGreaterThan(try Contract.schema().propertyPaths().count, 150)
    }

    func testEveryFixtureMeetsItsDefinition() throws {
        let schema = try Contract.schema()
        let all = try Contract.allFixtures()
        XCTAssertGreaterThanOrEqual(all.count, 30, "\(all)")
        for path in all {
            let definition = try XCTUnwrap(try Contract.definition(of: path), "\(path) maps to no definition in fixtures.json")
            let value = try Contract.json(Contract.fixtures.appendingPathComponent(path))
            XCTAssertEqual(schema.check(value, against: definition), [], path)
        }
    }

    /// The router serves routes.json's routes, no more, no fewer, with the same methods.
    func testTheRouterServesExactlyRoutesJSON() throws {
        let doc = try Contract.object(Contract.api.appendingPathComponent("routes.json"))
        let routes = try XCTUnwrap(doc["routes"] as? [[String: Any]])
        let documented = Set(routes.map { "\($0["method"] as? String ?? "") \($0["path"] as? String ?? "")" })
        let served = Set(AdminAPI.routes.map { "\($0.method.rawValue) \($0.path)" })
        XCTAssertEqual(documented, served)
        XCTAssertEqual(doc["api"] as? [String: Int], ["major": 1, "minor": 0])
        // Every route's request and answer definitions exist.
        let defs = try XCTUnwrap(try Contract.object(Contract.api.appendingPathComponent("schema.json"))["$defs"] as? [String: Any])
        for r in routes {
            if let request = r["request"] as? String { XCTAssertNotNil(defs[request], request) }
            if let answer = r["answer"] as? String, answer.first?.isUppercase == true, !answer.contains(" ") {
                XCTAssertNotNil(defs[answer], answer)
            }
        }
    }

    /// The label rule's cases, shared with the page (web/fixtures/v1/labels.json): SLLCore's InterfaceLabel gives
    /// each case's badge and text.
    func testTheSharedLabelCases() throws {
        let doc = try Contract.object(Contract.fixtures.appendingPathComponent("labels.json"))
        let words = try XCTUnwrap(doc["words"] as? [String: String])
        XCTAssertEqual(words, InterfaceLabel.words)
        let cases = try XCTUnwrap(doc["interfaces"] as? [[String: Any]])
        XCTAssertGreaterThan(cases.count, 20)
        let schema = try Contract.schema()
        for c in cases {
            let i = try XCTUnwrap(c["interface"] as? [String: Any])
            XCTAssertEqual(schema.check(i, against: "Interface"), [], "\(c["case"] ?? "?")")
            let facts = try XCTUnwrap(InterfaceFacts(json: i))
            XCTAssertEqual(InterfaceLabel.kind(of: facts), c["kind"] as? String, "\(c["case"] ?? "?")")
            XCTAssertEqual(InterfaceLabel.text(facts), c["text"] as? String, "\(c["case"] ?? "?")")
        }
        let kinds = Set(cases.compactMap { $0["kind"] as? String } + ["absent"])
        XCTAssertEqual(kinds, Set(words.keys), "every badge is some case's")
    }
}
