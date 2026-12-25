// The web side's contract files, for the Swift tests: web/api/v1 (the schema, the routes, the profile's tests) and
// web/fixtures/v1 (what the page's tests render), found from this file's place in the working tree.

import Foundation

public enum Contract {
    /// The working tree's web/.
    public static let web = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("web", isDirectory: true)
    public static let api = web.appendingPathComponent("api/v1", isDirectory: true)
    public static let fixtures = web.appendingPathComponent("fixtures/v1", isDirectory: true)

    public static func json(_ url: URL) throws -> Any {
        try JSONSerialization.jsonObject(with: try Data(contentsOf: url))
    }

    public static func object(_ url: URL) throws -> [String: Any] {
        guard let o = try json(url) as? [String: Any] else { throw Bad(description: "\(url.lastPathComponent) isn't a JSON object") }
        return o
    }

    public static func schema() throws -> SchemaCheck { try SchemaCheck(file: api.appendingPathComponent("schema.json")) }

    public struct Bad: Error, CustomStringConvertible {
        public let description: String
        public init(description: String) { self.description = description }
    }

    /// The definition a fixture's path maps to, by the longest prefix in fixtures/v1/fixtures.json.
    public static func definition(of relative: String) throws -> String? {
        let map = try object(fixtures.appendingPathComponent("fixtures.json"))["definitions"] as? [String: String] ?? [:]
        return map.keys.filter { relative.hasPrefix($0) }.max { $0.count < $1.count }.flatMap { map[$0] }
    }

    /// Every fixture under fixtures/v1 but fixtures.json and labels.json, by its path there.
    public static func allFixtures() throws -> [String] {
        let base = fixtures.path
        guard let walker = FileManager.default.enumerator(atPath: base) else { return [] }
        return walker.compactMap { $0 as? String }.filter {
            $0.hasSuffix(".json") && $0 != "fixtures.json" && $0 != "labels.json"
        }.sorted()
    }

    /// Writes `value` as a fixture (sorted keys, two-space indents, a final newline).
    public static func write(_ value: Any, to relative: String) throws {
        let url = fixtures.appendingPathComponent(relative)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        var data = try JSONSerialization.data(withJSONObject: value, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(0x0a)
        try data.write(to: url)
    }

    /// Whether the tests should write the fixtures they make rather than compare them: SLL_WRITE_FIXTURES=1.
    public static var writing: Bool { ProcessInfo.processInfo.environment["SLL_WRITE_FIXTURES"] == "1" }
}
