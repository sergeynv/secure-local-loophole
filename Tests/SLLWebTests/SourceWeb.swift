// The working tree's web/device/ folder, read in place: the tests check the files that get installed, with no resource
// bundle in between. Adapted from smgw's Tests/SMGWebTests/SourceWeb.swift.

import Foundation
@testable import SLLWeb

enum SourceWeb {
    /// The package's `web/`, from this file's place in the package.
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("web", isDirectory: true)

    static let device = root.appendingPathComponent("device", isDirectory: true)

    static let loaded = Result { try WebAssets(directory: device) }

    static func assets() throws -> WebAssets { try loaded.get() }

    /// The device/ files' bytes, by name, for tests that change one.
    static func files() throws -> [String: Data] {
        var out: [String: Data] = [:]
        for name in WebAssets.names { out[name] = try Data(contentsOf: device.appendingPathComponent(name)) }
        return out
    }
}
