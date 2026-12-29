// The install's layout (docs/DESIGN.md 2, 11): one app bundle whose main executable is the daemon, so what the daemon
// is granted (Location) is the app's, and the setup window is the same binary. Serve.installProblem is decided here
// over a fake tree, and the bundle's Info.plist, its entitlements and the LaunchAgent are read from Support/, as
// scripts/install.sh installs them. No file outside the checkout is read.

import Foundation
@testable import SLLDaemon
import SLLSetup
import XCTest

final class InstallLayoutTests: XCTestCase {
    static let support = EnrollmentTests.repoRoot.appendingPathComponent("Support")

    static let app = InstallPaths.appBundle
    /// The installed tree as install.sh leaves it, every entry root's and closed to others.
    static let tree: [String: [String]] = [
        InstallPaths.root: ["Secure Localhost Loophole.app", "installer-uid", "local.secure-local-loophole.plist", "web"],
        app: ["Contents"],
        app + "/Contents": ["Info.plist", "MacOS", "_CodeSignature"],
        app + "/Contents/MacOS": ["loophole"],
        app + "/Contents/_CodeSignature": ["CodeResources"],
        InstallPaths.webRoot: ["device", "ui"],
        InstallPaths.webRoot + "/device": ["setup.html"],
        InstallPaths.webRoot + "/ui": ["index.html"],
    ]

    /// Facts for the fake tree: a folder if it lists names, else a file; `overrides` replace any (nil: it's missing).
    func facts(_ overrides: [String: FileFacts?] = [:]) -> (String) -> FileFacts? {
        { p in
            if let f = overrides[p] { return f }
            return Self.tree[p] != nil || !p.hasPrefix(InstallPaths.root)
                ? FileFacts(kind: .directory, owner: 0, mode: 0o755) : FileFacts(kind: .regular, owner: 0, mode: 0o644)
        }
    }

    func list(_ extra: [String: [String]] = [:]) -> (String) -> [String]? { { p in extra[p] ?? Self.tree[p] } }

    func problem(
        executable: String? = InstallPaths.daemonExecutable, facts f: [String: FileFacts?] = [:], list l: [String: [String]] = [:]
    ) -> String? {
        Serve.installProblem(executable: executable, facts: facts(f), list: list(l))
    }

    func testTheInstalledBundleIsTrusted() {
        XCTAssertNil(problem())
    }

    /// The daemon serves only as the bundle's executable: not the bare binary of the layout before, nor a build.
    func testOnlyTheBundlesExecutableServes() {
        for path in [InstallPaths.root + "/loophole", "/Users/example/src/secure-local-loophole/.build/release/loophole", nil] {
            let why = problem(executable: path)
            XCTAssertTrue(why?.contains("serves only as \(InstallPaths.daemonExecutable)") == true, why ?? "nil")
        }
    }

    /// Everything in the bundle is checked, not only the executable: its Info.plist names the app in the Touch ID sheet
    /// and the Location prompt, and says why Location is asked for.
    func testAnythingInTheBundleALocalProcessCouldChangeIsRefused() {
        let user = FileFacts(kind: .regular, owner: 501, mode: 0o644)
        let cases: [(String, FileFacts?, String)] = [
            (InstallPaths.appInfoPlist, user, "Info.plist isn't root-owned"),
            (InstallPaths.appInfoPlist, nil, "Info.plist doesn't exist"),
            (InstallPaths.daemonExecutable, FileFacts(kind: .regular, owner: 0, mode: 0o775), "MacOS/loophole isn't root-owned"),
            (Self.app + "/Contents", FileFacts(kind: .directory, owner: 501, mode: 0o755), "Contents isn't root-owned"),
            (Self.app + "/Contents/_CodeSignature/CodeResources", user, "CodeResources isn't root-owned"),
            (Self.app + "/Contents/_CodeSignature", FileFacts(kind: .symlink, owner: 0, mode: 0o755), "isn't a plain file or folder"),
            (InstallPaths.webRoot + "/ui/index.html", user, "index.html isn't root-owned"),
        ]
        for (path, f, want) in cases {
            let why = problem(facts: [path: f])
            XCTAssertTrue(why?.contains(want) == true, "\(path): \(why ?? "nil")")
        }
        // A file added to the bundle by someone else, say a Resources folder of the user's.
        let added = problem(
            facts: [Self.app + "/Contents/Resources": FileFacts(kind: .directory, owner: 501, mode: 0o755)],
            list: [Self.app + "/Contents": ["Info.plist", "MacOS", "Resources"]])
        XCTAssertTrue(added?.contains("Resources isn't root-owned") == true, added ?? "nil")
        let unreadable = Serve.installProblem(
            executable: InstallPaths.daemonExecutable, facts: facts(), list: { $0 == Self.app ? nil : Self.tree[$0] })
        XCTAssertTrue(unreadable?.contains("can't be read") == true, unreadable ?? "nil")
    }

    /// `loophole setup-window` is the window's, handed over before the CLI parses anything; the CLI itself doesn't
    /// take it.
    func testTheSetupWindowIsRoutedBeforeTheCLI() {
        XCTAssertTrue(CLI.isSetupWindow(["setup-window"]))
        XCTAssertTrue(CLI.isSetupWindow(["setup-window", "extra"]), "the window's own check refuses the extra argument")
        for args in [[], ["serve"], ["status"], ["enroll"], ["help", "setup-window"]] {
            XCTAssertFalse(CLI.isSetupWindow(args), "\(args)")
        }
        guard case .failure = CLI.parse(["setup-window"]) else { return XCTFail("the CLI mustn't run the window") }
        XCTAssertTrue(CLI.usage.contains("Installed as \(InstallPaths.daemonExecutable)"))
    }

    // MARK: Support/, as install.sh installs it

    func plist(_ name: String) throws -> [String: Any] {
        let data = try Data(contentsOf: Self.support.appendingPathComponent(name))
        return try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    }

    func testTheBundlesInfoPlist() throws {
        let info = try plist("Info.plist")
        let executable = (InstallPaths.daemonExecutable as NSString).lastPathComponent
        XCTAssertEqual(info["CFBundleExecutable"] as? String, executable, "the daemon is the bundle's main executable")
        XCTAssertEqual(executable, "loophole")
        XCTAssertEqual(info["CFBundleIdentifier"] as? String, "local.secure-local-loophole")
        XCTAssertEqual(info["CFBundleIdentifier"] as? String, DaemonIdentity.launchAgentLabel)
        XCTAssertEqual(info["CFBundleName"] as? String, "Secure Localhost Loophole", "what the Touch ID sheet names")
        XCTAssertEqual(
            (info["CFBundleName"] as? String).map { $0 + ".app" }, (InstallPaths.appBundle as NSString).lastPathComponent)
        XCTAssertEqual(info["CFBundleDisplayName"] as? String, "Secure Localhost Loophole")
        XCTAssertEqual(info["CFBundlePackageType"] as? String, "APPL")
        XCTAssertEqual(info["LSUIElement"] as? Bool, true, "no Dock icon, for the daemon or its window")
        XCTAssertEqual(info["LSMinimumSystemVersion"] as? String, "26.0")
        XCTAssertEqual(info["CFBundleShortVersionString"] as? String, DaemonIdentity.version)
        for key in ["NSLocationUsageDescription", "NSLocationWhenInUseUsageDescription"] {
            let words = try XCTUnwrap(info[key] as? String, key)
            XCTAssertTrue(words.contains("Wi-Fi network's name"), "\(key): \(words)")
            XCTAssertTrue(words.hasPrefix("Secure Localhost Loophole "), "\(key): \(words)")
        }
        XCTAssertNil(info["NSLocationAlwaysUsageDescription"], "never asks for more than it needs")
    }

    /// Under the hardened runtime, Location must be named in the signature; nothing else is.
    func testTheEntitlements() throws {
        let entitlements = try plist("loophole.entitlements")
        XCTAssertEqual(entitlements.keys.sorted(), ["com.apple.security.personal-information.location"])
        XCTAssertEqual(entitlements["com.apple.security.personal-information.location"] as? Bool, true)
    }

    func testTheLaunchAgentRunsTheBundlesExecutable() throws {
        let agent = try plist("local.secure-local-loophole.plist")
        XCTAssertEqual(agent["Label"] as? String, DaemonIdentity.launchAgentLabel)
        XCTAssertEqual(agent["ProgramArguments"] as? [String], [InstallPaths.daemonExecutable, "serve"])
    }

    func testTheOldLayoutsFilesAreGone() {
        XCTAssertFalse(FileManager.default.fileExists(atPath: Self.support.appendingPathComponent("loophole-setup-Info.plist").path))
        XCTAssertFalse(
            FileManager.default.fileExists(
                atPath: EnrollmentTests.repoRoot.appendingPathComponent("Sources/loophole-setup").path),
            "the setup window is `loophole setup-window`, in SLLSetupWindow")
    }
}
