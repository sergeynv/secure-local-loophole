// Where an install puts SLL's files (docs/DESIGN.md 11), and what the setup app and the daemon trust on disk: only
// root-owned files in root-owned folders. Adapted from smgw's SMGApprove/TrustedPath.swift (37d8c24), without the
// pinned presence key.
//
// Any process running as the user can write every user file, `/usr/local` wherever Unix permissions let it, and can
// copy or hard-link the app's executable into a bundle of its own, with its own name in the Touch ID sheet. So the
// daemon checks at start that it runs as the root-owned installed copy, in its root-owned bundle; it spawns its setup
// window only from that path, and the window checks the same before it asks for Touch ID.
//
//   /usr/local/libexec/secure-local-loophole/              root:wheel, 755, no symlink anywhere
//     Secure Localhost Loophole.app/Contents/Info.plist    CFBundleExecutable loophole, the Location prompt's words
//     Secure Localhost Loophole.app/Contents/MacOS/loophole the daemon, the CLI and the setup window, in one binary
//     web/                                                 web/device and web/ui
//     local.secure-local-loophole.plist                    the LaunchAgent, as installed in /Library/LaunchAgents
//     installer-uid                                        the only account whose loophole serve serves

import Darwin
import Foundation

/// The install's paths. Compiled in: no setting, variable or user file can point SLL elsewhere.
public enum InstallPaths {
    public static let root = "/usr/local/libexec/secure-local-loophole"
    /// The app. Its `CFBundleName` is what the Touch ID sheet and the Location prompt name, and macOS charges what its
    /// main executable is granted (Location) to it.
    public static let appBundle = root + "/Secure Localhost Loophole.app"
    /// `loophole`, the bundle's main executable: the daemon the LaunchAgent runs, the CLI, and the setup window, which
    /// the daemon spawns from this path (`loophole setup-window`).
    public static let daemonExecutable = appBundle + "/Contents/MacOS/loophole"
    public static let appInfoPlist = appBundle + "/Contents/Info.plist"
    /// The web files, replaced by each install and read when the daemon starts.
    public static let webRoot = root + "/web"
    /// The installing account's uid, in decimal, then a newline: the only account whose `loophole serve` serves.
    public static let installerUID = root + "/installer-uid"
}

/// What `lstat` says about a path, as far as trust goes.
public struct FileFacts: Equatable, Sendable {
    public enum Kind: Equatable, Sendable { case directory, regular, symlink, other }
    public var kind: Kind
    public var owner: uid_t
    public var mode: mode_t

    public init(kind: Kind, owner: uid_t, mode: mode_t) {
        self.kind = kind
        self.owner = owner
        self.mode = mode
    }

    init(_ st: stat) {
        switch st.st_mode & S_IFMT {
        case S_IFDIR: kind = .directory
        case S_IFREG: kind = .regular
        case S_IFLNK: kind = .symlink
        default: kind = .other
        }
        owner = st.st_uid
        mode = st.st_mode & 0o7777
    }

    /// Owned by root and writable by nobody else.
    public var isRootOnly: Bool { owner == 0 && mode & 0o022 == 0 }
}

public enum TrustedPath {
    public static func lstatFacts(_ path: String) -> FileFacts? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        return FileFacts(st)
    }

    /// Checks `path` and every folder above it: each exists, isn't a symlink, is owned by root and isn't group- or
    /// world-writable. The last component must be a regular file, or a folder if `directory`. Throws `not-installed`.
    public static func check(
        _ path: String, directory: Bool = false, facts: (String) -> FileFacts? = lstatFacts
    ) throws(SetupAppError) {
        guard path.hasPrefix("/"), !path.split(separator: "/").contains(where: { $0 == ".." || $0 == "." }) else {
            throw SetupAppError(.notInstalled, "\(path) isn't an absolute, plain path")
        }
        let parts = path.split(separator: "/").map(String.init)
        let chain = ["/"] + parts.indices.map { "/" + parts[...$0].joined(separator: "/") }
        for (i, prefix) in chain.enumerated() {
            guard let f = facts(prefix) else { throw SetupAppError(.notInstalled, "\(prefix) doesn't exist") }
            let last = i == chain.count - 1
            let want: FileFacts.Kind = last && !directory ? .regular : .directory
            guard f.kind == want else {
                throw SetupAppError(.notInstalled, "\(prefix) isn't a \(want == .regular ? "plain file" : "folder")")
            }
            guard f.isRootOnly else { throw SetupAppError(.notInstalled, "\(prefix) isn't root-owned and closed to others") }
        }
    }

    /// This process's executable, as the kernel exec'd it, with symlinks resolved.
    public static func ownExecutable() -> String? {
        var size: UInt32 = 0
        _ = _NSGetExecutablePath(nil, &size)
        var buffer = [CChar](repeating: 0, count: Int(size) + 1)
        guard _NSGetExecutablePath(&buffer, &size) == 0, let real = realpath(buffer, nil) else { return nil }
        defer { free(real) }
        return String(cString: real)
    }

    /// The setup window, and `loophole location-request`, run only as the installed, root-owned copy, in its
    /// root-owned bundle. A copy, or a hard link in a bundle of another process's (its own Info.plist, so its own name
    /// in the sheet or the prompt), is refused, and so is a build in the checkout.
    public static func checkRunningInstalled(
        executable: String? = ownExecutable(), facts: (String) -> FileFacts? = lstatFacts,
        command: String = SetupWire.command
    ) throws(SetupAppError) {
        guard let executable, executable == InstallPaths.daemonExecutable else {
            throw SetupAppError(
                .notInstalled,
                "loophole \(command) runs only as \(InstallPaths.daemonExecutable) (this is "
                    + "\(executable ?? "unknown"))")
        }
        try check(executable, facts: facts)
        try check(InstallPaths.appInfoPlist, facts: facts)
    }
}
