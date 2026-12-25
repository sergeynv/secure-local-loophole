// Whose install it is (docs/DESIGN.md 11): `loophole serve` serves only for the account that installed it, and any
// other account's exits 0 before it touches anything. Serve.gate is the first thing Serve.run does; here it's decided
// over fake file facts and contents, so no file is read and no socket opened.

import Darwin
import Foundation
import NIOConcurrencyHelpers
@testable import SLLDaemon
import SLLSetup
import XCTest

final class InstallOwnerTests: XCTestCase {
    let path = InstallPaths.installerUID

    /// A root-owned install with the uid file in it, 644; `overrides` replace a path's facts (nil: it doesn't exist).
    func facts(_ overrides: [String: FileFacts?] = [:]) -> (String) -> FileFacts? {
        { p in
            if let f = overrides[p] { return f }
            return p == InstallPaths.installerUID
                ? FileFacts(kind: .regular, owner: 0, mode: 0o644) : FileFacts(kind: .directory, owner: 0, mode: 0o755)
        }
    }

    /// A reader that answers `content` and counts its reads.
    final class Reader: @unchecked Sendable {
        let content: String?
        private(set) var reads: [String] = []
        init(_ content: String?) { self.content = content }
        func read(_ path: String) -> [UInt8]? {
            reads.append(path)
            return content.map { Array($0.utf8) }
        }
    }

    /// The gate's exit and what it wrote to stderr (stdout must stay empty).
    func gate(uid: uid_t, facts: @escaping (String) -> FileFacts?, reader: Reader) -> (ExitCode?, String) {
        let out = NIOLockedValueBox("")
        let err = NIOLockedValueBox("")
        let io = CLIOutput(out: { s in out.withLockedValue { $0 += s } }, err: { s in err.withLockedValue { $0 += s } })
        let code = Serve.gate(uid: uid, io: io, facts: facts, read: reader.read)
        XCTAssertEqual(out.withLockedValue { $0 }, "", "the gate writes to stderr only")
        return (code, err.withLockedValue { $0 })
    }

    func testThePath() {
        XCTAssertEqual(InstallPaths.installerUID, "/usr/local/libexec/secure-local-loophole/installer-uid")
    }

    func testTheInstallingAccountServes() {
        let reader = Reader("501\n")
        XCTAssertEqual(Serve.owner(uid: 501, facts: facts(), read: reader.read), .thisAccount)
        let (code, err) = gate(uid: 501, facts: facts(), reader: reader)
        XCTAssertNil(code, "the installing account goes on to serve")
        XCTAssertEqual(err, "")
        XCTAssertEqual(reader.reads, [path, path])
    }

    func testAnotherAccountExitsZeroAtOnce() {
        let reader = Reader("501\n")
        XCTAssertEqual(Serve.owner(uid: 502, facts: facts(), read: reader.read), .otherAccount(installer: 501))
        let (code, err) = gate(uid: 502, facts: facts(), reader: reader)
        XCTAssertEqual(code, .ok, "exit 0: KeepAlive {SuccessfulExit: false} leaves it stopped")
        XCTAssertTrue(err.contains("installed for uid 501, and this is uid 502: not serving"), err)
    }

    func testAMissingFileServesNoAccount() {
        for uid: uid_t in [501, 502] {
            let reader = Reader(nil)
            let (code, err) = gate(uid: uid, facts: facts([path: FileFacts?.none]), reader: reader)
            XCTAssertEqual(code, .ok, "uid \(uid)")
            XCTAssertTrue(err.contains("\(path) doesn't exist"), err)
            XCTAssertTrue(err.contains("run scripts/install.sh again"), err)
            XCTAssertEqual(reader.reads, [], "nothing is read that isn't there")
        }
        // Not installed at all: the folder above it is missing too.
        let (code, err) = gate(uid: 501, facts: facts([InstallPaths.root: FileFacts?.none]), reader: Reader("501\n"))
        XCTAssertEqual(code, .ok)
        XCTAssertTrue(err.contains("\(InstallPaths.root) doesn't exist"), err)
    }

    func testAFileAnyoneButRootCouldHaveWrittenIsNeverRead() {
        let cases: [(String, FileFacts)] = [
            (path, FileFacts(kind: .regular, owner: 501, mode: 0o644)),  // the user's own
            (path, FileFacts(kind: .regular, owner: 0, mode: 0o664)),  // group-writable
            (path, FileFacts(kind: .regular, owner: 0, mode: 0o646)),  // world-writable
            (path, FileFacts(kind: .symlink, owner: 0, mode: 0o755)),
            (path, FileFacts(kind: .directory, owner: 0, mode: 0o755)),
            (InstallPaths.root, FileFacts(kind: .directory, owner: 501, mode: 0o755)),
            ("/usr/local", FileFacts(kind: .directory, owner: 0, mode: 0o777)),
        ]
        for (place, f) in cases {
            let reader = Reader("502\n")
            XCTAssertEqual(
                Serve.owner(uid: 502, facts: facts([place: f]), read: reader.read),
                .unknown(refusal(place, f)), "\(place) \(f)")
            let (code, err) = gate(uid: 502, facts: facts([place: f]), reader: reader)
            XCTAssertEqual(code, .ok, "\(place) \(f): no account serves, even the one the file names")
            XCTAssertTrue(err.contains(place), err)
            XCTAssertEqual(reader.reads, [], "\(place) \(f): never read")
        }
    }

    /// TrustedPath's words for each case above.
    func refusal(_ path: String, _ f: FileFacts) -> String {
        if f.kind == .symlink || f.kind == .directory && path == self.path { return "\(path) isn't a plain file" }
        return "\(path) isn't root-owned and closed to others"
    }

    func testAMalformedFileServesNoAccount() {
        let malformed = [
            "", "\n", "501", "501\n\n", " 501\n", "501 \n", "+501\n", "-1\n", "0\n", "0501\n", "5o1\n", "501\r\n",
            "501\n502\n", "4294967295\n", "4294967296\n", "12345678901\n", String(repeating: "1", count: 70) + "\n",
            "501\0\n",
        ]
        for content in malformed {
            let reader = Reader(content)
            XCTAssertEqual(
                Serve.owner(uid: 501, facts: facts(), read: reader.read), .unknown("\(path) doesn't hold a uid"),
                "\(content.debugDescription)")
            let (code, err) = gate(uid: 501, facts: facts(), reader: reader)
            XCTAssertEqual(code, .ok, "\(content.debugDescription)")
            XCTAssertTrue(err.contains("doesn't hold a uid, so the install names no account to serve"), err)
        }
        let (code, err) = gate(uid: 501, facts: facts(), reader: Reader(nil))
        XCTAssertEqual(code, .ok, "a file that can't be read")
        XCTAssertTrue(err.contains("\(path) can't be read"), err)
    }

    func testTheUIDsInstallShWrites() {
        XCTAssertEqual(Serve.parseUID(Array("501\n".utf8)), 501)
        XCTAssertEqual(Serve.parseUID(Array("1\n".utf8)), 1)
        XCTAssertEqual(Serve.parseUID(Array("4294967294\n".utf8)), 4_294_967_294)
        XCTAssertNil(Serve.parseUID(Array("4294967295\n".utf8)), "uid_t.max is no one")
    }

    func testReadSmallFileStopsAfter65BytesAndWontFollowASymlink() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sll-owner-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let small = dir.appendingPathComponent("small").path
        let large = dir.appendingPathComponent("large").path
        let link = dir.appendingPathComponent("link").path
        try Data("501\n".utf8).write(to: URL(fileURLWithPath: small))
        try Data(repeating: 0x31, count: 4096).write(to: URL(fileURLWithPath: large))
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: small)
        XCTAssertEqual(Serve.readSmallFile(small), Array("501\n".utf8))
        XCTAssertEqual(Serve.readSmallFile(large)?.count, 65)
        XCTAssertNil(Serve.parseUID(Serve.readSmallFile(large) ?? []))
        XCTAssertNil(Serve.readSmallFile(link), "O_NOFOLLOW")
        XCTAssertNil(Serve.readSmallFile(dir.appendingPathComponent("absent").path))
    }
}
