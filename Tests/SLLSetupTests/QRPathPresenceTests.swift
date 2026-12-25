// The QR code (CoreImage, decoded with CIDetector), what the app trusts on disk, and the presence gate's map of
// LocalAuthentication's errors. Ported from smgw's SMGApproveTests/LimitsQRPathClientTests.swift.

import CoreGraphics
import Foundation
import LocalAuthentication
import SLLCore
@testable import SLLSetup
import XCTest

/// The QR code: CoreImage, level M, version 4 for every setup URL, decodable.
final class QRCodeTests: XCTestCase {
    let url = "http://10.20.30.15:9171/setup/#c=" + EnrollmentCode.random().base64url

    func testEverySetupURLIsAVersion4Code() throws {
        XCTAssertEqual(url.utf8.count, 55)
        XCTAssertEqual(try QRCode.moduleCount(url), 33, "version 4: 17 + 4 × 4")
        // The longest an IPv4 address makes it.
        let longest = "http://192.168.200.200:9171/setup/#c=" + EnrollmentCode.random().base64url
        XCTAssertEqual(try QRCode.moduleCount(longest), 33)
    }

    func testItDecodesToTheSameURL() throws {
        let image = try QRCode.image(url, scale: 8, quiet: 4)
        XCTAssertEqual(image.width, (33 + 8) * 8)
        XCTAssertEqual(image.height, image.width)
        XCTAssertEqual(QRCode.decode(image), [url])
    }

    func testTheSessionsPayloadDecodes() throws {
        let s = try SetupSession.begin(F.request(), gate: FakeGate(), now: { F.start })
        let payload = try XCTUnwrap(s.qrPayload)
        XCTAssertEqual(QRCode.decode(try QRCode.image(payload)), [payload])
    }

    func testItIsDeterministicAndDistinct() throws {
        let a = try bitmap(try QRCode.image(url))
        XCTAssertEqual(a, try bitmap(try QRCode.image(url)))
        let other = "http://10.20.30.15:9171/setup/#c=" + EnrollmentCode.random().base64url
        XCTAssertNotEqual(a, try bitmap(try QRCode.image(other)))
        XCTAssertEqual(QRCode.decode(try QRCode.image(other)), [other])
    }

    func testOnlyBlackAndWhite() throws {
        let pixels = try bitmap(try QRCode.image(url, scale: 2))
        XCTAssertEqual(Set(pixels), [0, 255], "nearest neighbour: no grey")
    }

    /// The red channel of every pixel.
    func bitmap(_ image: CGImage) throws -> [UInt8] {
        let w = image.width
        let h = image.height
        var data = [UInt8](repeating: 0, count: w * h * 4)
        let ctx = try XCTUnwrap(
            CGContext(
                data: &data, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
        ctx.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
        return stride(from: 0, to: data.count, by: 4).map { data[$0] }
    }
}

/// What the app and the daemon trust on disk.
final class TrustedPathTests: XCTestCase {
    func facts(_ overrides: [String: FileFacts] = [:]) -> (String) -> FileFacts? {
        { path in
            if let f = overrides[path] { return f }
            let file = path.hasSuffix("/loophole-setup") || path.hasSuffix(".plist") || path.hasSuffix("/loophole")
            return FileFacts(kind: file ? .regular : .directory, owner: 0, mode: 0o755)
        }
    }

    func testThePaths() {
        XCTAssertEqual(InstallPaths.root, "/usr/local/libexec/secure-local-loophole")
        XCTAssertEqual(InstallPaths.daemonExecutable, "/usr/local/libexec/secure-local-loophole/loophole")
        XCTAssertEqual(
            InstallPaths.appExecutable,
            "/usr/local/libexec/secure-local-loophole/Secure Localhost Loophole.app/Contents/MacOS/loophole-setup")
        XCTAssertEqual(InstallPaths.webRoot, "/usr/local/libexec/secure-local-loophole/web")
    }

    func testARootOwnedChainIsTrusted() throws {
        XCTAssertNoThrow(try TrustedPath.check(InstallPaths.appExecutable, facts: facts()))
        XCTAssertNoThrow(try TrustedPath.check(InstallPaths.daemonExecutable, facts: facts()))
        XCTAssertNoThrow(try TrustedPath.check(InstallPaths.webRoot, directory: true, facts: facts()))
        XCTAssertNoThrow(try TrustedPath.checkRunningInstalled(executable: InstallPaths.appExecutable, facts: facts()))
    }

    func testAnythingALocalProcessCouldHaveWrittenIsRefused() {
        let user = FileFacts(kind: .directory, owner: 501, mode: 0o755)
        let groupWritable = FileFacts(kind: .directory, owner: 0, mode: 0o775)
        let worldWritable = FileFacts(kind: .regular, owner: 0, mode: 0o666)
        let link = FileFacts(kind: .symlink, owner: 0, mode: 0o755)
        let cases: [(String, FileFacts)] = [
            ("/usr/local", user), ("/usr/local/libexec", groupWritable), (InstallPaths.root, link),
            (InstallPaths.appBundle, user), (InstallPaths.appExecutable, worldWritable),
            (InstallPaths.appExecutable, FileFacts(kind: .regular, owner: 501, mode: 0o755)),
            (InstallPaths.appExecutable, FileFacts(kind: .directory, owner: 0, mode: 0o755)),
            (InstallPaths.appExecutable, FileFacts(kind: .regular, owner: 0, mode: 0o4757)),
        ]
        for (path, f) in cases {
            XCTAssertSetupError(try TrustedPath.check(InstallPaths.appExecutable, facts: facts([path: f])), .notInstalled, path)
        }
        XCTAssertSetupError(
            try TrustedPath.check(InstallPaths.appExecutable, facts: { $0 == InstallPaths.appExecutable ? nil : self.facts()($0) }),
            .notInstalled, "doesn't exist")
        XCTAssertSetupError(try TrustedPath.check(InstallPaths.webRoot, facts: facts()), .notInstalled, "plain file")
        XCTAssertSetupError(try TrustedPath.check("usr/local/x", facts: facts()), .notInstalled)
        XCTAssertSetupError(try TrustedPath.check("/usr/local/libexec/../x", facts: facts()), .notInstalled)
        XCTAssertSetupError(try TrustedPath.check("/usr/local/./libexec", directory: true, facts: facts()), .notInstalled)
    }

    func testOnlyTheInstalledCopyRuns() {
        for path in [
            "/Users/example/src/secure-local-loophole/.build/debug/loophole-setup",
            "/Users/example/Other.app/Contents/MacOS/loophole-setup", InstallPaths.appExecutable + "2", nil,
        ] {
            XCTAssertSetupError(try TrustedPath.checkRunningInstalled(executable: path, facts: facts()), .notInstalled)
        }
        XCTAssertSetupError(
            try TrustedPath.checkRunningInstalled(
                executable: InstallPaths.appExecutable,
                facts: facts([InstallPaths.appInfoPlist: FileFacts(kind: .regular, owner: 501, mode: 0o644)])),
            .notInstalled, "Info.plist")
    }

    func testOnThisMac() {
        XCTAssertNoThrow(try TrustedPath.check("/usr/bin/true"))
        XCTAssertNoThrow(try TrustedPath.check("/usr/bin", directory: true))
        XCTAssertSetupError(try TrustedPath.check(FileManager.default.temporaryDirectory.path, directory: true), .notInstalled)
        XCTAssertNotNil(TrustedPath.ownExecutable())
        XCTAssertSetupError(try TrustedPath.checkRunningInstalled(), .notInstalled, "runs only as")
    }
}

/// LocalAuthentication's errors, as the daemon gets them. The sheet itself is never shown by a test.
final class PresenceErrorTests: XCTestCase {
    func la(_ code: LAError.Code) -> NSError { NSError(domain: LAErrorDomain, code: code.rawValue) }

    func testTheMap() {
        let cases: [(LAError.Code, SetupAppError.Code)] = [
            (.userCancel, .cancelled), (.userFallback, .cancelled), (.systemCancel, .cancelled), (.appCancel, .cancelled),
            (.authenticationFailed, .denied), (.passcodeNotSet, .unavailable), (.notInteractive, .unavailable),
            (.biometryNotAvailable, .unavailable), (.biometryNotEnrolled, .unavailable), (.biometryLockout, .unavailable),
            (.invalidContext, .denied),
        ]
        for (la, code) in cases {
            XCTAssertEqual(PresenceErrors.map(self.la(la), timedOut: false, timeout: 60).code, code, "\(la)")
        }
        XCTAssertEqual(PresenceErrors.map(la(.userCancel), timedOut: false, timeout: 60).message, "the user cancelled")
    }

    func testATimeoutWinsOverTheWithdrawnSheet() {
        // Withdrawing the sheet at the timeout makes LocalAuthentication answer appCancel or systemCancel.
        for e in [la(.appCancel), la(.systemCancel), nil] {
            XCTAssertEqual(
                PresenceErrors.map(e, timedOut: true, timeout: 60), SetupAppError(.timedOut, "nobody answered within 60 s"))
        }
    }

    func testAnythingElseIsADenial() {
        XCTAssertEqual(PresenceErrors.map(nil, timedOut: false, timeout: 60).code, .denied)
        XCTAssertEqual(PresenceErrors.map(NSError(domain: NSPOSIXErrorDomain, code: 1), timedOut: false, timeout: 60).code, .denied)
        XCTAssertEqual(PresenceErrors.map(NSError(domain: LAErrorDomain, code: -99_999), timedOut: false, timeout: 60).code, .denied)
    }

    func testNoWayToAskIsUnavailable() {
        for e in [la(.passcodeNotSet), la(.biometryNotAvailable), nil] {
            XCTAssertEqual(PresenceErrors.map(e, timedOut: false, timeout: 60, asking: false).code, .unavailable)
        }
    }
}
