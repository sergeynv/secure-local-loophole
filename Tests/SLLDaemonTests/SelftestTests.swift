// `loophole selftest --sockets` without its sockets (docs/PLAN.md step 9): the command line, the report, and how
// s_client's output is read: the device signer named under TLS 1.3 and 1.2, LibreSSL's silence under TLS 1.3 as
// inconclusive, the server certificate the server CA's and naming the address alone; and that a tool it runs can't
// hold it forever. The checks themselves open sockets: the user runs them.

import Crypto
import Foundation
import NIOConcurrencyHelpers
import SLLCerts
import SLLCore
@testable import SLLDaemon
import X509
import XCTest

final class SelftestTests: XCTestCase {
    func testTheCommandLine() {
        XCTAssertEqual(try CLI.parse(["selftest", "--sockets"]).get(), .selftest)
        XCTAssertThrowsError(try CLI.parse(["selftest"]).get(), "it says it opens sockets")
        XCTAssertThrowsError(try CLI.parse(["selftest", "--sockets", "-v"]).get())
        XCTAssertNotNil(CLI.rootRefusal(.selftest, uid: 0, euid: 0), "never as root")
        XCTAssertTrue(CLI.usage.contains("selftest --sockets"))
    }

    func testTheReportCountsInconclusiveApart() {
        let out = NIOLockedValueBox("")
        let io = CLIOutput(out: { s in out.withLockedValue { $0 += s } }, err: { _ in })
        let ok = Selftest.report([
            .init(name: "a", ok: true, detail: ""), .init(name: "b", outcome: .inconclusive, detail: "LibreSSL"),
        ], io: io)
        XCTAssertEqual(ok, .ok)
        XCTAssertEqual(out.withLockedValue { $0 }, "ok    a\n??    b: LibreSSL\nall 1 conclusive checks passed, 1 inconclusive (??: read its line)\n")
        out.withLockedValue { $0 = "" }
        let failed = Selftest.report([.init(name: "a", ok: false, detail: "why"), .init(name: "b", ok: true, detail: "")], io: io)
        XCTAssertEqual(failed, .failure)
        XCTAssertTrue(out.withLockedValue { $0 }.hasSuffix("FAIL  a: why\nok    b\n1 of 2 checks failed\n"))
    }

    static let signer = "Selftest, SLL device signing"
    static let withNames = """
        CONNECTED(00000005)
        ---
        Acceptable client certificate CA names
        /CN=Selftest, SLL device signing
        Requested Signature Algorithms: ECDSA+SHA256
        ---
        HTTP/1.1 200 OK
        loophole selftest ok
        """

    func testTheSignerNamedInTheCertificateRequest() {
        let c = Selftest.caNamesCheck(label: "TLS 1.2", output: Self.withNames, signerName: Self.signer, tool: "LibreSSL 3.3.6")
        XCTAssertEqual(c.outcome, .ok)
        XCTAssertEqual(Selftest.caNames(Self.withNames), ["/CN=Selftest, SLL device signing"])
        let other = Self.withNames.replacingOccurrences(of: "SLL device signing", with: "SLL CA 1")
        XCTAssertEqual(Selftest.caNamesCheck(label: "TLS 1.2", output: other, signerName: Self.signer, tool: "LibreSSL").outcome, .failed,
                       "a server CA named instead of the signer")
    }

    func testLibreSSLsSilenceUnderTLS13IsInconclusive() {
        let silent = "No client certificate CA names sent\n---\nHTTP/1.1 200 OK\nloophole selftest ok\n"
        XCTAssertEqual(Selftest.caNamesCheck(label: "TLS 1.3", output: silent, signerName: Self.signer, tool: "LibreSSL 3.3.6").outcome, .inconclusive)
        XCTAssertEqual(Selftest.caNamesCheck(label: "TLS 1.2", output: silent, signerName: Self.signer, tool: "LibreSSL 3.3.6").outcome, .failed)
        XCTAssertEqual(Selftest.caNamesCheck(label: "TLS 1.3", output: silent, signerName: Self.signer, tool: "OpenSSL 3.4").outcome, .failed)
        let refused = "No client certificate CA names sent\nwrite:errno=54\n"
        XCTAssertEqual(Selftest.caNamesCheck(label: "TLS 1.3", output: refused, signerName: Self.signer, tool: "LibreSSL").outcome, .failed,
                       "no answer: nothing to be unsure about")
    }

    /// A tool that ignores SIGTERM is killed after the grace period, and the run ends: `waitUntilExit()` could wait
    /// forever. Its output so far comes back.
    func testAToolThatIgnoresSIGTERMIsKilled() throws {
        let started = Date()
        let out = try Selftest.run(
            "/bin/sh", ["-c", "trap '' TERM; echo $$; exec /bin/sleep 30"], input: Data(), timeout: 0.3, grace: 0.3)
        XCTAssertLessThan(Date().timeIntervalSince(started), 10)
        let pid = try XCTUnwrap(Int32(out.trimmingCharacters(in: .whitespacesAndNewlines)), out)
        XCTAssertEqual(kill(pid, 0), -1, "it's gone")
        XCTAssertEqual(errno, ESRCH)
    }

    /// A grandchild holding the output open (the tool itself gone) doesn't hold the run past its deadline either.
    func testTheRunHasAnOverallDeadline() throws {
        let started = Date()
        let out = try Selftest.run("/bin/sh", ["-c", "/bin/sleep 5 & echo started"], input: Data(), timeout: 0.3, grace: 0.3)
        XCTAssertLessThan(Date().timeIntervalSince(started), 4, "not until the grandchild ends")
        XCTAssertEqual(out, "started\n")
    }

    func testAToolThatEndsIsntSignalled() throws {
        let out = try Selftest.run("/bin/cat", [], input: Data("hello".utf8), timeout: 5, grace: 0.3)
        XCTAssertEqual(out, "hello")
    }

    func testTheServerCertificateIsTheServerCAsNamingTheAddressAlone() throws {
        let loopback = IPv4Address(127, 0, 0, 1)
        let ca = try ServerCA.create(record: CARecord(number: 1, ranges: [try IPv4CIDR("127.0.0.0/24")]), hostLabel: "Selftest", key: SoftwareSigningKey())
        let good = try ServerCertificates.issue(ca: ca, addresses: [loopback])
        let output = "Server certificate\n\(try good.certificate.pem())\nsubject=..."
        XCTAssertEqual(Selftest.serverCertificateCheck(output: output, address: loopback, caName: ca.certificate.commonName).outcome, .ok)
        let two = try ServerCertificates.issue(ca: ca, addresses: [loopback, IPv4Address(127, 0, 0, 2)])
        let wide = Selftest.serverCertificateCheck(output: "\(try two.certificate.pem())", address: loopback, caName: ca.certificate.commonName)
        XCTAssertEqual(wide.outcome, .failed)
        XCTAssertTrue(wide.detail.contains("127.0.0.2"))
        XCTAssertEqual(Selftest.serverCertificateCheck(output: "no certificate", address: loopback, caName: "x").outcome, .failed)
    }
}
