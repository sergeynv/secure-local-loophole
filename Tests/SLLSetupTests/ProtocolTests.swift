// The wire between the daemon and the setup app: round trips, sorted keys, and strict decoding both ways.

import Foundation
import SLLCore
@testable import SLLSetup
import XCTest

final class ProtocolTests: XCTestCase {
    func data(_ s: String) -> Data { Data(s.utf8) }

    // MARK: Round trips

    func testTheEnrollRequestAsTheDesignWritesIt() throws {
        let text = """
            {"address":"10.20.30.15","choices":[{"address":"10.20.30.15","ca":{"name":"Example MacBook Pro, SLL CA 1",\
            "number":1,"ranges":["10.20.30.0/23","10.20.40.0/23"],"sha256":"\(F.ca1.sha256.hex)"},\
            "label":"Office Wi-Fi (en0 · Wi-Fi)"}],"expires_in":600,"host_label":"Example MacBook Pro","type":"enroll"}
            """
        let request = try SetupWire.decodeLine(EnrollRequest.self, from: data(text + "\n"))
        XCTAssertEqual(request, F.request(choices: [F.choices[0]]))
        XCTAssertNoThrow(try request.validate())
        // Encoded compact, keys sorted, `/` unescaped, one line.
        XCTAssertEqual(F.line(request), text + "\n")
    }

    func testEveryMessageRoundTrips() throws {
        let request = F.request()
        XCTAssertEqual(try SetupWire.decodeLine(EnrollRequest.self, from: try SetupWire.encodeLine(request)), request)

        let events: [DaemonEvent] = [
            .caDownloaded, .caTrusted, .redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad]),
            .redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: []), .profileFetched,
            .enrolled(port: 8443), .address(F.ethernet), .closed(why: "the network is no longer trusted"),
        ]
        for e in events {
            XCTAssertEqual(try SetupWire.decodeLine(DaemonEvent.self, from: try SetupWire.encodeLine(e)), e)
        }
        XCTAssertEqual(
            F.line(DaemonEvent.redeemed(name: "My iPad", model: "iPad", from: F.ipad, caFrom: [F.ipad])),
            #"{"ca_from":["10.20.30.40"],"event":"redeemed","from":"10.20.30.40","model":"iPad","name":"My iPad","type":"event"}"#
                + "\n")
        XCTAssertEqual(F.line(DaemonEvent.enrolled(port: 8443)), #"{"event":"enrolled","port":8443,"type":"event"}"# + "\n")
        XCTAssertEqual(F.line(DaemonEvent.caDownloaded), #"{"event":"ca-downloaded","type":"event"}"# + "\n")

        let started = Started(codeSHA256: SHA256Fingerprint(of: Data("code".utf8)), address: F.wifi)
        let outputs: [AppOutput] = [
            .started(started), .event(.cancel), .event(.address(F.ethernet)), .event(.approve), .event(.reject),
            .event(.closed(why: "cancelled")), .failure(SetupAppError(.denied, "authentication failed")),
        ]
        for o in outputs { XCTAssertEqual(try AppOutput.decode(try o.line()), o) }
        XCTAssertEqual(F.line(AppEvent.approve), #"{"event":"approve","type":"event"}"# + "\n")
        XCTAssertEqual(F.line(AppEvent.reject), #"{"event":"reject","type":"event"}"# + "\n")
        XCTAssertEqual(
            String(decoding: try AppOutput.started(started).line(), as: UTF8.self),
            #"{"address":"10.20.30.15","code_sha256":"\#(started.codeSHA256.hex)","type":"started"}"# + "\n")
        XCTAssertEqual(
            String(decoding: try AppOutput.failure(SetupAppError(.timedOut, "nobody answered within 60 s")).line(), as: UTF8.self),
            #"{"error":"timed-out","message":"nobody answered within 60 s","type":"error"}"# + "\n")
        XCTAssertEqual(
            Set(SetupAppError.Code.allCases.map(\.rawValue)),
            ["denied", "cancelled", "timed-out", "unavailable", "bad-request", "not-installed", "internal"])
    }

    // MARK: Strict decoding

    func testAnUnknownKeyIsRefusedAtAnyDepth() {
        let lines = [
            #"{"type":"event","event":"cancel","extra":1}"#,
            #"{"type":"started","code_sha256":"\#(F.ca1.sha256.hex)","address":"10.20.30.15","expires":600}"#,
            #"{"type":"error","error":"denied","message":"no","retry_after":5}"#,
        ]
        for l in lines { XCTAssertSetupError(try AppOutput.decode(data(l)), .badRequest, "unknown key") }
        XCTAssertSetupError(
            try SetupWire.decodeLine(DaemonEvent.self, from: data(#"{"type":"event","event":"ca-trusted","id":1}"#)),
            .badRequest, "unknown key id")
        var deep = F.line(F.request())
        deep = deep.replacingOccurrences(of: #""number":1"#, with: #""number":1,"pinned":true"#)
        XCTAssertSetupError(try SetupWire.decodeLine(EnrollRequest.self, from: data(deep)), .badRequest, "unknown key pinned")
        let choice = F.line(F.request()).replacingOccurrences(of: #""label":"#, with: #""default":true,"label":"#)
        XCTAssertSetupError(try SetupWire.decodeLine(EnrollRequest.self, from: data(choice)), .badRequest, "unknown key default")
    }

    func testAFieldTheEventDoesntTakeIsRefused() {
        for l in [
            #"{"type":"event","event":"ca-downloaded","port":8443}"#,
            #"{"type":"event","event":"enrolled","port":8443,"why":"done"}"#,
            #"{"type":"event","event":"address","address":"10.20.40.15","name":"My iPad"}"#,
        ] {
            XCTAssertSetupError(try SetupWire.decodeLine(DaemonEvent.self, from: data(l)), .badRequest, "doesn't take")
        }
        XCTAssertSetupError(
            try AppOutput.decode(data(#"{"type":"event","event":"cancel","address":"10.20.40.15"}"#)), .badRequest,
            "doesn't take address")
        XCTAssertSetupError(
            try AppOutput.decode(data(#"{"type":"event","event":"reject","why":"not mine"}"#)), .badRequest, "doesn't take why")
        XCTAssertSetupError(
            try AppOutput.decode(data(#"{"type":"event","event":"approve","address":"10.20.30.40"}"#)), .badRequest,
            "doesn't take address")
        // The daemon's fields aren't the app's at all.
        for l in [#"{"type":"event","event":"approve","from":"10.20.30.40"}"#, #"{"type":"event","event":"approve","ca_from":[]}"#] {
            XCTAssertSetupError(try AppOutput.decode(data(l)), .badRequest, "unknown key")
        }
        XCTAssertSetupError(
            try SetupWire.decodeLine(DaemonEvent.self, from: data(#"{"type":"event","event":"ca-trusted","ca_from":[]}"#)),
            .badRequest, "doesn't take ca_from")
    }

    func testAWrongTypeOrEventIsRefused() {
        let started = F.line(Started(codeSHA256: F.ca1.sha256, address: F.wifi))
        XCTAssertSetupError(try SetupWire.decodeLine(EnrollRequest.self, from: data(started)), .badRequest, "expected \"enroll\"")
        XCTAssertSetupError(
            try SetupWire.decodeLine(DaemonEvent.self, from: try SetupWire.encodeLine(F.request())), .badRequest,
            "expected \"event\"")
        XCTAssertSetupError(try AppOutput.decode(try SetupWire.encodeLine(F.request())), .badRequest, "writes no \"enroll\"")
        // The other side's events.
        XCTAssertSetupError(try AppOutput.decode(try SetupWire.encodeLine(DaemonEvent.caTrusted)), .badRequest, "no event")
        XCTAssertSetupError(
            try SetupWire.decodeLine(DaemonEvent.self, from: try SetupWire.encodeLine(AppEvent.cancel)), .badRequest, "no event")
        for e in [AppEvent.approve, .reject] {
            XCTAssertSetupError(
                try SetupWire.decodeLine(DaemonEvent.self, from: try SetupWire.encodeLine(e)), .badRequest, "no event")
        }
        XCTAssertSetupError(try AppOutput.decode(data(#"{"type":"error","error":"no-key","message":"x"}"#)), .badRequest)
        XCTAssertSetupError(try AppOutput.decode(data(#"{"type":7}"#)), .badRequest, "wrong type")
    }

    func testAMissingFieldOrABadValueIsRefused() {
        let cases: [(String, String)] = [
            (#"{"type":"event","event":"redeemed","name":"My iPad","model":"iPad","ca_from":[]}"#, "missing from"),
            (#"{"type":"event","event":"redeemed","name":"My iPad","model":"iPad","from":"10.20.30.40"}"#, "missing ca_from"),
            (#"{"type":"event","event":"redeemed","name":"My iPad","model":"iPad","from":"10.20.30.40","ca_from":"10.20.30.40"}"#,
             "wrong type"),
            (#"{"type":"event","event":"redeemed","name":"My iPad","model":"iPad","from":"10.20.30.40","ca_from":["10.20.30"]}"#,
             "ca_from"),
            (#"{"type":"event","event":"redeemed","name":"My iPad","model":"iPad","from":"10.20.30.40","#
                + #""ca_from":["10.20.30.40","10.20.30.40"]}"#, "names an address twice"),
            (#"{"type":"event","event":"redeemed","name":"My iPad","model":"iPad","from":"10.20.30.40","ca_from":["#
                + (1...9).map { #""10.20.30.\#($0)""# }.joined(separator: ",") + "]}", "more than 8"),
            (#"{"type":"event","event":"enrolled"}"#, "missing port"),
            (#"{"type":"event","event":"enrolled","port":70000}"#, "isn't a TCP port"),
            (#"{"type":"event","event":"enrolled","port":"8443"}"#, "wrong type"),
            (#"{"type":"event","event":"closed"}"#, "missing why"),
            (#"{"type":"event","event":"closed","why":null}"#, "null"),
            (#"{"type":"event","event":"address","address":"10.20.40"}"#, "address"),
            (#"{"type":"event"}"#, "missing event"),
        ]
        for (l, why) in cases {
            XCTAssertSetupError(try SetupWire.decodeLine(DaemonEvent.self, from: data(l)), .badRequest, why)
        }
        XCTAssertSetupError(
            try AppOutput.decode(data(#"{"type":"started","code_sha256":"\#(F.ca1.sha256.hex.uppercased())","address":"10.20.30.15"}"#)),
            .badRequest, "code_sha256")
        XCTAssertSetupError(try AppOutput.decode(data(#"{"type":"started","address":"10.20.30.15"}"#)), .badRequest, "missing code_sha256")
        let noChoices = F.line(F.request()).replacingOccurrences(of: #""expires_in":600,"#, with: "")
        XCTAssertSetupError(try SetupWire.decodeLine(EnrollRequest.self, from: data(noChoices)), .badRequest, "missing expires_in")
    }

    func testOneObjectPerLine() {
        let one = #"{"type":"event","event":"cancel"}"#
        XCTAssertEqual(try AppOutput.decode(data(one)), .event(.cancel), "without its newline too")
        for l in [one + one, one + " " + one, one + "\n" + one, one + "\r\n", one + "x", "[" + one + "]", "", "\n"] {
            XCTAssertSetupError(try AppOutput.decode(data(l)), .badRequest)
        }
    }

    func testLinesAreAtMost64KiB() throws {
        let fits = String(repeating: "a", count: SetupWire.maxLineBytes - 64)
        let ok = #"{"type":"event","event":"closed","why":"\#(fits)"}"#
        XCTAssertLessThanOrEqual(ok.utf8.count, SetupWire.maxLineBytes)
        XCTAssertEqual(try AppOutput.decode(data(ok + "\n")), .event(.closed(why: fits)))
        let long = #"{"type":"event","event":"closed","why":"\#(fits + String(repeating: "a", count: 100))"}"#
        XCTAssertSetupError(try AppOutput.decode(data(long)), .badRequest, "longer than 64 KiB")
        XCTAssertSetupError(try SetupWire.encodeLine(AppEvent.closed(why: fits + String(repeating: "a", count: 100))), .internal)
    }

    // MARK: The request's checks

    func testTheRequestsChecks() {
        XCTAssertNoThrow(try F.request().validate())
        XCTAssertNoThrow(try F.request(address: F.lab).validate())
        let c = F.choices
        let cases: [(EnrollRequest, String)] = [
            (F.request(address: F.ipad), "isn't one of the choices"),
            (F.request(choices: []), "1 to 16"),
            (F.request(choices: Array(repeating: c[0], count: 2)), "offered twice"),
            (F.request(expiresIn: 0), "expires_in"),
            (F.request(expiresIn: 3601), "expires_in"),
            (EnrollRequest(hostLabel: "", address: F.wifi, expiresIn: 600, choices: c), "host_label"),
            (F.request(choices: [EnrollRequest.Choice(address: F.wifi, label: "", ca: F.ca1)]), "label"),
            // The CA must cover the address it's shown for.
            (F.request(choices: [EnrollRequest.Choice(address: F.wifi, label: "Office Wi-Fi", ca: F.ca2)]), "doesn't cover"),
            (
                F.request(choices: [
                    c[0], EnrollRequest.Choice(address: F.ethernet, label: "x", ca: .init(number: 1, name: "Other", ranges: F.ca1.ranges, sha256: F.ca1.sha256)),
                ]), "described two ways"
            ),
            (F.request(choices: [EnrollRequest.Choice(address: F.wifi, label: "x", ca: .init(number: 0, name: "n", ranges: F.ca1.ranges, sha256: F.ca1.sha256))]), "starts at 1"),
            (F.request(choices: [EnrollRequest.Choice(address: F.wifi, label: "x", ca: .init(number: 1, name: "n", ranges: [], sha256: F.ca1.sha256))]), "1 to 8 ranges"),
        ]
        for (r, why) in cases { XCTAssertSetupError(try r.validate(), .badRequest, why) }
        for bad in ["127.0.0.1", "169.254.1.2", "0.0.0.0"] {
            let a = F.ip(bad)
            let ca = EnrollRequest.CA(number: 1, name: "n", ranges: [F.cidr("0.0.0.0/0")], sha256: F.ca1.sha256)
            XCTAssertSetupError(
                try F.request(address: a, choices: [EnrollRequest.Choice(address: a, label: "x", ca: ca)]).validate(),
                .badRequest, "can listen on")
        }
    }
}
