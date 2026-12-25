// The setup listener end to end, in memory (docs/PLAN.md step 7): the plain page naming the right CA, its profile, the
// probe, redemption with its defences and limits, the identity profile's ticket, the first sign-in, and every way a
// setup closes. Adapted from smgw's Tests/SMGWebTests/EnrollmentFlowTests.swift: two CAs instead of one, the issuer
// instead of signed records.

import Foundation
import NIOCore
import SLLCerts
import SLLCore
import SLLProxy
@testable import SLLWeb
import XCTest

final class EnrollmentFlowTests: XCTestCase {
    // MARK: The whole run

    func testAWholeSetupFromTheQRToEnrolled() throws {
        let h = try WebHarness()
        h.issuer.change { $0.real = true }  // a real key, certificate and PKCS#12, through /usr/bin/openssl
        var progresses: [SetupProgress?] = [h.setup.progress]
        XCTAssertEqual(h.setup.progress?.stage, .open)
        XCTAssertEqual(h.setup.address, MacFixture.wifi)

        // The QR opens the plain page; the code stays in the fragment, so the request carries none.
        let plain = try h.connect(tls: false)
        let page = try XCTUnwrap(plain.get("/setup/"))
        XCTAssertEqual(page.status, 200)
        XCTAssertEqual(page.header("content-type"), "text/html; charset=utf-8")
        XCTAssertTrue(page.text.contains(h.mac.ca1.fingerprint.grouped), "the fingerprint, in groups of four")
        XCTAssertTrue(page.text.contains("Compare this fingerprint with the Mac's window"))
        XCTAssertTrue(page.text.contains("<b>Example MacBook Pro, SLL CA 1</b>"))
        XCTAssertTrue(page.text.contains("10.20.30.0/23, 10.20.40.0/23"))
        XCTAssertTrue(page.text.contains(#"href="/setup/ca.mobileconfig">Download the profile</a>"#), "a real link")
        XCTAssertTrue(page.text.contains("Certificate Trust Settings"))
        let csp = try XCTUnwrap(page.header("content-security-policy"))
        XCTAssertTrue(csp.contains("connect-src https://10.20.30.15:9171;"), csp)
        XCTAssertTrue(csp.contains("script-src 'self'"), csp)
        XCTAssertFalse(csp.contains("unsafe"), csp)
        XCTAssertEqual(plain.get("/setup/setup.js")?.header("content-type"), "text/javascript; charset=utf-8")

        // The CA profile.
        let caProfile = try XCTUnwrap(plain.get("/setup/ca.mobileconfig"))
        XCTAssertEqual(caProfile.status, 200)
        XCTAssertEqual(caProfile.header("content-type"), "application/x-apple-aspen-config")
        XCTAssertEqual(caProfile.header("content-disposition"), #"attachment; filename="sll-ca-1.mobileconfig""#)
        XCTAssertEqual(caCertificate(inProfile: caProfile), Data(h.mac.ca1.der))
        XCTAssertEqual(h.setup.progress?.stage, .caDownloaded)
        progresses.append(h.setup.progress)

        // The probe, over https.
        let secure = try h.connect()
        let probe = try XCTUnwrap(secure.get("/setup/probe", headers: ["Origin: http://10.20.30.15:9171"]))
        XCTAssertEqual(probe.status, 200)
        XCTAssertEqual(probe.json?["ca_sha256"] as? String, h.mac.ca1.fingerprint.hex)
        XCTAssertEqual(h.setup.progress?.stage, .caTrusted)
        progresses.append(h.setup.progress)

        // The enroll page: its token, the home link at the host the device used, no old profile, CA 2 offered.
        let enroll = try XCTUnwrap(secure.get("/enroll/"))
        XCTAssertEqual(enroll.status, 200)
        XCTAssertNotNil(TestResponse.csrf(in: enroll.text))
        XCTAssertTrue(enroll.text.contains(#"href="https://10.20.30.15:8443/">Open home</a>"#), enroll.text)
        XCTAssertTrue(enroll.text.contains(#"<div id="old" class="card warn" hidden>"#))
        XCTAssertTrue(enroll.text.contains(#"href="/enroll/ca/2.mobileconfig""#))
        XCTAssertTrue(enroll.header("content-security-policy")?.contains("connect-src 'self'") ?? false)
        XCTAssertTrue(enroll.text.contains(#"<span id="profileName">Example MacBook Pro, SLL device (…)</span>"#))

        // Redemption: the code checked, a ticket, the cleaned name; nothing issued until the Mac approves.
        let redeemed = try XCTUnwrap(h.redeem(on: secure, name: "Office's iPad <b>"))
        XCTAssertEqual(redeemed.status, 200, redeemed.text)
        let json = try XCTUnwrap(redeemed.json)
        let ticket = try XCTUnwrap(json["ticket"] as? String)
        XCTAssertEqual(Set(json.keys), ["ticket", "profile", "status", "profile_name"])
        XCTAssertEqual(json["profile"] as? String, "/enroll/profile?t=\(ticket)")
        XCTAssertEqual(json["status"] as? String, "/enroll/status?t=\(ticket)")
        XCTAssertEqual(json["profile_name"] as? String, "Example MacBook Pro, SLL device (Offices iPad b)", "cleaned")
        XCTAssertEqual(h.issuer.contents.requests, [], "nothing issued before the Mac approves")
        XCTAssertEqual(h.setup.progress?.stage, .redeemed)
        XCTAssertNil(h.setup.progress?.device)
        XCTAssertEqual(h.setup.progress?.redeemedBy, .init(name: "Offices iPad b", model: "iPad", from: MacFixture.device))
        progresses.append(h.setup.progress)

        // Waiting for the setup window: the status says so, and the profile isn't there.
        var status = secure.get("/enroll/status?t=\(ticket)", headers: ["Sec-Fetch-Site: same-origin"])
        XCTAssertEqual(status?.json as? NSDictionary, ["approved": false, "ready": false, "fetched": false, "installed": false])
        let early = try XCTUnwrap(secure.get("/enroll/profile?t=\(ticket)", headers: ["Sec-Fetch-Site: same-origin"]))
        XCTAssertEqual(early.status, 409)
        XCTAssertTrue(early.text.contains("approve the device in the setup window on the Mac first"), early.text)

        // The window's Approve: the issuer called once, with the cleaned name and the model.
        XCTAssertTrue(h.setup.approve())
        XCTAssertFalse(h.setup.approve(), "once")
        XCTAssertFalse(h.setup.reject(), "answered already")
        XCTAssertEqual(h.issuer.contents.requests, [
            EnrollmentRequest(name: "Offices iPad b", model: "iPad", from: MacFixture.device, replaces: nil),
        ])
        let enrolled = try XCTUnwrap(h.issuer.contents.enrolled.first)
        XCTAssertEqual(enrolled.name, "Offices iPad b", "cleaned to [A-Za-z0-9 ._-]")
        XCTAssertEqual(h.setup.progress?.stage, .approved)
        XCTAssertEqual(h.setup.progress?.device, enrolled.deviceID.rawValue)
        progresses.append(h.setup.progress)

        status = secure.get("/enroll/status?t=\(ticket)", headers: ["Sec-Fetch-Site: same-origin"])
        XCTAssertEqual(status?.json as? NSDictionary, ["approved": true, "ready": true, "fetched": false, "installed": false])

        // The identity profile, once.
        let download = try XCTUnwrap(secure.get("/enroll/profile?t=\(ticket)", headers: ["Sec-Fetch-Site: same-origin"]))
        XCTAssertEqual(download.status, 200)
        XCTAssertEqual(download.header("content-type"), "application/x-apple-aspen-config")
        XCTAssertEqual(download.header("content-disposition"), #"attachment; filename="sll-device.mobileconfig""#)
        XCTAssertEqual(download.body, enrolled.profile.data)
        let payload = try XCTUnwrap((download.plist?["PayloadContent"] as? [[String: Any]])?.first)
        XCTAssertEqual(payload["PayloadType"] as? String, "com.apple.security.pkcs12")
        XCTAssertEqual(download.plist?["PayloadDisplayName"] as? String, "Example MacBook Pro, SLL device (Offices iPad b)")
        // The real kind: a PKCS#12 from openssl and its password, not the fast kind's stand-in.
        XCTAssertTrue(h.issuer.contents.identities.isEmpty)
        let pkcs12 = try XCTUnwrap(payload["PayloadContent"] as? Data)
        XCTAssertNotEqual(pkcs12, Data("a stand-in PKCS#12".utf8))
        XCTAssertGreaterThan(pkcs12.count, 300)
        XCTAssertEqual(pkcs12.first, 0x30, "DER")
        XCTAssertNotNil(payload["Password"] as? String)
        XCTAssertEqual(h.setup.progress?.stage, .profileFetched)
        progresses.append(h.setup.progress)
        let again = try XCTUnwrap(secure.get("/enroll/profile?t=\(ticket)"))
        XCTAssertEqual(again.status, 410)
        XCTAssertTrue(again.text.contains("only once"))
        XCTAssertEqual(secure.get("/enroll/status?t=\(ticket)")?.json?["fetched"] as? Bool, true)

        // The first sign-in with the new certificate, on home: the daemon calls certificateSeen.
        h.setup.certificateSeen(try SHA256Fingerprint(hex: String(repeating: "ab", count: 32)), port: 8443)
        XCTAssertEqual(h.setup.progress?.installed, false, "another certificate")
        h.setup.certificateSeen(enrolled.fingerprint, port: 8443)
        XCTAssertEqual(h.setup.progress?.installed, true)
        XCTAssertEqual(secure.get("/enroll/status?t=\(ticket)")?.json?["installed"] as? Bool, true)
        progresses.append(h.setup.progress)

        // 30 s of grace, then the setup closes.
        XCTAssertEqual(h.setup.nextDeadline, h.clock.now.addingTimeInterval(30))
        h.clock.advance(29)
        h.setup.checkDeadlines()
        XCTAssertTrue(h.setup.isOpen)
        h.clock.advance(1)
        h.setup.checkDeadlines()
        XCTAssertFalse(h.setup.isOpen)
        XCTAssertNil(h.setup.address, "the setup listener closes")
        XCTAssertEqual(h.setup.progress?.closed, .enrolled)
        progresses.append(h.setup.progress)
        let done = try XCTUnwrap(secure.get("/enroll/"))
        XCTAssertEqual(done.status, 410)
        XCTAssertTrue(done.text.contains("This device is set up."))

        XCTAssertEqual(h.events.all, [
            .caDownloaded, .caTrusted,
            .redeemed(name: "Offices iPad b", model: "iPad", from: MacFixture.device, caFrom: [MacFixture.device]),
            .profileFetched, .firstSeen(port: 8443), .closed(.enrolled),
        ])
        XCTAssertEqual(h.issuer.contents.requests.count, 1)

        // The progress, at every step: never the code, nor its hash, nor the ticket.
        let encoder = JSONEncoder()
        for progress in progresses {
            let text = String(decoding: try encoder.encode(progress), as: UTF8.self)
            for secret in [h.code.base64url, h.code.sha256.hex, ticket] {
                XCTAssertFalse(text.contains(secret), text)
            }
        }
    }

    // MARK: Two CAs

    func testThePlainPageNamesAndServesTheCACoveringTheSetupsAddress() throws {
        let h = try WebHarness(start: MacFixture.office)
        let ca1 = h.mac.ca1, ca2 = h.mac.ca2
        let plain = try h.connect(tls: false, from: MacFixture.officeDevice, local: MacFixture.office)
        let page = try XCTUnwrap(plain.get("/setup/"))
        XCTAssertEqual(page.status, 200)
        XCTAssertTrue(page.text.contains("<b>Example MacBook Pro, SLL CA 2</b>"), page.text)
        XCTAssertTrue(page.text.contains("10.20.60.0/23"))
        XCTAssertTrue(page.text.contains(ca2.fingerprint.grouped))
        XCTAssertFalse(page.text.contains("SLL CA 1"))
        XCTAssertFalse(page.text.contains(ca1.fingerprint.grouped))
        XCTAssertFalse(page.text.contains("10.20.30.0/23"))

        let profile = try XCTUnwrap(plain.get("/setup/ca.mobileconfig"))
        XCTAssertEqual(profile.header("content-disposition"), #"attachment; filename="sll-ca-2.mobileconfig""#)
        XCTAssertEqual(caCertificate(inProfile: profile), Data(ca2.der))
        // The other CA's profile is never on plain http.
        for path in ["/enroll/ca/1.mobileconfig", "/enroll/ca/2.mobileconfig"] {
            XCTAssertEqual(try h.connect(tls: false, from: MacFixture.officeDevice, local: MacFixture.office).get(path)?.status,
                           404, path)
        }

        // Over https, under CA 2: the probe names CA 2, the enroll page offers CA 1, and serves it.
        let secure = try h.connect(from: MacFixture.officeDevice, local: MacFixture.office)
        XCTAssertEqual(secure.get("/setup/probe")?.json?["ca_sha256"] as? String, ca2.fingerprint.hex)
        let enroll = try XCTUnwrap(secure.get("/enroll/"))
        XCTAssertTrue(enroll.text.contains(#"<section id="others" hidden>"#), enroll.text)
        XCTAssertTrue(enroll.text.contains(#"href="/enroll/ca/1.mobileconfig">Download Example MacBook Pro, SLL CA 1</a>"#))
        XCTAssertTrue(enroll.text.contains("For the addresses 10.20.30.0/23, 10.20.40.0/23"))
        XCTAssertFalse(enroll.text.contains("/enroll/ca/2.mobileconfig"), "the covering CA is installed already")
        let other = try XCTUnwrap(secure.get("/enroll/ca/1.mobileconfig"))
        XCTAssertEqual(other.status, 200)
        XCTAssertEqual(other.header("content-type"), "application/x-apple-aspen-config")
        XCTAssertEqual(other.header("content-disposition"), #"attachment; filename="sll-ca-1.mobileconfig""#)
        XCTAssertEqual(caCertificate(inProfile: other), Data(ca1.der))
        for path in ["/enroll/ca/3.mobileconfig", "/enroll/ca/01.mobileconfig", "/enroll/ca/.mobileconfig", "/enroll/ca/1"] {
            XCTAssertEqual(secure.get(path)?.status, 404, path)
        }
        let post = secure.request(secure.post("/enroll/ca/1.mobileconfig", body: "", headers: [])).last
        XCTAssertEqual(post?.status, 405)
    }

    func testWithOneCATheEnrollPageOffersNoOthers() throws {
        let h = try WebHarness(context: try MacFixture.shared.context(cas: [MacFixture.shared.ca1]))
        let enroll = try XCTUnwrap(try h.connect().get("/enroll/"))
        XCTAssertEqual(enroll.status, 200)
        XCTAssertFalse(enroll.text.contains(#"id="others""#))
        XCTAssertEqual(try h.connect().get("/enroll/ca/2.mobileconfig")?.status, 404)
    }

    // MARK: The probe

    func testTheProbeAnswersOverTLSWithCORSForTheHTTPPageOnly() throws {
        let h = try WebHarness()
        XCTAssertEqual(try h.connect(tls: false).get("/setup/probe")?.status, 404, "never over plain http")
        XCTAssertEqual(h.events.all, [])
        XCTAssertEqual(try h.connect(tls: false).get("/setup/ca.mobileconfig")?.status, 200)
        let c = try h.connect()
        let probe = try XCTUnwrap(c.get("/setup/probe", headers: ["Origin: http://10.20.30.15:9171"]))
        XCTAssertEqual(probe.status, 200)
        XCTAssertEqual(probe.json?["ca_sha256"] as? String, h.mac.ca1.fingerprint.hex)
        XCTAssertEqual(probe.header("access-control-allow-origin"), "http://10.20.30.15:9171")
        XCTAssertEqual(probe.header("vary"), "Origin")
        XCTAssertNil(probe.header("access-control-allow-credentials"))
        XCTAssertNil(probe.header("cross-origin-resource-policy"), "the http page reads it")
        XCTAssertEqual(h.setup.progress?.stage, .caTrusted)
        XCTAssertEqual(h.events.all, [.caDownloaded, .caTrusted])
        // A foreign origin gets the same fixed header, which names only the http page: the browser refuses it.
        let foreign = try XCTUnwrap(c.get("/setup/probe", headers: ["Origin: https://elsewhere.example"]))
        XCTAssertEqual(foreign.header("access-control-allow-origin"), "http://10.20.30.15:9171")
        // Other pages carry no CORS at all.
        XCTAssertNil(c.get("/enroll/")?.header("access-control-allow-origin"))
        XCTAssertEqual(c.request(c.post("/setup/probe", body: "", headers: [])).last?.status, 405)
    }

    // MARK: Wrong, used and expired codes

    func testAWrongCodeIsRefusedAndCounted() throws {
        let h = try WebHarness()
        let c = try h.connect()
        let r = try XCTUnwrap(h.redeem(on: c, code: EnrollmentCode.random().base64url))
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.json?["error"] as? String, "wrong")
        XCTAssertEqual(h.setup.progress?.wrongCodes, 1)
        // A malformed code counts the same.
        XCTAssertEqual(h.redeem(on: c, code: "short")?.json?["error"] as? String, "wrong")
        XCTAssertEqual(h.setup.progress?.wrongCodes, 2)
        XCTAssertTrue(h.issuer.contents.requests.isEmpty)
        // The right code still works.
        XCTAssertEqual(h.redeem(on: try h.connect(from: "10.20.30.41"))?.status, 200)
    }

    func testACodeIsRedeemedOnceOnly() throws {
        let h = try WebHarness()
        XCTAssertEqual(h.redeem(on: try h.connect())?.status, 200)
        let second = try XCTUnwrap(h.redeem(on: try h.connect(from: "10.20.30.99")))
        XCTAssertEqual(second.status, 403)
        XCTAssertEqual(second.json?["error"] as? String, "used")
        XCTAssertTrue(h.issuer.contents.requests.isEmpty, "nothing issued before the Mac approves")
        let page = try XCTUnwrap(try h.connect(tls: false).get("/setup/"))
        XCTAssertEqual(page.status, 410)
        XCTAssertTrue(page.text.contains("already been used"))
        XCTAssertTrue(page.text.contains("choose Reject in the setup window on the Mac"))
        XCTAssertTrue(page.text.contains("Devices › Remove"))
    }

    func testAnExpiredCodeIsRefusedAndTheSetupCloses() throws {
        let h = try WebHarness()
        let c = try h.connect()
        let token = try c.csrfToken()
        XCTAssertEqual(h.setup.nextDeadline, h.clock.now.addingTimeInterval(600))
        h.clock.advance(600)
        let r = try XCTUnwrap(h.redeem(on: c, csrf: token))
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.json?["error"] as? String, "expired")
        XCTAssertTrue(h.issuer.contents.requests.isEmpty)
        XCTAssertEqual(h.setup.progress?.closed, .expired)
        XCTAssertEqual(h.events.all.last, .closed(.expired))
        let page = try XCTUnwrap(try h.connect(tls: false).get("/setup/"))
        XCTAssertEqual(page.status, 410)
        XCTAssertTrue(page.text.contains("This setup has expired"))
        XCTAssertEqual(try h.connect(tls: false).get("/setup/ca.mobileconfig")?.status, 410, "nothing served once closed")
        XCTAssertEqual(c.get("/setup/probe")?.status, 410, "the plain page learns the setup ended")
    }

    func testFiveWrongCodesCloseTheSetup() throws {
        let h = try WebHarness()
        var answers: [String] = []
        for i in 0..<5 {
            let c = try h.connect(from: "10.20.30.\(100 + i)")
            answers.append(h.redeem(on: c, code: EnrollmentCode.random().base64url)?.json?["error"] as? String ?? "?")
        }
        XCTAssertEqual(answers, ["wrong", "wrong", "wrong", "wrong", "wrong"])
        XCTAssertEqual(h.setup.progress?.closed, .tooManyWrongCodes)
        XCTAssertEqual(h.setup.progress?.wrongCodes, 5)
        XCTAssertEqual(h.events.all, [.closed(.tooManyWrongCodes)], "no CA download from them, so no trust tick")
        // The right code is no use now.
        let late = try XCTUnwrap(h.redeem(on: try h.connect(from: "10.20.30.200")))
        XCTAssertEqual(late.json?["error"] as? String, "closed")
        XCTAssertTrue(h.issuer.contents.requests.isEmpty)
        let page = try XCTUnwrap(try h.connect(tls: false).get("/setup/"))
        XCTAssertTrue(page.text.contains("Too many wrong codes"))
    }

    func testRedemptionsAreRateLimitedPerSourceWithoutLookingAtTheCode() throws {
        var limits = SetupLimits()
        limits.maxWrongCodes = 100
        let h = try WebHarness(limits: limits)
        let c = try h.connect()
        for _ in 0..<3 {
            XCTAssertEqual(h.redeem(on: c, code: EnrollmentCode.random().base64url)?.json?["error"] as? String, "wrong")
        }
        let busy = try XCTUnwrap(h.redeem(on: c))
        XCTAssertEqual(busy.status, 429)
        XCTAssertEqual(busy.json?["error"] as? String, "busy")
        XCTAssertEqual(h.setup.progress?.wrongCodes, 3, "a refused attempt never compares a code")
        XCTAssertEqual(h.setup.progress?.stage, .open, "the right code, refused unseen: still unredeemed")
        // Another source isn't held up; the first one is again after the window.
        XCTAssertEqual(h.redeem(on: try h.connect(from: "10.20.30.41"), code: "x")?.json?["error"] as? String, "wrong")
        h.clock.advance(limits.attemptWindow + 1)
        XCTAssertEqual(h.redeem(on: c)?.status, 200)
    }

    // MARK: The POST's guards (the setup listener has no Fetch Metadata from the engine)

    func testACrossOriginRedeemIsRefusedBeforeAnyCodeIsLookedAt() throws {
        let h = try WebHarness()
        let c = try h.connect()
        let token = try c.csrfToken()
        let origin = c.origin
        let base = ["Content-Type: application/json", "X-SLL-CSRF: \(token)"]
        let cases: [(String, [String], Int, String)] = [
            ("a foreign Origin", base + ["Origin: https://elsewhere.example", "Sec-Fetch-Site: cross-site"], 403, "origin"),
            ("the plain page's origin", base + ["Origin: http://10.20.30.15:9171", "Sec-Fetch-Site: same-site"], 403, "origin"),
            ("another address of the Mac", base + ["Origin: https://10.20.40.15:9171"], 403, "origin"),
            ("no Origin", base, 403, "origin"),
            ("two Origins", base + ["Origin: \(origin)", "Origin: \(origin)"], 403, "origin"),
            ("cross-site metadata", base + ["Origin: \(origin)", "Sec-Fetch-Site: cross-site"], 403, "origin"),
            ("same-site metadata", base + ["Origin: \(origin)", "Sec-Fetch-Site: same-site"], 403, "origin"),
            ("no CSRF token", ["Content-Type: application/json", "Origin: \(origin)"], 403, "csrf"),
            ("a wrong CSRF token", ["Content-Type: application/json", "Origin: \(origin)", "X-SLL-CSRF: x"], 403, "csrf"),
            ("two CSRF tokens", base + ["Origin: \(origin)", "X-SLL-CSRF: \(token)"], 403, "csrf"),
            ("a form post", ["Content-Type: application/x-www-form-urlencoded", "Origin: \(origin)", "X-SLL-CSRF: \(token)"], 415, "content-type"),
            ("text/plain", ["Content-Type: text/plain", "Origin: \(origin)", "X-SLL-CSRF: \(token)"], 415, "content-type"),
            ("no content type", ["Origin: \(origin)", "X-SLL-CSRF: \(token)"], 415, "content-type"),
        ]
        for (what, headers, status, error) in cases {
            let r = try XCTUnwrap(h.redeem(on: c, csrf: token, headers: headers), what)
            XCTAssertEqual(r.status, status, what)
            XCTAssertEqual(r.json?["error"] as? String, error, what)
        }
        XCTAssertEqual(h.setup.progress?.wrongCodes, 0)
        XCTAssertEqual(h.setup.progress?.stage, .open)
        XCTAssertTrue(h.issuer.contents.requests.isEmpty)
        // The same request, as the page sends it, goes through; JSON with a charset is still JSON.
        let page = ["Content-Type: application/json; charset=utf-8", "X-SLL-CSRF: \(token)", "Origin: \(origin)",
                    "Sec-Fetch-Site: same-origin"]
        XCTAssertEqual(h.redeem(on: c, csrf: token, headers: page)?.status, 200)
    }

    func testAnOversizedOrMalformedBodyIsRefused() throws {
        let h = try WebHarness()
        let c = try h.connect()
        let token = try c.csrfToken()
        let headers = ["Origin: \(c.origin)", "Content-Type: application/json", "X-SLL-CSRF: \(token)"]
        XCTAssertEqual(c.request(c.post("/enroll/redeem", body: "not json", headers: headers)).last?.status, 400)
        XCTAssertEqual(c.request(c.post("/enroll/redeem", body: #"{"name":"x"}"#, headers: headers)).last?.status, 400)
        let big = #"{"code":"x","name":"\#(String(repeating: "a", count: 2000))"}"#
        XCTAssertEqual(c.request(c.post("/enroll/redeem", body: big, headers: headers)).last?.status, 413)
        XCTAssertEqual(h.setup.progress?.wrongCodes, 0)
    }

    func testNothingButTheSetupPageIsServedOverPlainHTTP() throws {
        let h = try WebHarness()
        let c = try h.connect(tls: false)
        let body = #"{"code":"\#(h.code.base64url)"}"#
        let post = c.request(c.post("/enroll/redeem", body: body, headers: [
            "Origin: http://10.20.30.15:9171", "Content-Type: application/json",
        ])).last
        XCTAssertEqual(post?.status, 404)
        for path in ["/setup/probe", "/enroll/", "/enroll/enroll.js", "/enroll/profile?t=x", "/enroll/status?t=x",
                     "/enroll/ca/1.mobileconfig", "/enroll/ca/2.mobileconfig", "/", "/setup"] {
            XCTAssertEqual(try h.connect(tls: false).get(path)?.status, 404, path)
        }
        XCTAssertEqual(c.request(c.post("/setup/", body: "", headers: [])).last?.status, 405)
        XCTAssertTrue(h.issuer.contents.requests.isEmpty)
        XCTAssertEqual(h.setup.progress?.wrongCodes, 0)
    }

    // MARK: The identity profile

    func testTheProfileGoesOnlyToTheAddressThatRedeemed() throws {
        let h = try WebHarness()
        let ticket = try XCTUnwrap(h.redeem(on: try h.connect())?.json?["ticket"] as? String)
        let other = try h.connect(from: "10.20.30.99")
        XCTAssertEqual(other.get("/enroll/profile?t=\(ticket)")?.status, 404, "before approval too")
        XCTAssertTrue(h.setup.approve())
        XCTAssertEqual(other.get("/enroll/profile?t=\(ticket)")?.status, 404)
        XCTAssertEqual(h.setup.progress?.stage, .approved, "not spent by the wrong address")
        XCTAssertEqual(try h.connect().get("/enroll/profile?t=\(ticket)")?.status, 200)
    }

    func testTheProfileIsServedOnceAndOnlyByGET() throws {
        let h = try WebHarness()
        let c = try h.connect()
        let ticket = try XCTUnwrap(h.redeem(on: c)?.json?["ticket"] as? String)
        XCTAssertTrue(h.setup.approve())
        XCTAssertEqual(c.get("/enroll/profile?t=\(Token.random())")?.status, 404)
        XCTAssertEqual(c.get("/enroll/profile")?.status, 404)
        XCTAssertEqual(c.get("/enroll/profile?t=\(ticket)&t=\(ticket)")?.status, 404, "a repeated key is ambiguous")
        XCTAssertEqual(c.request("HEAD /enroll/profile?t=\(ticket) HTTP/1.1\r\nHost: \(c.host)\r\n\r\n").last?.status, 405)
        let post = c.request(c.post("/enroll/profile?t=\(ticket)", body: "", headers: [
            "Origin: \(c.origin)", "Sec-Fetch-Site: same-origin",
        ])).last
        XCTAssertEqual(post?.status, 405)
        XCTAssertEqual(post?.header("allow"), "GET")
        XCTAssertEqual(c.get("/enroll/profile?t=\(ticket)", headers: ["Sec-Fetch-Site: cross-site"])?.status, 403)
        XCTAssertEqual(c.get("/enroll/status?t=\(Token.random())")?.status, 404)
        XCTAssertEqual(c.get("/enroll/status?t=\(ticket)", headers: ["Sec-Fetch-Site: cross-site"])?.status, 403)
        XCTAssertEqual(h.setup.progress?.stage, .approved, "nothing spent yet")
        XCTAssertEqual(c.get("/enroll/profile?t=\(ticket)", headers: ["Sec-Fetch-Site: same-origin"])?.status, 200)
        let gone = try XCTUnwrap(c.get("/enroll/profile?t=\(ticket)"))
        XCTAssertEqual(gone.status, 410)
        XCTAssertEqual(try h.connect().get("/enroll/profile?t=\(ticket)")?.status, 410)
        XCTAssertEqual(h.events.all.filter { $0 == .profileFetched }.count, 1)
    }

    func testAnUnfetchedProfileIsDroppedAfterTenMinutes() throws {
        let h = try WebHarness()
        let c = try h.connect()
        let ticket = try XCTUnwrap(h.redeem(on: c)?.json?["ticket"] as? String)
        h.clock.advance(120)
        XCTAssertTrue(h.setup.approve())
        XCTAssertEqual(h.setup.nextDeadline, h.clock.now.addingTimeInterval(600), "10 minutes from the approval")
        h.clock.advance(600)
        let r = try XCTUnwrap(c.get("/enroll/profile?t=\(ticket)"))
        XCTAssertEqual(r.status, 410)
        XCTAssertEqual(h.setup.progress?.closed, .profileNotFetched)
        XCTAssertEqual(h.events.all.last, .closed(.profileNotFetched))
    }

    func testAFetchedProfileThatNeverSignsInClosesTheSetup() throws {
        let h = try WebHarness()
        let c = try h.connect()
        let ticket = try XCTUnwrap(h.redeem(on: c)?.json?["ticket"] as? String)
        XCTAssertTrue(h.setup.approve())
        XCTAssertEqual(c.get("/enroll/profile?t=\(ticket)")?.status, 200)
        h.clock.advance(h.setup.limits.signInWait)
        h.setup.checkDeadlines()
        XCTAssertEqual(h.setup.progress?.closed, .noSignIn)
    }

    // MARK: The issuer

    func testTheIssuerGetsTheCleanedNameOrTheModelsWord() throws {
        let h = try WebHarness()
        let r = try XCTUnwrap(h.redeem(on: try h.connect(), name: "  ☃️ ", model: "iPhone"))
        XCTAssertEqual(r.status, 200)
        XCTAssertEqual(r.json?["profile_name"] as? String, "Example MacBook Pro, SLL device (iPhone)")
        XCTAssertEqual(h.events.all.last, .redeemed(name: "iPhone", model: "iPhone", from: MacFixture.device, caFrom: []))
        XCTAssertTrue(h.setup.approve())
        XCTAssertEqual(h.issuer.contents.requests, [
            EnrollmentRequest(name: "iPhone", model: "iPhone", from: MacFixture.device, replaces: nil),
        ])

        let other = try WebHarness()
        XCTAssertEqual(other.redeem(on: try other.connect(), model: "Mac")?.status, 400, "only iPad and iPhone")
        XCTAssertTrue(other.issuer.contents.requests.isEmpty)
        let long = String(repeating: "n", count: 60)
        XCTAssertEqual(other.redeem(on: try other.connect(), name: long)?.status, 200)
        XCTAssertTrue(other.setup.approve())
        XCTAssertEqual(other.issuer.contents.requests.first?.name, String(repeating: "n", count: 40))
    }

    func testAThrowingIssuerClosesTheSetupAsEnrollmentFailed() throws {
        let h = try WebHarness()
        h.issuer.change { $0.fail = true }
        let c = try h.connect()
        let ticket = try XCTUnwrap(h.redeem(on: c)?.json?["ticket"] as? String, "the code is good")
        XCTAssertTrue(h.setup.approve())
        XCTAssertEqual(h.setup.progress?.closed, .enrollmentFailed)
        XCTAssertEqual(h.events.all.last, .closed(.enrollmentFailed))
        XCTAssertEqual(c.get("/enroll/status?t=\(ticket)")?.json?["error"] as? String, "closed")
        XCTAssertEqual(c.get("/enroll/profile?t=\(ticket)")?.status, 410)
        h.issuer.change { $0.fail = false }
        XCTAssertEqual(h.redeem(on: try h.connect(from: "10.20.30.99"))?.json?["error"] as? String, "closed", "single use")
        XCTAssertEqual(h.issuer.contents.requests.count, 1)
        let page = try XCTUnwrap(try h.connect(tls: false).get("/setup/"))
        XCTAssertTrue(page.text.contains("Something went wrong on the Mac."))
    }

    func testAnIssuerThatReturnsAfterTheSetupClosedLeavesNoProfile() throws {
        // The issuer runs later, as on a thread of its own; the setup is cancelled meanwhile.
        let h = try WebHarness(start: nil)
        let later = LaterJobs()
        let clock = h.clock
        let setup = EnrollmentSetup(issuer: h.issuer, events: h.events, now: { clock.now }, offload: { later.append($0) })
        let code = EnrollmentCode.random()
        try setup.start(codeSHA256: code.sha256, address: MacFixture.wifi, context: h.context)
        guard case .redeemed(let redeemed) = setup.redeem(
            .init(code: code.base64url, name: "My iPad", model: "iPad", from: MacFixture.device, replaces: nil))
        else { return XCTFail("redeemed") }
        XCTAssertTrue(setup.approve())
        setup.cancel()
        later.drain()
        XCTAssertEqual(h.issuer.contents.requests.count, 1)
        XCTAssertEqual(h.events.all, [
            .redeemed(name: "My iPad", model: "iPad", from: MacFixture.device, caFrom: []), .closed(.cancelled),
        ])
        XCTAssertNil(setup.progress?.device)
        XCTAssertEqual(setup.takeProfile(ticket: redeemed.ticket, from: MacFixture.device), .closed)
    }

    // MARK: The Mac's approval (docs/DESIGN.md 6)

    /// A stolen code gets nothing on its own: the redemption waits for the setup window, and Reject issues nothing.
    func testARejectedRedemptionIssuesNothing() throws {
        let h = try WebHarness()
        let thief = try h.connect(from: "10.20.30.66")
        let ticket = try XCTUnwrap(h.redeem(on: thief, name: "Not mine")?.json?["ticket"] as? String)
        XCTAssertEqual(h.events.all, [.redeemed(name: "Not mine", model: "iPad", from: "10.20.30.66", caFrom: [])])
        XCTAssertEqual(thief.get("/enroll/profile?t=\(ticket)")?.status, 409)
        XCTAssertTrue(h.setup.reject())
        XCTAssertFalse(h.setup.approve(), "too late")
        XCTAssertFalse(h.setup.reject(), "once")
        XCTAssertEqual(h.setup.progress?.closed, .rejected)
        XCTAssertNil(h.setup.address, "the setup listener closes")
        XCTAssertTrue(h.issuer.contents.requests.isEmpty, "never listed, never issued")
        let status = try XCTUnwrap(thief.get("/enroll/status?t=\(ticket)"))
        XCTAssertEqual(status.status, 410)
        XCTAssertEqual(status.json?["error"] as? String, "rejected")
        let profile = try XCTUnwrap(thief.get("/enroll/profile?t=\(ticket)"))
        XCTAssertEqual(profile.status, 410)
        XCTAssertTrue(profile.text.contains("This setup was closed on the Mac"), profile.text)
        // The real device, with the real code, is told the code was used: the user starts again.
        XCTAssertEqual(h.redeem(on: try h.connect())?.json?["error"] as? String, "closed")
        XCTAssertEqual(h.events.all.last, .closed(.rejected))
    }

    func testNoAnswerWithinFiveMinutesClosesTheSetupAsNotApproved() throws {
        let h = try WebHarness()
        let c = try h.connect()
        h.clock.advance(100)
        let ticket = try XCTUnwrap(h.redeem(on: c)?.json?["ticket"] as? String)
        XCTAssertEqual(h.setup.nextDeadline, h.clock.now.addingTimeInterval(300), "5 minutes to approve")
        h.clock.advance(299)
        XCTAssertEqual(c.get("/enroll/status?t=\(ticket)")?.json?["approved"] as? Bool, false)
        h.clock.advance(1)
        let status = try XCTUnwrap(c.get("/enroll/status?t=\(ticket)"))
        XCTAssertEqual(status.status, 410)
        XCTAssertEqual(status.json?["error"] as? String, "not_approved")
        XCTAssertEqual(h.setup.progress?.closed, .notApproved)
        XCTAssertFalse(h.setup.approve(), "too late")
        XCTAssertTrue(h.issuer.contents.requests.isEmpty)
        // Past the code's 10 minutes, the redeemed setup's own clock is what counts.
        XCTAssertEqual(h.events.all.last, .closed(.notApproved))
    }

    // MARK: Progress per address (review L9)

    /// Anyone on the network can make an https request, trusting nothing: only an address that downloaded the CA
    /// profile ticks "trusted". Every address that downloads it is noted, for the setup window's warning.
    func testTheTrustTickAndTheRedemptionNameTheAddressesThatDownloadedTheCAProfile() throws {
        let h = try WebHarness()
        XCTAssertEqual(try h.connect(from: "10.20.30.66").get("/setup/probe")?.status, 200)
        XCTAssertEqual(h.setup.progress?.stage, .open, "an https request alone ticks nothing")
        XCTAssertEqual(try h.connect(tls: false).get("/setup/ca.mobileconfig")?.status, 200)
        XCTAssertEqual(h.setup.progress?.stage, .caDownloaded)
        XCTAssertEqual(try h.connect(from: "10.20.30.66").get("/setup/probe")?.status, 200)
        XCTAssertEqual(h.setup.progress?.stage, .caDownloaded, "not the address that downloaded the profile")
        XCTAssertEqual(try h.connect().get("/setup/probe")?.status, 200)
        XCTAssertEqual(h.setup.progress?.stage, .caTrusted)
        XCTAssertEqual(h.events.all, [.caDownloaded, .caTrusted])

        // More downloads are noted, the first 8 addresses only, and a HEAD isn't a download.
        _ = try h.connect(tls: false, from: "10.20.30.66").request("HEAD /setup/ca.mobileconfig HTTP/1.1\r\nHost: 10.20.30.15:9171\r\n\r\n")
        for i in 0..<10 {
            XCTAssertEqual(try h.connect(tls: false, from: "10.20.31.\(i)").get("/setup/ca.mobileconfig")?.status, 200)
        }
        XCTAssertEqual(h.redeem(on: try h.connect(from: "10.20.30.66"))?.status, 200)
        XCTAssertEqual(h.events.all.last, .redeemed(
            name: "My iPad", model: "iPad", from: "10.20.30.66",
            caFrom: [MacFixture.device] + (0..<7).map { "10.20.31.\($0)" }))
        XCTAssertEqual(h.events.all.filter { $0 == .caDownloaded }.count, 1, "the first download ticks, once")
    }

    func testMovingUnderAnotherCAForgetsTheOtherCAsDownloads() throws {
        let h = try WebHarness()
        XCTAssertEqual(try h.connect(tls: false).get("/setup/ca.mobileconfig")?.status, 200)
        XCTAssertTrue(h.setup.move(to: MacFixture.ethernet), "the same CA")
        XCTAssertEqual(try h.connect(local: MacFixture.ethernet).get("/setup/probe")?.status, 200)
        XCTAssertEqual(h.setup.progress?.stage, .caTrusted, "CA 1's download still counts under CA 1")
        XCTAssertTrue(h.setup.move(to: MacFixture.office))
        XCTAssertEqual(h.setup.progress?.stage, .open)
        XCTAssertEqual(try h.connect(local: MacFixture.office).get("/setup/probe")?.status, 200)
        XCTAssertEqual(h.setup.progress?.stage, .open, "CA 1's download isn't CA 2's")
        XCTAssertEqual(h.redeem(on: try h.connect(local: MacFixture.office))?.status, 200)
        XCTAssertEqual(h.events.all.last, .redeemed(name: "My iPad", model: "iPad", from: MacFixture.device, caFrom: []))
    }

    // MARK: Closes

    func testEveryCloseIsSaidOnThePages() throws {
        let cases: [(SetupCloseReason, String)] = [
            (.cancelled, "This setup was closed on the Mac."),
            (.windowClosed, "This setup was closed on the Mac."),
            (.replaced, "This setup was closed on the Mac."),
            (.networkUntrusted, "The Mac no longer trusts this network"),
            (.casChanged, "The Mac's certificate authorities changed"),
            (.expired, "valid for 10 minutes"),
            (.profileNotFetched, "timed out"),
            (.noSignIn, "timed out"),
            (.tooManyWrongCodes, "Too many wrong codes"),
            (.enrollmentFailed, "Something went wrong"),
            (.rejected, "The Mac rejected this device"),
            (.notApproved, "Nobody approved this device on the Mac within 5 minutes"),
        ]
        for (reason, text) in cases {
            let h = try WebHarness()
            let secure = try h.connect()
            let token = try secure.csrfToken()
            h.setup.cancel(reason)
            XCTAssertEqual(h.events.all.last, .closed(reason), "\(reason)")
            XCTAssertFalse(h.setup.isOpen)
            XCTAssertNil(h.setup.address)
            for (connection, path) in [(try h.connect(tls: false), "/setup/"), (try h.connect(tls: false), "/setup/ca.mobileconfig"),
                                       (secure, "/enroll/"), (secure, "/enroll/ca/2.mobileconfig")] {
                let page = try XCTUnwrap(connection.get(path), "\(reason) \(path)")
                XCTAssertEqual(page.status, 410, "\(reason) \(path)")
                XCTAssertTrue(page.text.contains(text), "\(reason) \(path): \(page.text)")
                XCTAssertTrue(page.text.contains("Secure Localhost Loophole on Example MacBook Pro"))
            }
            XCTAssertEqual(secure.get("/setup/probe")?.status, 410, "\(reason)")
            XCTAssertEqual(h.redeem(on: secure, csrf: token)?.json?["error"] as? String,
                           reason == .expired ? "expired" : "closed", "\(reason)")
            XCTAssertTrue(h.issuer.contents.requests.isEmpty)
            // A second cancel changes nothing.
            h.setup.cancel(.cancelled)
            XCTAssertEqual(h.setup.progress?.closed, reason)
            XCTAssertEqual(h.events.all.filter { if case .closed = $0 { return true } else { return false } }.count, 1)
        }
    }

    func testTheNetworkGoingClosesTheSetup() throws {
        let h = try WebHarness()
        let plain = try h.connect(tls: false)
        XCTAssertEqual(plain.get("/setup/ca.mobileconfig")?.status, 200)
        h.setup.cancel(.networkUntrusted)
        XCTAssertEqual(h.events.all, [.caDownloaded, .closed(.networkUntrusted)])
        XCTAssertEqual(h.setup.progress?.closed, .networkUntrusted)
        let page = try XCTUnwrap(plain.get("/setup/"))
        XCTAssertEqual(page.status, 410)
        XCTAssertTrue(page.text.contains("The Mac no longer trusts this network, so the setup closed."))
        XCTAssertTrue(page.text.contains("localhost:9171</b> › Devices › Add a device"))
    }

    func testANewSetupReplacesTheOldAndCancelCloses() throws {
        let h = try WebHarness()
        let oldCode = h.code!
        let oldID = try XCTUnwrap(h.setup.progress?.id)
        try h.startSetup()
        XCTAssertEqual(h.events.all, [.closed(.replaced)])
        XCTAssertNotEqual(h.setup.progress?.id, oldID)
        XCTAssertEqual(h.setup.progress?.stage, .open)
        XCTAssertEqual(h.redeem(on: try h.connect(), code: oldCode.base64url)?.json?["error"] as? String, "wrong")
        h.setup.cancel()
        XCTAssertEqual(h.events.all.last, .closed(.cancelled))
        XCTAssertEqual(h.redeem(on: try h.connect(from: "10.20.30.99"))?.json?["error"] as? String, "closed")
    }

    // MARK: Where the setup answers

    func testOnlyTheSetupsCurrentAddressServesIt() throws {
        let h = try WebHarness()
        let ethernet = try h.connect(tls: false, local: MacFixture.ethernet)
        let refused = try XCTUnwrap(ethernet.get("/setup/"))
        XCTAssertEqual(refused.status, 404)
        XCTAssertTrue(refused.text.contains("No device setup is running"))

        // Moved to Ethernet, under the same CA: the pages answer there now, and no longer on Wi-Fi.
        XCTAssertTrue(h.setup.move(to: MacFixture.ethernet))
        XCTAssertEqual(h.setup.address, MacFixture.ethernet)
        XCTAssertEqual(h.setup.progress?.address, "10.20.40.15")
        XCTAssertEqual(try h.connect(tls: false, local: MacFixture.ethernet).get("/setup/")?.status, 200)
        XCTAssertEqual(try h.connect(tls: false).get("/setup/")?.status, 404)

        // Moved under CA 2: its page, and the steps start over.
        XCTAssertEqual(try h.connect(tls: false, local: MacFixture.ethernet).get("/setup/ca.mobileconfig")?.status, 200)
        XCTAssertEqual(h.setup.progress?.stage, .caDownloaded)
        XCTAssertTrue(h.setup.move(to: MacFixture.office))
        XCTAssertEqual(h.setup.progress?.stage, .open, "the device needs CA 2's profile now")
        let office = try XCTUnwrap(try h.connect(tls: false, from: MacFixture.officeDevice, local: MacFixture.office)
            .get("/setup/"))
        XCTAssertTrue(office.text.contains("SLL CA 2"))
        let profile = try h.connect(tls: false, from: MacFixture.officeDevice, local: MacFixture.office)
            .get("/setup/ca.mobileconfig")
        XCTAssertEqual(caCertificate(inProfile: profile), Data(h.mac.ca2.der))
        XCTAssertEqual(h.events.all, [.caDownloaded, .caDownloaded])

        // Nowhere a CA doesn't cover; and never after redemption.
        XCTAssertFalse(h.setup.move(to: MacFixture.uncovered))
        XCTAssertEqual(h.setup.address, MacFixture.office)
        XCTAssertEqual(h.redeem(on: try h.connect(from: MacFixture.officeDevice, local: MacFixture.office))?.status, 200)
        XCTAssertFalse(h.setup.move(to: MacFixture.wifi))
        XCTAssertEqual(h.setup.address, MacFixture.office)
    }

    /// The setup listener answers the QR's address only: the admin page's names get the engine's 421, over http and
    /// https alike, and nothing of the admin API is there.
    func testTheSetupListenerIsNeverTheAdminPage() throws {
        let h = try WebHarness()
        func once(_ build: (Connection) -> String, tls: Bool) throws -> TestResponse? {
            let c = try h.connect(tls: tls)
            defer { c.close() }
            return c.request(build(c)).last
        }
        for tls in [false, true] {
            for host in ["localhost:9171", "127.0.0.1:9171", "[::1]:9171", "example-macbook-pro.local:9171",
                         "10.20.30.15:8443", "10.20.40.15:9171", "10.20.30.15"] {
                XCTAssertEqual(try once({ $0.get("/setup/", host: host) }, tls: tls)?.status, 421, "\(host), tls \(tls)")
            }
            for path in ["/", "/api/v1/state", "/api/v1/sockets", "/api/v1/log", "/ui.css"] {
                XCTAssertEqual(try once({ $0.get(path, host: $0.host) }, tls: tls)?.status, 404, "\(path), tls \(tls)")
            }
            for path in ["/api/v1/setup", "/api/v1/devices/x/remove"] {
                let r = try once({ c in
                    c.post(path, body: "{}", headers: [
                        "Origin: \(c.origin)", "Sec-Fetch-Site: same-origin", "Content-Type: application/json",
                        "X-SLL-CSRF: x",
                    ])
                }, tls: tls)
                XCTAssertEqual(r?.status, 404, "\(path), tls \(tls)")
            }
        }
    }

    // MARK: Re-enrolling with an old profile

    func testAnOldIdentityGetsTheRemoveItCardAndIsReplaced() throws {
        let h = try WebHarness()
        // A first enrollment, then a second setup for the same device.
        XCTAssertEqual(h.redeem(on: try h.connect(), name: "My iPad")?.status, 200)
        XCTAssertTrue(h.setup.approve())
        let first = try XCTUnwrap(h.issuer.contents.enrolled.first)
        let old = try XCTUnwrap(h.issuer.contents.identities[first.deviceID.rawValue])
        try h.startSetup()

        let c = try h.connect(identity: old)
        let page = try XCTUnwrap(c.get("/enroll/"))
        XCTAssertEqual(page.status, 200)
        XCTAssertTrue(page.text.contains(#"<div id="old" class="card warn">"#), "shown")
        XCTAssertTrue(page.text.contains("Remove the old profile first"))
        XCTAssertTrue(page.text.contains("from this Mac (as My iPad)"))
        XCTAssertTrue(page.text.contains("VPN &amp; Device Management › Example MacBook Pro, SLL device (My iPad)</span>"))

        XCTAssertEqual(h.redeem(on: c, name: "My iPad 2")?.status, 200)
        XCTAssertTrue(h.setup.approve())
        XCTAssertEqual(h.issuer.contents.requests.last?.replaces, first.deviceID.rawValue, "the daemon learns which")

        // A certificate from this Mac's signer that the device list doesn't know still gets the card, without a name.
        try h.startSetup()
        let loose = try h.connect(identity: try h.mac.deviceIdentity("Lost"))
        let unnamed = try XCTUnwrap(loose.get("/enroll/"))
        XCTAssertTrue(unnamed.text.contains(#"<div id="old" class="card warn">"#))
        XCTAssertFalse(unnamed.text.contains("(as "))
        XCTAssertTrue(unnamed.text.contains("Example MacBook Pro, SLL device (…)"))
        XCTAssertEqual(h.redeem(on: loose)?.status, 200)
        XCTAssertTrue(h.setup.approve())
        XCTAssertEqual(h.issuer.contents.requests.count, 3)
        XCTAssertNil(h.issuer.contents.requests.last?.replaces)
    }

    func testTheNewCertificateBackOnTheSetupListenerSignsInAndIsNotOld() throws {
        let h = try WebHarness()
        let c = try h.connect()
        let ticket = try XCTUnwrap(h.redeem(on: c)?.json?["ticket"] as? String)
        XCTAssertTrue(h.setup.approve())
        XCTAssertEqual(c.get("/enroll/profile?t=\(ticket)")?.status, 200)
        let enrolled = try XCTUnwrap(h.issuer.contents.enrolled.first)
        let identity = try XCTUnwrap(h.issuer.contents.identities[enrolled.deviceID.rawValue])
        let back = try h.connect(identity: identity)
        let page = try XCTUnwrap(back.get("/enroll/"))
        XCTAssertTrue(page.text.contains(#"<div id="old" class="card warn" hidden>"#), "its own new certificate isn't old")
        XCTAssertEqual(h.events.all.last, .firstSeen(port: 9171))
        XCTAssertEqual(h.setup.progress?.installed, true)
        XCTAssertEqual(back.get("/enroll/status?t=\(ticket)")?.json?["installed"] as? Bool, true)
    }

    // MARK: Every answer's headers, and secrets

    func testEveryAnswerCarriesTheHeadersAndNoCookie() throws {
        let h = try WebHarness()
        let plain = try h.connect(tls: false)
        let secure = try h.connect()
        var responses: [(String, TestResponse?)] = []
        for path in ["/setup/", "/setup/setup.js", "/setup/ca.mobileconfig", "/nothing"] {
            responses.append(("http \(path)", plain.get(path)))
        }
        for path in ["/setup/probe", "/enroll/", "/enroll/enroll.js", "/enroll/ca/2.mobileconfig", "/enroll/status?t=x",
                     "/enroll/profile?t=x", "/nothing"] {
            responses.append(("https \(path)", secure.get(path)))
        }
        responses.append(("redeem", h.redeem(on: secure, code: "wrong")))
        let ticket = try XCTUnwrap(h.redeem(on: secure)?.json?["ticket"] as? String)
        responses.append(("profile before the approval", secure.get("/enroll/profile?t=\(ticket)")))
        XCTAssertTrue(h.setup.approve())
        responses.append(("profile", secure.get("/enroll/profile?t=\(ticket)")))
        responses.append(("used page", try h.connect(tls: false).get("/setup/")))
        for (what, response) in responses {
            let r = try XCTUnwrap(response, what)
            XCTAssertEqual(r.header("cache-control"), "no-store", what)
            XCTAssertEqual(r.header("x-content-type-options"), "nosniff", what)
            XCTAssertEqual(r.header("referrer-policy"), "no-referrer", what)
            XCTAssertEqual(r.header("x-frame-options"), "DENY", what)
            XCTAssertNotNil(r.header("content-security-policy"), what)
            XCTAssertNil(r.header("set-cookie"), what)
        }
    }

    /// The code never appears in any answer (heads and bodies), log line, event or progress, across a whole run with
    /// wrong tries, a refused POST and closed pages.
    func testTheCodeNeverAppearsAnywhere() throws {
        let h = try WebHarness()
        let code = h.code.base64url
        let plain = try h.connect(tls: false)
        _ = plain.get("/setup/")
        _ = plain.get("/setup/setup.js")
        _ = plain.get("/setup/ca.mobileconfig")
        let secure = try h.connect()
        _ = secure.get("/setup/probe")
        _ = secure.get("/enroll/")
        _ = secure.get("/enroll/enroll.js")
        _ = h.redeem(on: secure, code: EnrollmentCode.random().base64url)
        _ = h.redeem(on: secure, headers: ["Content-Type: application/json"])  // refused: no Origin, no token
        _ = plain.request(plain.post("/enroll/redeem", body: #"{"code":"\#(code)"}"#, headers: []))
        let ticket = try XCTUnwrap(h.redeem(on: secure)?.json?["ticket"] as? String)
        _ = h.redeem(on: try h.connect(from: "10.20.30.99"))  // used
        _ = secure.get("/enroll/status?t=\(ticket)")
        _ = secure.get("/enroll/profile?t=\(ticket)")  // not approved yet
        XCTAssertTrue(h.setup.approve())
        _ = secure.get("/enroll/status?t=\(ticket)")
        _ = secure.get("/enroll/profile?t=\(ticket)")
        _ = secure.get("/enroll/profile?t=\(ticket)")
        _ = try h.connect(tls: false).get("/setup/")
        h.setup.certificateSeen(try XCTUnwrap(h.issuer.contents.enrolled.first).fingerprint, port: 8443)
        h.clock.advance(30)
        _ = secure.get("/enroll/")
        XCTAssertEqual(h.setup.progress?.closed, .enrolled)

        let progress = String(decoding: try JSONEncoder().encode(h.setup.progress), as: UTF8.self)
        let events = h.events.all.map { "\($0)" }
        let everything = ([h.wireText, progress] + h.log.lines + events).joined(separator: "\n")
        XCTAssertTrue(everything.contains("POST /enroll/redeem"), "the log was recorded")
        XCTAssertTrue(h.wireText.contains("HTTP/1.1 200 OK"), "the answers were recorded")
        XCTAssertFalse(everything.contains(code), "the code leaked")
        XCTAssertFalse(everything.contains(h.code.sha256.hex), "the code's hash leaked")
        // The ticket is in the redeem answer by design, never in the log.
        XCTAssertFalse(h.log.lines.joined().contains(ticket))
        XCTAssertFalse("\(h.code!)".contains(code))
    }
}

/// Jobs the setup offloads, run later by the test: an issuer that returns after something else happened.
final class LaterJobs: @unchecked Sendable {
    private let lock = NSLock()
    private var jobs: [@Sendable () -> Void] = []

    func append(_ job: @escaping @Sendable () -> Void) {
        lock.withLock { jobs.append(job) }
    }

    func drain() {
        let run = lock.withLock { () -> [@Sendable () -> Void] in
            defer { jobs = [] }
            return jobs
        }
        run.forEach { $0() }
    }
}
