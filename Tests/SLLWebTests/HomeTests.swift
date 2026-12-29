// Home on 8443 (docs/DESIGN.md 9; docs/PLAN.md step 9) over the real engine, in memory: the index for a signed-in
// device, its links built from the Host it used, every address, the expiry warning, every CA's profile over HTTPS;
// and nothing for a device the list doesn't take. Adapted from smgw's Tests/SMGWebTests/HomeTests.swift.

import Foundation
import NIOConcurrencyHelpers
import SLLCerts
import SLLCore
import SLLProxy
@testable import SLLWeb
import XCTest

final class FakeHomeDevices: HomeDevices, @unchecked Sendable {
    let box = NIOLockedValueBox<[String: HomeDevice]>([:])
    func homeDevice(id: String) -> HomeDevice? { box.withLockedValue { $0[id] } }
    func set(_ id: String, _ device: HomeDevice?) { box.withLockedValue { $0[id] = device } }
}

final class HomeTests: XCTestCase {
    static let id = "4f1c2a9be07d43a18c5e6b2d90a7f3c1"

    struct Home {
        let harness: WebHarness
        let board: HomeBoard
        let devices: FakeHomeDevices
        let listener1: GatewayListener
        let listener2: GatewayListener
        let identity: ClientIdentityFixture

        func get(_ path: String, local: IPv4Address = MacFixture.wifi, host: String? = nil, identity: ClientIdentityFixture?? = nil)
            throws -> TestResponse?
        {
            let listener = harness.mac.ca2.covers(local) ? listener2 : listener1
            let c = try Connection(
                harness: harness, listener: listener, tls: true, identity: identity ?? self.identity, from: MacFixture.device,
                local: local, port: 8443)
            return c.request(c.get(path, host: host ?? "\(local):8443")).last
        }
    }

    func home(services: [HomeEntry]? = nil, timeZone: TimeZone = TimeZone(identifier: "UTC")!) throws -> Home {
        let h = try WebHarness(start: nil)
        let board = HomeBoard()
        let wifi = MacFixture.wifi, ethernet = MacFixture.ethernet, office = MacFixture.office
        board.publish(HomeSnapshot(
            hostLabel: h.mac.hostLabel,
            services: services ?? [
                HomeEntry(name: "Notes", port: 4280, addresses: [wifi, ethernet, office]),
                HomeEntry(name: "Docs <preview>", port: 5000, addresses: [ethernet]),
                HomeEntry(name: "Paused", port: 7301, addresses: []),
            ],
            addresses: [wifi, ethernet, office], cas: h.context.cas))
        let devices = FakeHomeDevices()
        let identity = try h.mac.deviceIdentity("My iPad")
        h.authorizer.enroll(identity.fingerprint, id: Self.id, name: "My iPad")
        devices.set(Self.id, HomeDevice(name: "My iPad", model: "iPad", notAfter: h.clock.now.addingTimeInterval(400 * 86400)))
        let clock = h.clock
        let responder = HomeResponder(
            board: board, devices: devices, assets: try SourceWeb.assets(), now: { clock.now }, timeZone: timeZone)
        func listener(_ tls: GatewayTLSIdentity) throws -> GatewayListener {
            try h.engine.listener(ListenerConfiguration(
                service: ServiceOptions(name: "home", listenPort: 8443, target: .local(responder)), clientCertificates: .required,
                plainHTTP: .redirectToHTTPS, tls: tls))
        }
        return Home(
            harness: h, board: board, devices: devices, listener1: try listener(h.mac.tls1), listener2: try listener(h.mac.tls2),
            identity: identity)
    }

    func testTheIndexListsWhatsOnWithLinksAtTheHostUsed() throws {
        let home = try home()
        let page = try XCTUnwrap(try home.get("/"))
        XCTAssertEqual(page.status, 200)
        let html = page.text
        XCTAssertTrue(html.contains("<h1>Example MacBook Pro</h1>"))
        XCTAssertTrue(html.contains("This device: <b>My iPad</b>. Its certificate expires "), html)
        XCTAssertTrue(html.contains(#"<a href="https://10.20.30.15:4280/">Notes"#), html)
        // Not open on this address: greyed, with where it is, and its name escaped.
        XCTAssertTrue(html.contains("Docs &lt;preview&gt; :5000, open at 10.20.40.15"), html)
        XCTAssertFalse(html.contains("https://10.20.30.15:5000/"))
        XCTAssertTrue(html.contains("Paused :7301, not open now"), html)
        // Every address of the Mac; this one marked.
        XCTAssertTrue(html.contains("10.20.30.15 <span class=\"off\">(this one)</span>"), html)
        XCTAssertTrue(html.contains(#"<a href="https://10.20.40.15:8443/">10.20.40.15</a>"#), html)
        XCTAssertTrue(html.contains(#"<a href="https://10.20.60.9:8443/">10.20.60.9</a>"#), html)
        XCTAssertFalse(html.contains("<script"), "no script on home")
        XCTAssertFalse(html.contains("expires in"), "no warning this far ahead")
        let csp = try XCTUnwrap(page.header("content-security-policy"))
        XCTAssertTrue(csp.hasPrefix("default-src 'none'; style-src 'sha256-"), csp)
        XCTAssertNil(page.header("set-cookie"))
        XCTAssertEqual(page.header("cache-control"), "no-store")
    }

    func testLinksFollowTheAddressTheDeviceUsed() throws {
        let home = try home()
        let ethernet = try XCTUnwrap(try home.get("/", local: MacFixture.ethernet))
        XCTAssertTrue(ethernet.text.contains(#"<a href="https://10.20.40.15:5000/">Docs &lt;preview&gt;"#), ethernet.text)
        XCTAssertTrue(ethernet.text.contains(#"<a href="https://10.20.40.15:4280/">Notes"#))
        XCTAssertTrue(ethernet.text.contains("10.20.40.15 <span class=\"off\">(this one)</span>"))
        // Under CA 2's server certificate, at the office's address.
        let office = try XCTUnwrap(try home.get("/", local: MacFixture.office))
        XCTAssertEqual(office.status, 200)
        XCTAssertTrue(office.text.contains(#"<a href="https://10.20.60.9:4280/">Notes"#))
    }

    func testEveryCAsProfileIsOfferedOverHTTPS() throws {
        let home = try home()
        let page = try XCTUnwrap(try home.get("/"))
        XCTAssertTrue(page.text.contains(#"href="/ca/1.mobileconfig">Download Example MacBook Pro, SLL CA 1"#), page.text)
        XCTAssertTrue(page.text.contains(#"href="/ca/2.mobileconfig">Download Example MacBook Pro, SLL CA 2"#))
        XCTAssertTrue(page.text.contains("For the addresses 10.20.30.0/23, 10.20.40.0/23: this address's, installed already"), page.text)
        XCTAssertTrue(page.text.contains("For the addresses 10.20.60.0/23</span>"), page.text)
        for n in [1, 2] {
            let profile = try XCTUnwrap(try home.get("/ca/\(n).mobileconfig"))
            XCTAssertEqual(profile.status, 200)
            XCTAssertEqual(profile.header("content-type"), Profiles.contentType)
            XCTAssertEqual(profile.header("content-disposition"), "attachment; filename=\"sll-ca-\(n).mobileconfig\"")
            let ca = try XCTUnwrap(caCertificate(inProfile: profile))
            XCTAssertEqual(Array(ca), n == 1 ? home.harness.mac.ca1.der : home.harness.mac.ca2.der)
        }
        for path in ["/ca/3.mobileconfig", "/ca/01.mobileconfig", "/ca/1.mobileconfig.txt", "/ca/", "/enroll/"] {
            XCTAssertEqual(try home.get(path)?.status, 404, path)
        }
    }

    /// 2030-12-31T23:30:00Z: the last day of 2030 in UTC and west of it, the first of 2031 east of it.
    static let newYear = Date(timeIntervalSince1970: 1_924_990_200)

    func testTheExpiryIsItsDayAsDDMMYYYYInTheMacsTimeZone() throws {
        for (zone, text) in [("UTC", "31/12/2030"), ("Europe/Berlin", "01/01/2031"), ("America/Los_Angeles", "31/12/2030")] {
            let home = try home(timeZone: try XCTUnwrap(TimeZone(identifier: zone)))
            home.devices.set(Self.id, HomeDevice(name: "My iPad", model: "iPad", notAfter: Self.newYear))
            let html = try XCTUnwrap(try home.get("/")).text
            XCTAssertTrue(html.contains("This device: <b>My iPad</b>. Its certificate expires \(text).</p>"), zone + ": " + html)
        }
    }

    func testADayIsWrittenDDMMYYYYWhateverTheLocale() throws {
        let utc = try XCTUnwrap(TimeZone(identifier: "UTC")), tokyo = try XCTUnwrap(TimeZone(identifier: "Asia/Tokyo"))
        XCTAssertEqual(HomeResponder.day(Self.newYear, in: utc), "31/12/2030")
        XCTAssertEqual(HomeResponder.day(Self.newYear, in: tokyo), "01/01/2031", "08:30 the next morning")
        // Midnight belongs to the day it starts.
        let midnight = Date(timeIntervalSince1970: 1_798_070_400)  // 2026-12-24T00:00:00Z
        XCTAssertEqual(HomeResponder.day(midnight, in: utc), "24/12/2026")
        XCTAssertEqual(HomeResponder.day(midnight.addingTimeInterval(-1), in: utc), "23/12/2026")
        XCTAssertEqual(HomeResponder.day(Date(timeIntervalSince1970: 1_772_323_200), in: utc), "01/03/2026", "after 28 February")
    }

    func testTheExpiryWarningComesThirtyDaysAhead() throws {
        let home = try home()
        let now = home.harness.clock.now
        home.devices.set(Self.id, HomeDevice(name: "My iPad", model: "iPad", notAfter: now.addingTimeInterval(12.5 * 86400)))
        let soon = try XCTUnwrap(try home.get("/"))
        XCTAssertTrue(soon.text.contains("It expires in 12 days."), soon.text)
        XCTAssertTrue(soon.text.contains("localhost:9171</b> › Devices › Add a device"))
        home.devices.set(Self.id, HomeDevice(name: "My iPad", model: "iPad", notAfter: now.addingTimeInterval(1.2 * 86400)))
        XCTAssertTrue(try XCTUnwrap(try home.get("/")).text.contains("It expires in 1 day."))
        home.devices.set(Self.id, HomeDevice(name: "My iPad", model: "iPad", notAfter: now.addingTimeInterval(31 * 86400)))
        XCTAssertFalse(try XCTUnwrap(try home.get("/")).text.contains("It expires in"))
    }

    func testARenamedDeviceShowsItsNewName() throws {
        let home = try home()
        home.devices.set(Self.id, HomeDevice(name: "Kitchen iPad", model: "iPad", notAfter: home.harness.clock.now.addingTimeInterval(400 * 86400)))
        XCTAssertTrue(try XCTUnwrap(try home.get("/")).text.contains("This device: <b>Kitchen iPad</b>."))
    }

    func testNoServiceOnSaysWhereToSwitchOneOn() throws {
        let home = try home(services: [])
        XCTAssertTrue(try XCTUnwrap(try home.get("/")).text.contains("No service is on. Switch one on from the Mac"))
    }

    func testOnlyAnEnrolledDeviceGetsIn() throws {
        let home = try home()
        let stranger = try home.harness.mac.deviceIdentity("Not Mine")
        XCTAssertNil(try home.get("/", identity: .some(stranger)), "refused at the handshake")
        XCTAssertNil(try home.get("/", identity: .some(nil)), "no certificate, no page")
        // Removed: refused from the next connection on.
        home.harness.authorizer.remove(home.identity.fingerprint)
        XCTAssertNil(try home.get("/"))
    }

    func testOnlyGETAndTheHostItUsed() throws {
        let home = try home()
        let c = try Connection(
            harness: home.harness, listener: home.listener1, tls: true, identity: home.identity, from: MacFixture.device,
            local: MacFixture.wifi, port: 8443)
        let post = c.request(c.post("/", body: "x", headers: ["Origin: https://10.20.30.15:8443", "Sec-Fetch-Site: same-origin"])).last
        XCTAssertEqual(post?.status, 405)
        XCTAssertEqual(try home.get("/", host: "evil.example:8443")?.status, 421)
        XCTAssertEqual(try home.get("/", host: "10.20.40.15:8443")?.status, 421, "another of the Mac's addresses")
    }

    func testBeforeTheDaemonPublishesItSaysSo() throws {
        let home = try home()
        home.board.publish(nil)
        let page = try XCTUnwrap(try home.get("/"))
        XCTAssertEqual(page.status, 503)
        XCTAssertFalse(page.text.contains("Notes"))
    }

    /// home.html's slots are exactly the ones the responder fills, every one of them filled in the fullest state.
    func testTheTemplatesSlotsAreFilled() throws {
        let home = try home()
        home.devices.set(Self.id, HomeDevice(name: "My iPad", model: "iPad", notAfter: home.harness.clock.now.addingTimeInterval(86400 * 3)))
        let page = try XCTUnwrap(try home.get("/"))
        let assets = try SourceWeb.assets()
        let values = try XCTUnwrap(WebAssetsTests.slots(of: page.text, template: assets.homePage))
        XCTAssertEqual(Set(values.keys), WebAssets.slots["home.html"])
        for (slot, value) in values { XCTAssertFalse(value.isEmpty, "{{\(slot)}} left empty") }
        XCTAssertEqual(assets.homePage.render(values.mapValues { Markup(html: $0) }), page.text)
    }
}
