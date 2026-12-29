// The sockets pop-up's view (docs/DESIGN.md 5, 8): every socket placed once by where it's bound, SLL's own known
// from the state's open listeners, and Expose offered only on loopback TCP lines a service could forward to. Over the
// sample reading: no socket is opened. Adapted from smgw's PortsView tests.

import Foundation
@testable import SLLAdmin
import SLLCore
import SLLNet
import XCTest

final class SocketsViewTests: XCTestCase {
    func view(_ table: SocketTable = Samples.socketTable, _ state: GatewayState = Samples.desk) -> [String: Any] {
        let data = Wire.encode(SocketsView(table: table, state: state).build())
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
    }

    func groups(_ v: [String: Any]) -> [[String: Any]] { v["groups"] as? [[String: Any]] ?? [] }

    func group(_ v: [String: Any], _ key: String) -> [String: Any]? { groups(v).first { $0["key"] as? String == key } }

    func sockets(_ g: [String: Any]?) -> [[String: Any]] {
        (g?["subgroups"] as? [[String: Any]] ?? []).flatMap { $0["sockets"] as? [[String: Any]] ?? [] }
    }

    func testEverySocketIsPlacedOnceByWhereItsBound() {
        let v = view()
        XCTAssertEqual(groups(v).map { $0["key"] as? String }, ["wildcard", "wildcard_pinned_unknown", "if:en0", "if:en8", "if:lo0"])
        let wildcard = sockets(group(v, "wildcard"))
        XCTAssertEqual(Set(wildcard.map { $0["port"] as? Int }), [22, 3000, 5000, 5353])
        XCTAssertEqual(group(v, "wildcard")?["unreadable"] as? Int, 1, "docker's pinned bit couldn't be read")
        let mdns = wildcard.first { $0["process"] as? String == "mDNSResponder" }
        XCTAssertEqual(mdns?["count"] as? Int, 2, "identical lines folded")
        XCTAssertEqual(wildcard.first { $0["port"] as? Int == 22 }?["process"] as? String, "launchd (on demand)")
        let lo = sockets(group(v, "if:lo0"))
        XCTAssertEqual(lo.count, 6)
        let total = groups(v).reduce(0) { $0 + ($1["count"] as? Int ?? 0) }
        // The table's 16 lines, one of them twice; and the listeners the reading didn't show yet, made up from the state.
        let ownListeners = Samples.desk.listeners.filter { $0.status == .open }.count
        XCTAssertEqual(total, 16 + ownListeners - 3)
    }

    func testSLLsOwnAreKnownFromTheState() {
        let v = view()
        let en0 = sockets(group(v, "if:en0"))
        let own = en0.filter { $0["own"] as? Bool == true }
        XCTAssertEqual(Set(own.map { $0["port"] as? Int }), [8443, 4280, 4290])
        XCTAssertEqual(own.first { $0["port"] as? Int == 8443 }?["service"] as? String, "home")
        XCTAssertEqual(own.first { $0["port"] as? Int == 4290 }?["service"] as? String, "Build Logs")
        XCTAssertTrue(own.allSatisfy { $0["process"] as? String == "loophole" && $0["binding"] as? String == "pinned" })
        XCTAssertEqual(group(v, "if:en0")?["own"] as? Int, 3)
        let page = sockets(group(v, "if:lo0")).filter { $0["port"] as? Int == 9171 }
        XCTAssertEqual(page.count, 2)
        XCTAssertTrue(page.allSatisfy { $0["service"] as? String == "this page" && $0["own"] as? Bool == true })
        let link = en0.first { ($0["address"] as? String)?.hasPrefix("fe80:") == true }
        XCTAssertEqual(link?["process"] as? String, "rapportd", "a link-local address under its scope")
    }

    func testExposeIsOfferedOnlyWhereAServiceCouldForward() {
        let lo = sockets(group(view(), "if:lo0"))
        func offer(_ port: Int) -> [String: Any]? { lo.first { $0["port"] as? Int == port }?["expose"] as? [String: Any] }
        XCTAssertEqual(offer(5173)?["action"] as? String, "edit", "the dashboard service forwards there already")
        XCTAssertEqual(offer(5173)?["service"] as? String, "dashboard")
        XCTAssertEqual(offer(4280)?["action"] as? String, "edit")
        XCTAssertEqual(offer(5180)?["action"] as? String, "add", "an app no service forwards to")
        XCTAssertEqual(lo.first { $0["port"] as? Int == 4280 }?["upstream_of"] as? String, "Notes")
        XCTAssertNil(offer(4290), "Build Logs' app isn't running: nothing on 4290")
        XCTAssertEqual(offer(16006)?["action"] as? String, "none", "Storybook's app listens on ::1 alone")
        XCTAssertTrue((offer(16006)?["reason"] as? String)?.contains("127.0.0.1 only") == true)
        XCTAssertNil(offer(9171), "this page's own")
        var state = Samples.desk
        state.services.removeAll { $0.service.id == "dashboard" }
        let lo2 = sockets(group(view(Samples.socketTable, state), "if:lo0"))
        XCTAssertEqual((lo2.first { $0["port"] as? Int == 5173 }?["expose"] as? [String: Any])?["action"] as? String, "add")
        // Nothing is offered off loopback, nor on UDP.
        let elsewhere = groups(view()).filter { $0["key"] as? String != "if:lo0" }.flatMap { sockets($0) }
        XCTAssertTrue(elsewhere.allSatisfy { $0["expose"] == nil })
    }

    func testAPortThatCantBeAServicesIsSaidSo() {
        var table = Samples.socketTable
        table.sockets.append(ListeningSocket(proto: .tcp, family: .v4, address: "127.0.0.1", port: 47200, process: "sll-spike", pid: 3001))
        table.sockets.append(ListeningSocket(proto: .tcp, family: .v4, address: "127.0.0.1", port: 631, process: "cupsd", pid: 3002))
        let lo = sockets(group(view(table), "if:lo0"))
        for port in [47200, 631] {
            let offer = lo.first { $0["port"] as? Int == port }?["expose"] as? [String: Any]
            XCTAssertEqual(offer?["action"] as? String, "none", "\(port)")
        }
    }

    func testTheExposeDialogsFacts() throws {
        let exposure = try XCTUnwrap(view()["exposure"] as? [String: Any])
        let targets = try XCTUnwrap(exposure["targets"] as? [[String: Any]])
        XCTAssertEqual(targets.map { $0["address"] as? String }, ["10.20.30.15", "10.20.40.15"])
        let taken = targets[0]["taken"] as? [[String: Any]] ?? []
        XCTAssertEqual(taken.map { $0["port"] as? Int }, [4280, 4290, 8443])
        let wildcards = try XCTUnwrap(exposure["wildcard_ports"] as? [[String: Any]])
        XCTAssertEqual(wildcards.map { $0["port"] as? Int }, [22, 3000, 5000])
        XCTAssertEqual(wildcards.first { $0["port"] as? Int == 5000 }?["by"] as? String, "ControlCenter")
        let claimed = try XCTUnwrap(exposure["claimed"] as? [[String: Any]])
        XCTAssertEqual(claimed.map { $0["port"] as? Int }, [8443, 4280, 4290, 5173, 16006])
        XCTAssertEqual(exposure["port_range"] as? [Int], [1024, 65535])
        XCTAssertEqual(exposure["reserved"] as? [Int], [9171, 8443])
    }

    func testAnUntrustedInterfaceIsNoTarget() throws {
        let v = view(Samples.socketTable, Samples.firstInstall)
        let exposure = try XCTUnwrap(v["exposure"] as? [String: Any])
        XCTAssertEqual((exposure["targets"] as? [[String: Any]])?.count, 0)
        XCTAssertNotNil(group(v, "if:bridge0"), "every interface the state lists has its row")
    }

    func testAnInterfaceOnlyASocketKnowsGetsARow() {
        var table = Samples.socketTable
        table.sockets.append(ListeningSocket(proto: .tcp, family: .v6, address: "fd00:db8::2", port: 62078, process: "remoted", pid: 640))
        table.addressOwners["fd00:db8::2"] = "utun4"
        table.sockets.append(ListeningSocket(proto: .tcp, family: .v4, address: "10.99.0.5", port: 7000, process: "gone", pid: 641))
        let v = view(table)
        let utun = group(v, "if:utun4")
        XCTAssertEqual((utun?["interface"] as? [String: Any])?["name"] as? String, "Tunnel")
        XCTAssertEqual(utun?["listed"] as? Bool, false)
        XCTAssertEqual(sockets(group(v, "no_interface")).first?["address"] as? String, "10.99.0.5")
    }
}
