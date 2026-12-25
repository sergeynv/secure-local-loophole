// The daemon behind the admin API (docs/PLAN.md step 8): its real state, proposals and answers, encoded by SLLAdmin,
// meet web/api/v1/schema.json; the state's generation moves only when something changed; the certificate dialog's
// lookups find what the daemon holds and nothing else; and the router, in front of the real gateway, reads and changes
// it. In memory: no socket.

import Foundation
import NIOHTTP1
@testable import SLLAdmin
import SLLCerts
@testable import SLLCore
@testable import SLLDaemon
import SLLNet
import SLLSchemaCheck
import X509
import XCTest

final class AdminWireTests: XCTestCase {
    let wifi = Net.wifi()
    let ethernet = Net.ethernet()

    func started() async throws -> (TestDaemon, Gateway) {
        let t = try TestDaemon()
        try t.seed(rules: [Net.wifiRule, Net.ethernetRule], services: [Net.notes], cas: [["10.20.30.0/23", "10.20.40.0/23"]])
        let g = t.gateway
        await g.start()
        await g.networkChanged([wifi, ethernet])
        return (t, g)
    }

    func check(_ value: some Encodable, _ definition: String, file: StaticString = #filePath, line: UInt = #line) throws {
        let json = try JSONSerialization.jsonObject(with: Wire.encode(value))
        XCTAssertEqual(try Contract.schema().check(json, against: definition), [], definition, file: file, line: line)
    }

    func testTheRealStatesMeetTheSchema() async throws {
        let fresh = try TestDaemon()
        let g0 = fresh.gateway
        try check(StateWire(await g0.state(), version: DaemonIdentity.version), "State")
        await g0.start()
        await g0.networkChanged([wifi])
        try check(StateWire(await g0.state(), version: DaemonIdentity.version), "State")
        try check(ProposalWire(await g0.networksProposal(interfaces: nil)), "Proposal")

        let (t, g) = try await started()
        defer { withExtendedLifetime(t) {} }
        let s = await g.state()
        XCTAssertEqual(s.health, .ready)
        XCTAssertNotNil(s.deviceSigner)
        try check(StateWire(s, version: DaemonIdentity.version), "State")
        try check(ProposalWire(await g.networksProposal(interfaces: nil)), "Proposal")
        let addition = await g.addService(Service(id: "logs", name: "Logs", port: 4290, websocket: true))
        guard case .success(let added) = addition else { return XCTFail("added: \(addition)") }
        try check(ServiceRecord(added), "ServiceRecord")
        guard case .success(let removed) = await g.removeRule(id: "ethernet-en8") else { return XCTFail("removed") }
        try check(ActionWire(removed), "Action")
        try check(StateWire(await g.state(), version: DaemonIdentity.version), "State")
    }

    func testAGatewayThatRefusedSaysWhyInTheState() async throws {
        let t = try TestDaemon()
        try t.files.ensureFolders()
        try Data("{\"format\": \"sll/config/9\"}".utf8).write(to: t.paths.config)
        let g = t.gateway
        await g.start()
        let wire = try JSONSerialization.jsonObject(with: Wire.encode(StateWire(await g.state(), version: "0.1.0"))) as? [String: Any]
        let health = wire?["health"] as? [String: Any]
        XCTAssertEqual(health?["state"] as? String, "refused")
        XCTAssertNotNil(health?["reason"] as? String, "loophole status prints it")
        try check(StateWire(await g.state(), version: "0.1.0"), "State")
    }

    /// The ETag: the generation stays while nothing changes, and moves once when something does.
    func testTheGenerationMovesOnlyWhenTheStateChanges() async throws {
        let (t, g) = try await started()
        defer { withExtendedLifetime(t) {} }
        let a = await g.state().generation
        let b = await g.state().generation
        let c = await g.state().generation
        XCTAssertEqual(a, b)
        XCTAssertEqual(b, c)
        await g.networkChanged([wifi, ethernet])
        let d = await g.state().generation
        XCTAssertEqual(d, c, "the same reading again changes nothing")
        await g.networkChanged([wifi])
        let e = await g.state().generation
        XCTAssertEqual(e, d + 1, "Ethernet unplugged")
        let f = await g.state().generation
        XCTAssertEqual(f, e)
        _ = await g.changeService(id: "notes", ServiceChange(enabled: false))
        let h = await g.state().generation
        XCTAssertEqual(h, f + 1)
    }

    func testTheCertificateDialogFindsWhatTheDaemonHolds() async throws {
        let (t, g) = try await started()
        let s = await g.state()
        let ca = try XCTUnwrap(s.cas.first)
        let caID = CertificateID(kind: .ca, sha256: try XCTUnwrap(ca.fingerprint))
        let held = await g.certificate(caID)
        XCTAssertEqual(held?.label, "CA 1")
        XCTAssertEqual(held?.filename, "sll-ca-1.pem")
        XCTAssertEqual(try Certificate(pemEncoded: try XCTUnwrap(held?.pem)).sha256(), ca.fingerprint)
        let server = await g.certificate(CertificateID(kind: .server, sha256: try XCTUnwrap(ca.server?.fingerprint)))
        XCTAssertEqual(server?.label, "CA 1's server certificate")
        let signer = await g.certificate(CertificateID(kind: .signer, sha256: try XCTUnwrap(s.deviceSigner)))
        XCTAssertEqual(signer?.label, "Device signing")
        // By its kind too: a CA's fingerprint under another kind is nothing.
        let wrongKind = await g.certificate(CertificateID(kind: .server, sha256: caID.sha256))
        XCTAssertNil(wrongKind)
        let none = await g.certificate(CertificateID(kind: .device, sha256: caID.sha256))
        XCTAssertNil(none)

        // A device: its certificate from devices/<id>.pem, named by the list's own id, checked against its SHA-256.
        let signerNow = await g.device()
        let issued = try XCTUnwrap(signerNow).issueDeviceIdentity(name: "My iPad", hostID: "Example-MacBook-Pro", now: t.clock.now)
        try g.devices.add(issued.entry(model: "iPad", enrolled: t.clock.now))
        try t.files.writeText(try issued.certificate.pem(), to: t.paths.deviceCertificate(issued.deviceID))
        let device = await g.certificate(CertificateID(kind: .device, sha256: issued.fingerprint))
        XCTAssertEqual(device?.label, "My iPad")
        try t.files.writeText(try XCTUnwrap(held?.pem), to: t.paths.deviceCertificate(issued.deviceID))
        let swapped = await g.certificate(CertificateID(kind: .device, sha256: issued.fingerprint))
        XCTAssertNil(swapped, "a file that isn't the listed certificate shows nothing")
    }

    /// The router in front of the real gateway: the page's reads and an action.
    func testThePageReadsAndChangesTheRealGateway() async throws {
        let (t, g) = try await started()
        let api = AdminAPI(gateway: g, version: DaemonIdentity.version, files: ["index.html": Data("{{csrf}}".utf8)], csrf: "t", user: 501)
        func request(_ method: HTTPMethod, _ uri: String, _ body: String = "") -> AdminRequest {
            var h: HTTPHeaders = ["Host": "localhost:9171"]
            if method == .POST { h.add(contentsOf: ["Content-Type": "application/json", "X-SLL-CSRF": "t"]) }
            return AdminRequest(method: method, uri: uri, headers: h, body: Data(body.utf8)) {
                PeerIdentity(command: "Safari", executablePath: "/Applications/Safari.app/Contents/MacOS/Safari", uid: 501)
            }
        }
        let state = await api.handle(request(.GET, "/api/v1/state"))
        XCTAssertEqual(state.status, .ok)
        XCTAssertEqual((state.json["services"] as? [[String: Any]])?.first?["id"] as? String, "notes")
        let tag = try XCTUnwrap(state.headers["ETag"].first)
        var again = request(.GET, "/api/v1/state")
        again.headers.add(name: "If-None-Match", value: tag)
        let unchanged = await api.handle(again)
        XCTAssertEqual(unchanged.status, .notModified)

        let added = await api.handle(request(.POST, "/api/v1/services", #"{"name":"Build Logs","port":4290}"#))
        XCTAssertEqual(added.status, .ok, added.text)
        XCTAssertEqual(added.json["id"] as? String, "build-logs")
        XCTAssertEqual(try t.files.readConfig()?.service(id: "build-logs")?.port, 4290)
        let moved = await api.handle(again)
        XCTAssertEqual(moved.status, .ok, "the generation moved")

        let refused = await api.handle(request(.POST, "/api/v1/services", #"{"name":"Home","port":8443}"#))
        XCTAssertEqual(refused.status.code, 422)
        XCTAssertEqual(refused.json["error"] as? String, "invalid")
        XCTAssertNotNil(refused.json["issues"] as? [String])

        let sockets = await api.handle(request(.GET, "/api/v1/sockets"))
        XCTAssertEqual(sockets.status, .ok)
        XCTAssertEqual(try Contract.schema().check(try JSONSerialization.jsonObject(with: sockets.body), against: "Sockets"), [])
        t.scanner.failure = "netstat isn't answering (a test)"
        let failed = await api.handle(request(.GET, "/api/v1/sockets"))
        XCTAssertEqual(failed.status.code, 503)
        XCTAssertEqual(failed.json["error"] as? String, "no-sockets")
    }
}
