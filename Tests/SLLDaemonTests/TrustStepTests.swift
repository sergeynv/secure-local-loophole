// Trusting networks and the CA actions (docs/PLAN.md step 6): one trust step makes one CA for every subnet no CA
// covers; a later rule inside a CA reuses it; another subnet gets another CA; a wider subnet around a CA's is refused,
// with Replace offered; Replace and Remove only when asked. And the rules as read from the interfaces.

import Foundation
import SLLAdmin
import SLLCerts
@testable import SLLCore
@testable import SLLDaemon
import SLLNet
import X509
import XCTest

final class TrustStepTests: XCTestCase {
    let wifi = Net.wifi()
    let ethernet = Net.ethernet()

    func started(_ observations: [InterfaceObservation], services: [Service] = [Net.notes]) async throws -> (TestDaemon, Gateway) {
        let t = try TestDaemon()
        try t.seed(rules: [], services: services, cas: [])
        let g = t.gateway
        await g.start()
        await g.networkChanged(observations)
        return (t, g)
    }

    func confirm(_ g: Gateway, _ proposal: TrustProposal) async -> AdminResult<TrustOutcome> {
        await g.trustNetworks(TrustRequest(interfaces: proposal.chosen, subnets: proposal.subnets))
    }

    func testWiFiAndEthernetTrustedTogetherMakeOneCANamingBoth() async throws {
        let (t, g) = try await started([wifi, ethernet])
        let proposal = await g.networksProposal(interfaces: nil)
        XCTAssertEqual(proposal.candidates.map(\.interface), ["en0", "en8"])
        XCTAssertEqual(proposal.subnets, [Net.cidr("10.20.30.0/23"), Net.cidr("10.20.40.0/23")], "every subnet, shown")
        XCTAssertEqual(proposal.newCA, CARecord(number: 1, ranges: proposal.subnets))
        XCTAssertTrue(proposal.notes.contains("A new CA will name 10.20.30.0/23 and 10.20.40.0/23. Each device installs its profile once."))
        XCTAssertTrue(proposal.notes.contains { $0.hasPrefix("Services that are on will answer here: Notes (4280)") })
        XCTAssertEqual(proposal.services, [Net.notes], "the proposal lists the services that will open")

        guard case .success(let outcome) = await confirm(g, proposal) else { return XCTFail("trusted") }
        XCTAssertEqual(outcome.rules, ["office-wifi", "ethernet-en8"])
        XCTAssertEqual(outcome.newCA?.ranges.count, 1 + 1)
        let config = try XCTUnwrap(try t.files.readConfig())
        XCTAssertEqual(config.cas, [CARecord(number: 1, ranges: proposal.subnets)])
        XCTAssertEqual(config.nextCANumber, 2)
        XCTAssertEqual(config.rules.map(\.kind), [.wifi, .ethernet])
        XCTAssertEqual(config.rules[0].security, "PSK|SAE")
        XCTAssertEqual(config.rules[1].routerIn, Net.cidr("10.20.40.1/32"))
        XCTAssertEqual(config.rules[1].routerMAC, try HardwareAddress("aa:bb:cc:dd:ee:ff"), "the router's hardware address pinned")
        XCTAssertNil(config.rules[1].serverIn, "not the DHCP server")
        XCTAssertTrue(t.keys.has(.ca(1)))
        let ca = try Certificate(pemEncoded: try XCTUnwrap(try t.files.readText(t.paths.caCertificate(1))))
        XCTAssertEqual(Templates.permittedIPv4Ranges(of: ca), proposal.subnets)
        XCTAssertEqual(ca.subject.commonNames, ["Example MacBook Pro, SLL CA 1"])

        // The step opened the service on both addresses, under the one CA's one certificate.
        let v1 = await g.open()
        XCTAssertEqual(v1, [binding(.service("notes"), wifi, port: 4280, ca: 1), binding(.service("notes"), ethernet, port: 4280, ca: 1)])
        XCTAssertEqual(Templates.ipv4Names(of: try XCTUnwrap(try t.serverCertificate(ca: 1))), [wifi.ipv4!, ethernet.ipv4!])
    }

    func testALaterRuleInsideItReusesItAndAnotherSubnetGetsASecondCA() async throws {
        let (t, g) = try await started([wifi, ethernet])
        _ = await confirm(g, await g.networksProposal(interfaces: nil))

        // Another Wi-Fi in the same subnet (a second SSID of the same office): inside CA 1.
        let fiveG = Net.wifi(ssid: "Office Wi-Fi 5G")
        await g.networkChanged([fiveG, ethernet])
        let inside = await g.networksProposal(interfaces: nil)
        XCTAssertNil(inside.newCA)
        XCTAssertEqual(inside.reused, [1])
        XCTAssertTrue(inside.notes.contains("10.20.30.0/23 is inside CA 1: no new CA."))
        guard case .success(let reused) = await confirm(g, inside) else { return XCTFail("trusted") }
        XCTAssertNil(reused.newCA)
        XCTAssertEqual(reused.rules, ["office-wifi-5g"])

        // Another floor, another subnet: a second CA, and the first one untouched.
        let floor = Net.wifi("10.20.60.9", subnet: "10.20.60.0/23", ssid: "Office Wi-Fi", router: "10.20.60.1")
        await g.networkChanged([floor])
        let another = await g.networksProposal(interfaces: nil)
        XCTAssertEqual(another.newCA, CARecord(number: 2, ranges: [Net.cidr("10.20.60.0/23")]))
        XCTAssertEqual(another.candidates.first?.rule?.id, "office-wifi-2", "the id is taken: a number")
        guard case .success = await confirm(g, another) else { return XCTFail("trusted") }
        let config = try XCTUnwrap(try t.files.readConfig())
        XCTAssertEqual(config.cas.map(\.number), [1, 2])
        XCTAssertFalse(config.cas.contains(where: \.retired), "nothing retires on its own")
        let v2 = await g.open()
        XCTAssertEqual(v2, [binding(.service("notes"), floor, port: 4280, ca: 2)])
    }

    func testOneConnectionAloneSaysToConnectTheOtherFirst() async throws {
        var unplugged = Net.ethernet()
        unplugged.ipv4 = nil
        unplugged.subnet = nil
        let (_, g) = try await started([wifi, unplugged])
        let proposal = await g.networksProposal(interfaces: nil)
        XCTAssertEqual(proposal.chosen, ["en0"])
        XCTAssertTrue(proposal.notes.contains("Ethernet (en8) isn't connected: connect it first to have one CA for both."))
    }

    func testAWiderSubnetAroundACAsIsRefusedWithReplaceOffered() async throws {
        let (t, g) = try await started([wifi])
        _ = await confirm(g, await g.networksProposal(interfaces: nil))
        let wide = Net.wifi("10.20.29.7", subnet: "10.20.28.0/22", ssid: "Office Wi-Fi Wide", router: "10.20.28.1")
        await g.networkChanged([wide])
        let proposal = await g.networksProposal(interfaces: nil)
        XCTAssertNotNil(proposal.refusal)
        XCTAssertTrue(proposal.replaceOffered)
        guard case .failure(let refusal) = await confirm(g, proposal) else { return XCTFail("refused") }
        XCTAssertEqual(refusal.code, "replace-needed")
        XCTAssertEqual(try XCTUnwrap(try t.files.readConfig()).cas.count, 1, "nothing replaced silently")
    }

    func testReplaceRetiresTheCoveredCAsIssuesTheNewOnesCertificateAndSaysSo() async throws {
        let (t, g) = try await started([wifi])
        _ = await confirm(g, await g.networksProposal(interfaces: nil))
        let wide = Net.wifi("10.20.29.7", subnet: "10.20.28.0/22", ssid: "Office Wi-Fi Wide", router: "10.20.28.1")
        await g.networkChanged([wifi, wide])

        // CA 1's range is inside the /22, which a connection reports now.
        guard case .success(let replaced) = await g.replaceCAs(subnets: [Net.cidr("10.20.28.0/22")]) else {
            return XCTFail("replaced")
        }
        XCTAssertEqual(replaced.retired, [1])
        XCTAssertEqual(replaced.newCA, CARecord(number: 2, ranges: [Net.cidr("10.20.28.0/22")]))
        XCTAssertTrue(replaced.message.contains("Every device must install its profile before those addresses work again"))
        let config = try XCTUnwrap(try t.files.readConfig())
        XCTAssertEqual(config.cas.map(\.retired), [true, false], "CA 1 stays, retired: its number is never used again")
        // The office's Wi-Fi rule is still there; its address now presents CA 2's certificate.
        let v3 = await g.open()
        XCTAssertEqual(v3, [binding(.service("notes"), wifi, port: 4280, ca: 2)])
        let server = try XCTUnwrap(try t.serverCertificate(ca: 2))
        XCTAssertEqual(server.issuer.commonNames, ["Example MacBook Pro, SLL CA 2"])

        // Only subnets the Mac knows of.
        guard case .failure(let unknown) = await g.replaceCAs(subnets: [Net.cidr("172.16.0.0/16")]) else {
            return XCTFail("refused")
        }
        XCTAssertEqual(unknown.code, "unknown-subnet")
    }

    func testRemovingARuleKeepsItsCAAndRemovingACAOnlyWhenUnused() async throws {
        let (t, g) = try await started([wifi])
        _ = await confirm(g, await g.networksProposal(interfaces: nil))
        guard case .failure(let inUse) = await g.removeCA(number: 1) else { return XCTFail("in use") }
        XCTAssertEqual(inUse.code, "in-use")

        guard case .success(let removed) = await g.removeRule(id: "office-wifi") else { return XCTFail("removed") }
        XCTAssertTrue(removed.message.contains("CA 1 stays"))
        let v4 = await g.open().isEmpty
        XCTAssertTrue(v4)
        XCTAssertEqual(try XCTUnwrap(try t.files.readConfig()).cas.count, 1)

        // Trusting it again needs nothing new.
        let again = await g.networksProposal(interfaces: nil)
        XCTAssertEqual(again.reused, [1])
        _ = await g.removeRule(id: "office-wifi")

        guard case .success(let gone) = await g.removeCA(number: 1) else { return XCTFail("removed") }
        XCTAssertTrue(gone.message.contains("Remove its profile from each device"))
        XCTAssertFalse(t.keys.has(.ca(1)))
        XCTAssertNil(try t.files.readText(t.paths.caCertificate(1)))
        let config = try XCTUnwrap(try t.files.readConfig())
        XCTAssertTrue(config.cas.isEmpty)
        XCTAssertEqual(config.nextCANumber, 2, "its number stays used")
        if case .success = await g.removeCA(number: 1) { XCTFail("gone already") }
    }

    func testAConfirmationWithOtherSubnetsThanTheMacReportsIs409() async throws {
        let (t, g) = try await started([wifi])
        let request = TrustRequest(interfaces: ["en0"], subnets: [Net.cidr("10.20.30.0/24")])
        guard case .failure(let refusal) = await g.trustNetworks(request) else { return XCTFail("refused") }
        XCTAssertEqual(refusal.status, 409)
        guard case .failure(let gone) = await g.trustNetworks(TrustRequest(interfaces: ["en5"], subnets: [])) else {
            return XCTFail("refused")
        }
        XCTAssertEqual(gone.status, 409)
        XCTAssertTrue(try XCTUnwrap(try t.files.readConfig()).rules.isEmpty)
        XCTAssertFalse(t.keys.has(.ca(1)))
    }

    func testTheIDsChosenOnThePageNameTheNewRules() async throws {
        let (t, g) = try await started([wifi, ethernet])
        let proposal = await g.networksProposal(interfaces: nil)
        XCTAssertEqual(proposal.candidates.compactMap(\.rule?.id), ["office-wifi", "ethernet-en8"], "suggested")
        // en8 takes the id suggested for en0, which gives way.
        let request = TrustRequest(interfaces: proposal.chosen, subnets: proposal.subnets, ids: ["en8": "office-wifi"])
        guard case .success(let outcome) = await g.trustNetworks(request) else { return XCTFail("trusted") }
        XCTAssertEqual(outcome.rules, ["office-wifi-2", "office-wifi"])
        let config = try XCTUnwrap(try t.files.readConfig())
        XCTAssertEqual(config.rules.map(\.id), ["office-wifi-2", "office-wifi"])
        XCTAssertEqual(config.rules.map(\.kind), [.wifi, .ethernet])
        let state = await g.state()
        XCTAssertEqual(state.interfaces.map(\.trust.networkID), ["office-wifi-2", "office-wifi"])

        let (u, h) = try await started([wifi, ethernet])
        let both = await h.networksProposal(interfaces: nil)
        guard case .success(let named) = await h.trustNetworks(
            TrustRequest(interfaces: both.chosen, subnets: both.subnets, ids: ["en0": "desk-wifi", "en8": "desk-ethernet"]))
        else { return XCTFail("trusted") }
        XCTAssertEqual(named.rules, ["desk-wifi", "desk-ethernet"])
        XCTAssertEqual(try XCTUnwrap(try u.files.readConfig()).rules.map(\.id), ["desk-wifi", "desk-ethernet"])
    }

    func testAChosenIDThatCantBeOneIsRefusedAndNothingIsWritten() async throws {
        let (t, g) = try await started([wifi, ethernet])
        let proposal = await g.networksProposal(interfaces: nil)
        func refusal(_ ids: [String: String]) async -> AdminRefusal? {
            guard case .failure(let r) = await g.trustNetworks(
                TrustRequest(interfaces: proposal.chosen, subnets: proposal.subnets, ids: ids))
            else { return nil }
            return r
        }
        for bad in ["Office Wi-Fi", "", "-wifi", "floor_3", String(repeating: "a", count: 33)] {
            let r = await refusal(["en0": bad])
            XCTAssertEqual(r?.status, 422, bad)
            XCTAssertEqual(r?.code, "bad-id", bad)
        }
        let twice = await refusal(["en0": "desk", "en8": "desk"])
        XCTAssertEqual(twice?.status, 422)
        XCTAssertEqual(twice?.code, "duplicate-id")
        XCTAssertEqual(twice?.message, "en0 and en8 can't both be desk: each rule needs an id of its own")
        XCTAssertTrue(try XCTUnwrap(try t.files.readConfig()).rules.isEmpty)
        XCTAssertFalse(t.keys.has(.ca(1)), "no CA made")

        // Another rule's id: 409, as renaming to it is.
        let first = await g.networksProposal(interfaces: ["en0"])
        guard case .success = await g.trustNetworks(TrustRequest(interfaces: first.chosen, subnets: first.subnets)) else {
            return XCTFail("trusted")
        }
        let next = await g.networksProposal(interfaces: ["en8"])
        guard case .failure(let taken) = await g.trustNetworks(
            TrustRequest(interfaces: next.chosen, subnets: next.subnets, ids: ["en8": "office-wifi"]))
        else { return XCTFail("refused") }
        XCTAssertEqual(taken.status, 409)
        XCTAssertEqual(taken.code, "exists")
        XCTAssertEqual(try XCTUnwrap(try t.files.readConfig()).rules.map(\.id), ["office-wifi"])
    }

    func testACAThatCantBeMadeLeavesNothingBehind() async throws {
        let (t, g) = try await started([wifi])
        try FileManager.default.createDirectory(at: t.paths.cas, withIntermediateDirectories: true)
        // cas/1 can't be a folder: a file is in its place.
        try Data().write(to: t.paths.ca(1))
        guard case .failure(let refusal) = await confirm(g, await g.networksProposal(interfaces: nil)) else {
            return XCTFail("refused")
        }
        XCTAssertEqual(refusal.code, "no-ca")
        XCTAssertFalse(t.keys.has(.ca(1)), "the key made for it is deleted")
        let config = try XCTUnwrap(try t.files.readConfig())
        XCTAssertTrue(config.rules.isEmpty && config.cas.isEmpty)
    }

    func testNoPathRetiresOrReplacesACAOnItsOwn() async throws {
        let (t, g) = try await started([wifi, ethernet])
        _ = await confirm(g, await g.networksProposal(interfaces: nil))
        // Networks come and go, addresses change, rules go: CA 1 stays as it was.
        for observations in [[wifi], [], [Net.wifi("10.20.31.200")], [Net.wifi(ssid: "Cafe")], [wifi, ethernet]] {
            await g.networkChanged(observations)
            await g.tick()
        }
        _ = await g.removeRule(id: "ethernet-en8")
        t.clock.advance(400 * 86400)
        await g.recompute()
        let config = try XCTUnwrap(try t.files.readConfig())
        XCTAssertEqual(config.cas, [CARecord(number: 1, ranges: [Net.cidr("10.20.30.0/23"), Net.cidr("10.20.40.0/23")])])
    }
}

final class TrustCandidateTests: XCTestCase {
    let empty = Config.fresh(hostLabel: "Example MacBook Pro")

    func testSecurityClasses() {
        XCTAssertEqual(TrustCandidates.security("WPA2_PSK").security, "PSK|SAE")
        XCTAssertEqual(TrustCandidates.security("WPA3_SAE").security, "PSK|SAE")
        XCTAssertEqual(TrustCandidates.security("WPA2_8021X").security, "8021X")
        for open in ["NONE", "OPEN", "OWE", "WEP", "", nil] {
            XCTAssertNil(TrustCandidates.security(open).security, open ?? "nil")
            XCTAssertNotNil(TrustCandidates.security(open).problem)
        }
    }

    func testWhatCantBeTrusted() {
        var redacted = Net.wifi(ssid: NetworkRule.redactedSSID)
        redacted.bsdName = "en1"
        var noRouter = Net.ethernet()
        noRouter.router = nil
        let wide = Net.wifi("10.20.30.15", subnet: "10.20.0.0/15", bsd: "en2")
        let open = Net.wifi(security: "NONE", bsd: "en3")
        let candidates = TrustCandidates.candidates([redacted, noRouter, wide, open], config: empty)
        XCTAssertEqual(candidates.count, 4)
        XCTAssertTrue(candidates.allSatisfy { $0.rule == nil && $0.problem != nil })
        XCTAssertTrue(candidates.first { $0.interface == "en3" }!.problem!.contains("open network"))
        XCTAssertTrue(candidates.first { $0.interface == "en2" }!.problem!.contains("wider than a /16"))
    }

    /// An Ethernet rule pins the subnet, the router's /32 and hardware address, and the domain DHCP gave; never the
    /// DHCP server, which an office's redundant pair hands over between renewals.
    func testAnEthernetRulePinsTheRouterAndItsHardwareAddressNotTheDHCPServer() throws {
        var e = Net.ethernet()
        e.dhcpServer = Net.ip("10.20.40.2")
        e.dhcpDomain = "office.example"
        let c = try XCTUnwrap(TrustCandidates.candidates([e], config: empty).first)
        XCTAssertEqual(c.rule, NetworkRule(
            id: "ethernet-en8", kind: .ethernet, subnet: Net.cidr("10.20.40.0/23"), routerIn: Net.cidr("10.20.40.1/32"),
            routerMAC: try HardwareAddress("aa:bb:cc:dd:ee:ff"), dhcpDomain: "office.example"))
        XCTAssertNil(c.rule?.serverIn)
        XCTAssertNil(c.problem)
        XCTAssertEqual(c.warning, TrustCandidates.ethernetLimit)

        // The other DHCP server of the pair renews the lease: the rule still matches.
        var config = empty
        config.rules = [try XCTUnwrap(c.rule)]
        var renewed = e
        renewed.dhcpServer = Net.ip("10.20.40.3")
        XCTAssertEqual(config.trust(of: renewed).networkID, "ethernet-en8")

        // A manual address: no domain is taken.
        var manual = Net.ethernet()
        manual.viaDHCP = false
        manual.dhcpDomain = "office.example"
        XCTAssertNil(try XCTUnwrap(TrustCandidates.candidates([manual], config: empty).first).rule?.dhcpDomain)
    }

    /// Until the router's hardware address is known, an Ethernet interface can't be trusted: no rule without it.
    func testAnEthernetRuleWaitsForTheRoutersHardwareAddress() throws {
        let c = try XCTUnwrap(TrustCandidates.candidates([Net.ethernet(routerMAC: nil)], config: empty).first)
        XCTAssertNil(c.rule)
        XCTAssertEqual(c.problem, "its router's hardware address isn't known yet: look again in a moment")
        XCTAssertNil(c.warning)
    }

    func testTrustedInterfacesAreNotOffered() {
        var config = empty
        config.rules = [Net.wifiRule]
        XCTAssertEqual(TrustCandidates.candidates([Net.wifi(), Net.ethernet()], config: config).map(\.interface), ["en8"])
    }

    func testRuleIDs() {
        XCTAssertEqual(TrustCandidates.suggestID(Net.wifi(ssid: "Café Ünïcode_Net!"), taken: []), "cafe-unicode-net")
        XCTAssertEqual(TrustCandidates.suggestID(Net.wifi(ssid: "Office Wi-Fi"), taken: ["office-wifi"]), "office-wifi-2")
        XCTAssertEqual(TrustCandidates.suggestID(Net.wifi(ssid: "!!!"), taken: []), "wifi-en0")
        XCTAssertEqual(TrustCandidates.suggestID(Net.ethernet(), taken: ["ethernet-en8"]), "ethernet-en8-2")
    }
}

final class CLITests: XCTestCase {
    func testParse() {
        XCTAssertEqual(try CLI.parse(["serve", "-v"]).get(), .serve(verbose: true))
        XCTAssertEqual(try CLI.parse(["status", "--json"]).get(), .status(json: true))
        XCTAssertEqual(try CLI.parse(["keys"]).get(), .keys)
        XCTAssertThrowsError(try CLI.parse(["keys", "--all"]).get())
        XCTAssertThrowsError(try CLI.parse(["init-ca"]).get())
        XCTAssertNil(CLI.rootRefusal(.version, uid: 0, euid: 0))
        XCTAssertNotNil(CLI.rootRefusal(.serve(verbose: false), uid: 501, euid: 0))
    }
}
