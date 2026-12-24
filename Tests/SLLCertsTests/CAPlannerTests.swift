// How a trust step's subnets pick their CA: every row of docs/DESIGN.md 4's case table, Replace and Remove, and the
// invariant that no address is covered by two active CAs.

import Foundation
@testable import SLLCerts
import SLLCore
import XCTest

final class CAPlannerTests: XCTestCase {
    typealias F = CertFixtures

    func config(_ cas: [CARecord] = [], rules: [NetworkRule] = []) -> Config {
        Config(hostLabel: F.hostLabel, rules: rules, cas: cas, nextCANumber: (cas.map(\.number).max() ?? 0) + 1)
    }

    func rule(_ id: String, _ subnet: IPv4CIDR) -> NetworkRule {
        NetworkRule(id: id, kind: .wifi, subnet: subnet, ssid: "Home Wi-Fi", security: "PSK|SAE")
    }

    /// Applies `plan` and checks the invariant the config's validation holds.
    func applied(_ plan: TrustPlan, to config: Config, file: StaticString = #filePath, line: UInt = #line) -> Config {
        var c = config
        plan.apply(to: &c)
        XCTAssertEqual(c.validationIssues(), [], "no address under two CAs, the caps kept", file: file, line: line)
        return c
    }

    // MARK: The case table

    /// A fresh install trusting Wi-Fi and Ethernet together: one CA naming both subnets.
    func testTwoSubnetsTrustedTogetherGetOneCA() throws {
        let plan = try CAPlanner.trust([F.subnetB, F.subnetA], in: config()).get()
        XCTAssertEqual(plan.newCA, CARecord(number: 1, ranges: [F.subnetA, F.subnetB]))
        XCTAssertEqual(plan.reused, [])
        XCTAssertEqual(plan.covers, [SubnetCover(subnet: F.subnetA, ca: 1), SubnetCover(subnet: F.subnetB, ca: 1)])
        let c = applied(plan, to: config())
        XCTAssertEqual(c.nextCANumber, 2)
    }

    /// Row 1: each subnet inside an existing CA's ranges: reuse, no new profile.
    func testSubnetsInsideACAReuseIt() throws {
        let start = config([CARecord(number: 1, ranges: [F.subnetA, F.subnetB])])
        let same = try CAPlanner.trust([F.subnetA], in: start).get()
        XCTAssertNil(same.newCA)
        XCTAssertEqual(same.reused, [1])
        let narrower = try CAPlanner.trust([F.cidr("10.20.40.0/24")], in: start).get()
        XCTAssertNil(narrower.newCA, "a later rule inside it")
        XCTAssertEqual(narrower.covers, [SubnetCover(subnet: F.cidr("10.20.40.0/24"), ca: 1)])
        XCTAssertEqual(applied(narrower, to: start), start, "nothing changes in the CAs")
    }

    /// Row 2: some subnets aren't inside any CA: one new CA naming all of those, the rest reusing theirs.
    func testSubnetsOutsideEveryCAGetOneNewCA() throws {
        let start = config([CARecord(number: 1, ranges: [F.subnetA])])
        let plan = try CAPlanner.trust([F.subnetA, F.subnetB, F.subnetC], in: start).get()
        XCTAssertEqual(plan.newCA, CARecord(number: 2, ranges: [F.subnetB, F.subnetC]))
        XCTAssertEqual(plan.reused, [1])
        XCTAssertEqual(plan.covers.map(\.ca), [1, 2, 2])
        let c = applied(plan, to: start)
        XCTAssertEqual(c.cas.map(\.number), [1, 2])
        XCTAssertEqual(c.ca(covering: F.hostC)?.number, 2)
        XCTAssertEqual(c.ca(covering: F.hostA)?.number, 1, "the old CA keeps its subnet")
    }

    /// Row 3: a subnet holding an existing CA's range (a /22 around a CA's /23): refused, Replace offered.
    func testAWiderSubnetAroundACAsRangeIsRefused() {
        let start = config([CARecord(number: 1, ranges: [F.subnetA])])
        let wider = F.cidr("10.20.28.0/22")
        XCTAssertEqual(
            CAPlanner.trust([wider], in: start).failure,
            .holdsACA(wider, ca: 1, range: F.subnetA))
        XCTAssertTrue("\(CAPlanRefusal.holdsACA(wider, ca: 1, range: F.subnetA))".contains("replacing the CAs"))
        XCTAssertEqual(
            CAPlanner.trust([F.subnetB, wider], in: start).failure, .holdsACA(wider, ca: 1, range: F.subnetA),
            "the whole step is refused, not only that subnet")
    }

    /// Row 4: wider than /16, or more than 8 subnets for a new CA: refused.
    func testTheCaps() {
        XCTAssertEqual(CAPlanner.trust([F.cidr("10.0.0.0/15")], in: config()).failure, .tooWide(F.cidr("10.0.0.0/15")))
        XCTAssertNotNil(try? CAPlanner.trust([F.cidr("10.0.0.0/16")], in: config()).get())
        let nine = (0..<9).map { F.cidr("10.\($0).0.0/16") }
        XCTAssertEqual(CAPlanner.trust(nine, in: config()).failure, .tooManyRanges(9))
        XCTAssertEqual(try? CAPlanner.trust(Array(nine.prefix(8)), in: config()).get().newCA?.ranges.count, 8)
        XCTAssertEqual(CAPlanner.trust([], in: config()).failure, .noSubnets)
    }

    func testTheStepsSubnetsAreReducedFirst() throws {
        let plan = try CAPlanner.trust([F.subnetA, F.cidr("10.20.30.0/24"), F.subnetA], in: config()).get()
        XCTAssertEqual(plan.newCA?.ranges, [F.subnetA], "each once, none inside another")
    }

    /// A retired CA's ranges are free: a new CA may name them.
    func testARetiredCACoversNothing() throws {
        let start = config([CARecord(number: 1, ranges: [F.subnetA], retired: true), CARecord(number: 2, ranges: [F.subnetB])])
        let plan = try CAPlanner.trust([F.cidr("10.20.28.0/22")], in: start).get()
        XCTAssertEqual(plan.newCA?.number, 3, "numbers are never reused")
        _ = applied(plan, to: start)
    }

    /// Trusting never retires, replaces or changes an existing CA: only Replace does, when asked.
    func testTrustingNeverTouchesAnExistingCA() throws {
        let start = config([CARecord(number: 1, ranges: [F.subnetA]), CARecord(number: 2, ranges: [F.subnetB])])
        for step in [[F.subnetA], [F.subnetC], [F.subnetA, F.subnetB, F.subnetC], [F.cidr("10.20.31.0/24")]] {
            let plan = try CAPlanner.trust(step, in: start).get()
            let c = applied(plan, to: start)
            XCTAssertEqual(Array(c.cas.prefix(2)), start.cas, "\(step)")
        }
    }

    // MARK: Replace

    func testReplaceFoldsCAsIntoOne() throws {
        let start = config(
            [CARecord(number: 1, ranges: [F.subnetA]), CARecord(number: 2, ranges: [F.subnetB]), CARecord(number: 3, ranges: [F.subnetC])],
            rules: [rule("a", F.subnetA), rule("b", F.subnetB)])
        let plan = try CAPlanner.replace(with: [F.subnetA, F.subnetB], in: start).get()
        XCTAssertEqual(plan.newCA, CARecord(number: 4, ranges: [F.subnetA, F.subnetB]))
        XCTAssertEqual(plan.retired, [1, 2])
        var c = start
        plan.apply(to: &c)
        XCTAssertEqual(c.validationIssues(), [])
        XCTAssertEqual(c.activeCAs.map(\.number), [3, 4])
        XCTAssertEqual(c.ca(covering: F.hostA)?.number, 4)
        XCTAssertEqual(c.ca(number: 1)?.retired, true, "kept, so its number stays used")
    }

    func testReplaceCanWidenASubnet() throws {
        let start = config([CARecord(number: 1, ranges: [F.subnetA])])
        let wider = F.cidr("10.20.28.0/22")
        let plan = try CAPlanner.replace(with: [wider], in: start).get()
        XCTAssertEqual(plan.retired, [1])
        XCTAssertEqual(plan.newCA.ranges, [wider], "what trusting refused, replacing allows, explicitly")
    }

    func testReplaceNeverDropsACAsOtherSubnetsSilently() {
        let start = config([CARecord(number: 1, ranges: [F.subnetA, F.subnetB])])
        XCTAssertEqual(CAPlanner.replace(with: [F.subnetA, F.subnetC], in: start).failure, .leavesOut(ca: 1, ranges: [F.subnetB]))
        XCTAssertEqual(CAPlanner.replace(with: (0..<9).map { F.cidr("10.\($0).0.0/16") }, in: start).failure, .tooManyRanges(9))
        XCTAssertEqual(CAPlanner.replace(with: [F.cidr("10.0.0.0/8")], in: start).failure, .tooWide(F.cidr("10.0.0.0/8")))
    }

    // MARK: Remove

    func testRemoveOnlyWhenNoRuleUsesIt() throws {
        let start = config(
            [CARecord(number: 1, ranges: [F.subnetA]), CARecord(number: 2, ranges: [F.subnetB])],
            rules: [rule("office-wifi", F.cidr("10.20.30.0/24"))])
        XCTAssertEqual(CAPlanner.remove(ca: 1, in: start).failure, .inUse(ca: 1, rules: ["office-wifi"]))
        XCTAssertNotNil(try? CAPlanner.remove(ca: 2, in: start).get())
        XCTAssertEqual(CAPlanner.remove(ca: 9, in: start).failure, .noSuchCA(9))
        var c = start
        c.removeCA(2)
        XCTAssertEqual(c.cas.map(\.number), [1])
        XCTAssertEqual(c.nextCANumber, 3, "its number stays used")
        // Removing a rule keeps its CA; the CA can go after.
        c.rules = []
        XCTAssertNotNil(try? CAPlanner.remove(ca: 1, in: c).get())
        var retired = start
        retired.cas[0].retired = true
        XCTAssertNotNil(try? CAPlanner.remove(ca: 1, in: retired).get(), "a retired CA can always go")
    }

    // MARK: The invariant

    /// Every sequence of trust steps over a handful of nested and disjoint subnets keeps one CA per address.
    func testNoAddressIsEverCoveredByTwoCAs() {
        let pool = ["10.20.30.0/23", "10.20.30.0/24", "10.20.31.0/24", "10.20.28.0/22", "10.20.40.0/23", "10.20.0.0/16",
                    "192.168.1.0/24", "192.168.0.0/16"].map(F.cidr)
        var seen = 0
        for a in pool {
            for b in pool {
                for c in pool {
                    var config = self.config()
                    for step in [[a], [b, c], [c]] {
                        guard case .success(let plan) = CAPlanner.trust(step, in: config) else { continue }
                        plan.apply(to: &config)
                        seen += 1
                    }
                    XCTAssertEqual(config.validationIssues(), [], "\(a) \(b) \(c)")
                    for address in pool.map(\.network) {
                        XCTAssertLessThanOrEqual(config.activeCAs.filter { $0.covers(address) }.count, 1, "\(address)")
                    }
                }
            }
        }
        XCTAssertGreaterThan(seen, 500)
    }
}

extension Result {
    var failure: Failure? { if case .failure(let e) = self { return e } else { return nil } }
}
