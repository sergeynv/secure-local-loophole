// Which CA a trust step's subnets get (docs/DESIGN.md 4), as pure functions over the config: reuse, one new CA, or
// refused; and the two explicit actions, Replace and Remove. Nothing here retires or replaces a CA on its own: only
// `replace` retires, and only when asked.
//
//   each subnet inside an active CA's ranges      reuse those CAs; no new profile
//   some inside none                              one new CA naming all of those; one more profile per device
//   one holding an active CA's range              refused: Replace is the only way (no address under two CAs)
//   wider than /16, or more than 8 for a new CA   refused

import Foundation
import SLLCore

/// A subnet of the step, and the CA that will cover it.
public struct SubnetCover: Equatable, Sendable {
    public let subnet: IPv4CIDR
    public let ca: Int
}

/// What confirming a trust step does to the CAs.
public struct TrustPlan: Equatable, Sendable {
    /// The step's subnets, each once and none inside another, with their CAs.
    public let covers: [SubnetCover]
    /// The active CAs that cover some of them: no new profile for these.
    public let reused: [Int]
    /// The new CA, naming every subnet no active CA covers; nil when there's none.
    public let newCA: CARecord?

    /// Records the new CA, if any. The rules are the caller's to add.
    public func apply(to config: inout Config) {
        guard let newCA else { return }
        config.cas.append(newCA)
        config.nextCANumber = newCA.number + 1
    }
}

/// What Replace does: one CA for the chosen subnets, and the CAs it takes over retired.
public struct ReplacePlan: Equatable, Sendable {
    public let newCA: CARecord
    /// The active CAs whose ranges the new one covers: no listener presents their certificates any more.
    public let retired: [Int]

    public func apply(to config: inout Config) {
        for i in config.cas.indices where retired.contains(config.cas[i].number) { config.cas[i].retired = true }
        config.cas.append(newCA)
        config.nextCANumber = newCA.number + 1
    }
}

public enum CAPlanRefusal: Error, Equatable, CustomStringConvertible {
    case noSubnets
    case tooWide(IPv4CIDR)
    /// The subnet holds an active CA's range: a CA naming it would cover addresses CA `ca` covers.
    case holdsACA(IPv4CIDR, ca: Int, range: IPv4CIDR)
    case tooManyRanges(Int)
    /// Replace would retire CA `ca`, which also names these subnets the new CA leaves out.
    case leavesOut(ca: Int, ranges: [IPv4CIDR])
    /// Remove: rules whose subnets CA `ca` covers.
    case inUse(ca: Int, rules: [String])
    case noSuchCA(Int)

    public var description: String {
        switch self {
        case .noSubnets: return "there's no subnet to trust"
        case .tooWide(let s): return "\(s) is wider than a /\(CACaps.widestPrefix): a CA naming it could vouch for too much"
        case .holdsACA(let s, let ca, let range):
            return "\(s) holds CA \(ca)'s \(range): no address may be covered by two CAs, so only replacing the CAs can name it"
        case .tooManyRanges(let n): return "a CA names at most \(CACaps.maxRanges) subnets, not \(n)"
        case .leavesOut(let ca, let ranges):
            return "CA \(ca) also names \(ranges.map(\.description).joined(separator: ", ")): include them, or keep CA \(ca)"
        case .inUse(let ca, let rules): return "CA \(ca) is in use by \(rules.joined(separator: ", ")): remove those rules first"
        case .noSuchCA(let n): return "there's no CA \(n)"
        }
    }
}

public enum CAPlanner {
    /// The subnets of one trust step: what confirming it does.
    public static func trust(_ subnets: [IPv4CIDR], in config: Config) -> Result<TrustPlan, CAPlanRefusal> {
        let step = reduce(subnets)
        guard !step.isEmpty else { return .failure(.noSubnets) }
        if let wide = step.first(where: { $0.prefixLength < CACaps.widestPrefix }) { return .failure(.tooWide(wide)) }
        let active = config.activeCAs
        for subnet in step {
            for ca in active {
                if let range = ca.ranges.first(where: { subnet.contains($0) && $0 != subnet }) {
                    return .failure(.holdsACA(subnet, ca: ca.number, range: range))
                }
            }
        }
        var covers: [SubnetCover] = []
        var uncovered: [IPv4CIDR] = []
        for subnet in step {
            if let ca = active.first(where: { $0.covers(subnet) }) {
                covers.append(SubnetCover(subnet: subnet, ca: ca.number))
            } else {
                uncovered.append(subnet)
            }
        }
        let reused = Array(Set(covers.map(\.ca))).sorted()
        guard !uncovered.isEmpty else { return .success(TrustPlan(covers: covers, reused: reused, newCA: nil)) }
        guard uncovered.count <= CACaps.maxRanges else { return .failure(.tooManyRanges(uncovered.count)) }
        let newCA = CARecord(number: config.nextCANumber, ranges: uncovered)
        covers += uncovered.map { SubnetCover(subnet: $0, ca: newCA.number) }
        return .success(TrustPlan(covers: covers.sorted { $0.subnet.network < $1.subnet.network }, reused: reused, newCA: newCA))
    }

    /// Replace the CAs: one new CA naming `subnets` (the ranges of some CAs, and the subnets of current rules). Every
    /// active CA with a range among them is retired, so each of those must have all its ranges among them.
    public static func replace(with subnets: [IPv4CIDR], in config: Config) -> Result<ReplacePlan, CAPlanRefusal> {
        let chosen = reduce(subnets)
        guard !chosen.isEmpty else { return .failure(.noSubnets) }
        if let wide = chosen.first(where: { $0.prefixLength < CACaps.widestPrefix }) { return .failure(.tooWide(wide)) }
        guard chosen.count <= CACaps.maxRanges else { return .failure(.tooManyRanges(chosen.count)) }
        var retired: [Int] = []
        for ca in config.activeCAs where ca.ranges.contains(where: { r in chosen.contains { $0.overlaps(r) } }) {
            let left = ca.ranges.filter { r in !chosen.contains { $0.contains(r) } }
            guard left.isEmpty else { return .failure(.leavesOut(ca: ca.number, ranges: left)) }
            retired.append(ca.number)
        }
        return .success(ReplacePlan(newCA: CARecord(number: config.nextCANumber, ranges: chosen), retired: retired.sorted()))
    }

    /// Remove CA `number`: only when no rule uses it (an active CA covering a rule's subnet). A retired CA can always
    /// go. Its files and key are the caller's to delete; its number stays used.
    public static func remove(ca number: Int, in config: Config) -> Result<Void, CAPlanRefusal> {
        guard let ca = config.ca(number: number) else { return .failure(.noSuchCA(number)) }
        if !ca.retired {
            let users = config.rules.filter { ca.covers($0.subnet) }.map(\.id)
            if !users.isEmpty { return .failure(.inUse(ca: number, rules: users)) }
        }
        return .success(())
    }

    /// The subnets once each, without those inside another, in address order.
    static func reduce(_ subnets: [IPv4CIDR]) -> [IPv4CIDR] {
        let unique = Array(Set(subnets))
        return unique.filter { s in !unique.contains { $0 != s && $0.contains(s) } }.sorted { $0.network < $1.network }
    }
}

extension Config {
    /// Removes CA `number`'s record, as `CAPlanner.remove` allowed.
    public mutating func removeCA(_ number: Int) { cas.removeAll { $0.number == number } }
}
