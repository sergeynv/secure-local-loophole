// Trusting networks and the CA actions (docs/DESIGN.md 4; docs/PLAN.md step 6). A trust step takes every interface
// ticked at once: the subnets no CA covers get one new CA naming all of them; subnets inside a CA reuse it. Replace and
// Remove are explicit actions; nothing retires or replaces a CA on its own. The decisions are SLLCerts' CAPlanner's;
// this reads the interfaces, makes the keys and files, and writes config.json.
//
//   proposal ─► the candidates (TrustCandidates) ─► CAPlanner.trust over their subnets ─► the dialog's words
//   trust    ─► the same, again, now: 409 if the subnets aren't the ones shown; the ids chosen, each an id and new
//               (else 422 or 409), the rest as suggested ─► a new CA's key (keychain, bounded),
//               its certificate, cas/<n>/ca.pem ─► config.json with the rules and the CA ─► recompute (its server
//               certificate, its listeners)
//   replace  ─► CAPlanner.replace ─► a new CA as above, the covered CAs retired in config.json
//   remove   ─► CAPlanner.remove (no rule uses it) ─► config.json first, then its key and cas/<n>/
//   rename   ─► a rule's id, valid, new, not another rule's ─► config.json ─► recompute: the same listeners, the
//               same CAs and certificates, the interfaces under the new id; one log line
//   switch   ─► SLL on or off on one interface a rule trusts now ─► the rule's switched_off in config.json ─► recompute:
//               its listeners close or open; the trust, the CAs and the certificates stay; one log line

import Foundation
import SLLAdmin
import SLLCerts
import SLLCore
import SLLNet

extension Gateway {
    // MARK: The proposal

    public func networksProposal(interfaces: [String]?) async -> TrustProposal {
        guard let config else {
            return TrustProposal(
                candidates: [], chosen: [], subnets: [], covers: [], newCA: nil, reused: [],
                refusal: notReady().message, replaceOffered: false, services: [], notes: [])
        }
        return Self.proposal(
            observations: observations, config: config, interfaces: interfaces,
            location: env.location?.known ?? .unknown)
    }

    /// What trusting `interfaces` (nil: every one that can be) would do to `config`, worded for the dialog.
    static func proposal(
        observations: [InterfaceObservation], config: Config, interfaces: [String]?,
        location: LocationAuthorization = .unknown
    ) -> TrustProposal {
        let candidates = TrustCandidates.candidates(observations, config: config, location: location)
        let eligible = candidates.filter { $0.rule != nil }
        let chosen = interfaces.map { names in eligible.filter { names.contains($0.interface) } } ?? eligible
        let subnets = Array(Set(chosen.map(\.subnet))).sorted { ($0.network, $0.prefixLength) < ($1.network, $1.prefixLength) }
        let services = config.services.filter(\.enabled)
        var covers: [TrustProposal.Cover] = []
        var newCA: CARecord?
        var reused: [Int] = []
        var refusal: String?
        var replaceOffered = false
        var notes: [String] = []
        if chosen.isEmpty {
            notes.append(
                candidates.isEmpty
                    ? "No Wi-Fi or Ethernet connection with an address is waiting to be trusted."
                    : "None of these connections can be trusted as it is.")
        } else {
            switch CAPlanner.trust(subnets, in: config) {
            case .success(let plan):
                newCA = plan.newCA
                reused = plan.reused
                covers = plan.covers.map { .init(subnet: $0.subnet, ca: $0.ca, isNew: $0.ca == plan.newCA?.number) }
                if let n = plan.newCA {
                    notes.append(
                        "A new CA will name \(Self.list(n.ranges.map(\.description))). Each device installs its profile once.")
                }
                for r in plan.reused {
                    let inside = plan.covers.filter { $0.ca == r }.map(\.subnet.description)
                    notes.append("\(Self.list(inside)) \(inside.count == 1 ? "is" : "are") inside CA \(r): no new CA.")
                }
                if plan.newCA != nil {
                    // A new CA for one connection while the other kind is unplugged: one more CA later.
                    let kinds = Set(chosen.map(\.kind))
                    for (kind, word) in [(InterfaceKind.ethernet, "Ethernet"), (.wifi, "Wi-Fi")] {
                        let mine: NetworkKind = kind == .wifi ? .wifi : .ethernet
                        if !kinds.contains(mine), let idle = observations.first(where: { $0.kind == kind && $0.ipv4 == nil }) {
                            notes.append("\(word) (\(idle.bsdName)) isn't connected: connect it first to have one CA for both.")
                        }
                    }
                }
            case .failure(let r):
                refusal = r.description
                if case .holdsACA = r {
                    replaceOffered = true
                    notes.append("Only replacing the CAs can name it: every device then installs the new CA's profile.")
                }
            }
        }
        if !chosen.isEmpty, refusal == nil {
            let on = services.map { "\($0.name) (\($0.port))" }
            notes.append(
                on.isEmpty
                    ? "No service is on yet: the home page will answer here, on \(config.homePort)."
                    : "Services that are on will answer here: \(on.joined(separator: ", ")); and the home page, on \(config.homePort).")
        }
        return TrustProposal(
            candidates: candidates, chosen: chosen.map(\.interface), subnets: subnets, covers: covers, newCA: newCA,
            reused: reused, refusal: refusal, replaceOffered: replaceOffered, services: services, notes: notes)
    }

    static func list(_ items: [String]) -> String {
        switch items.count {
        case 0: return ""
        case 1: return items[0]
        default: return items.dropLast().joined(separator: ", ") + " and " + items.last!
        }
    }

    // MARK: Trust

    public func trustNetworks(_ request: TrustRequest) async -> AdminResult<TrustOutcome> {
        await beginEdit()
        let result = await trustLocked(request)
        endEdit()
        if case .success = result { await recompute() }
        return result
    }

    private func trustLocked(_ request: TrustRequest) async -> AdminResult<TrustOutcome> {
        guard case .ready = health, let config else { return .failure(notReady()) }
        guard !request.interfaces.isEmpty else {
            return .failure(AdminRefusal(422, "nothing", "choose at least one connection to trust"))
        }
        // What the page showed must still be what the Mac reports.
        let candidates = TrustCandidates.candidates(observations, config: config)
        var chosen: [TrustCandidate] = []
        for name in request.interfaces {
            guard let c = candidates.first(where: { $0.interface == name }), c.rule != nil else {
                return .failure(AdminRefusal(
                    409, "changed", "\(name) can't be trusted as it was shown: the Mac's connections changed, so look again"))
            }
            if !chosen.contains(where: { $0.interface == name }) { chosen.append(c) }
        }
        guard Set(chosen.map(\.subnet)) == Set(request.subnets) else {
            return .failure(AdminRefusal(
                409, "changed",
                "the Mac now reports \(Self.list(Set(chosen.map(\.subnet)).map(\.description).sorted())), not the subnets shown: look again"))
        }
        // The ids chosen on the page, by interface: each must be an id, no rule's yet, and not two the same.
        var chosenIDs: [String: String] = [:]
        for c in chosen {
            guard let id = request.ids[c.interface] else { continue }
            guard Identifier.isValid(id) else { return .failure(Self.badRuleID(id)) }
            guard config.rule(id: id) == nil else {
                return .failure(AdminRefusal(409, "exists", "there's a network rule \(id) already"))
            }
            if let other = chosen.first(where: { chosenIDs[$0.interface] == id }) {
                return .failure(AdminRefusal(
                    422, "duplicate-id", "\(other.interface) and \(c.interface) can't both be \(id): each rule needs an id of its own"))
            }
            chosenIDs[c.interface] = id
        }
        let plan: TrustPlan
        switch CAPlanner.trust(Array(Set(chosen.map(\.subnet))), in: config) {
        case .success(let p): plan = p
        case .failure(let r):
            if case .holdsACA = r {
                return .failure(AdminRefusal(422, "replace-needed", r.description))
            }
            return .failure(AdminRefusal(422, "refused", r.description))
        }
        var next = config
        // A chosen id is the rule's; a suggested one gives way to it, and to any other rule's.
        var taken = Set(next.rules.map(\.id)).union(chosenIDs.values)
        var added: [String] = []
        for c in chosen {
            guard var rule = c.rule else { continue }
            if let id = chosenIDs[c.interface] {
                rule.id = id
            } else if taken.contains(rule.id) {
                let o = observations.first { $0.bsdName == c.interface }!
                rule.id = TrustCandidates.suggestID(o, taken: taken)
            }
            taken.insert(rule.id)
            next.rules.append(rule)
            added.append(rule.id)
        }
        plan.apply(to: &next)
        let issues = next.validationIssues()
        guard issues.isEmpty else {
            return .failure(AdminRefusal(422, "invalid", "that would make config.json invalid", issues: issues.map(\.description)))
        }
        var made: LoadedCA?
        if let record = plan.newCA {
            switch await makeCA(record, hostLabel: next.hostLabel) {
            case .success(let loaded): made = loaded
            case .failure(let refusal): return .failure(refusal)
            }
        }
        if let refusal = commit(next) {
            if let record = plan.newCA { await discardCA(record.number) }
            return .failure(refusal)
        }
        if let made { cas[made.ca.number] = made }
        let message: String
        if let n = plan.newCA {
            message = "CA \(n.number) names \(Self.list(n.ranges.map(\.description))): each device installs its profile "
                + "once, from the home page or during an enrollment."
            env.log.event("networks trusted: \(added.joined(separator: ", ")); CA \(n.number) made, naming "
                + "\(n.ranges.map(\.description).joined(separator: ", ")), \(made?.ca.fingerprint.short ?? "?")")
        } else {
            message = "No new CA: \(Self.list(plan.reused.map { "CA \($0)" })) already \(plan.reused.count == 1 ? "names" : "name") these subnets."
            env.log.event("networks trusted: \(added.joined(separator: ", ")), under \(plan.reused.map { "CA \($0)" }.joined(separator: ", "))")
        }
        if plan.newCA != nil { casChanged() }
        return .success(TrustOutcome(rules: added, newCA: plan.newCA, reused: plan.reused, message: message))
    }

    /// A new CA for `record`: its Secure Enclave key, its certificate (signed off the actor, on a thread of its own,
    /// within `signTimeout`), cas/<n>/ca.pem. Nothing is left behind if a step fails.
    func makeCA(_ record: CARecord, hostLabel: String) async -> Result<LoadedCA, AdminRefusal> {
        let n = record.number
        do {
            let key = try await createKey(.ca(n))
            let now = env.now()
            let ca = try await DedicatedThread.run("making CA \(n)'s certificate", timeout: env.options.signTimeout) {
                try ServerCA.create(record: record, hostLabel: hostLabel, key: key, now: now)
            }
            try env.files.writeText(try ca.certificate.pem(), to: env.files.paths.caCertificate(n))
            return .success(LoadedCA(ca: ca))
        } catch {
            await discardCA(n)
            return .failure(AdminRefusal(500, "no-ca", "CA \(n) can't be made: \(error)"))
        }
    }

    /// Deletes CA `n`'s key and files; whatever fails is logged.
    func discardCA(_ n: Int) async {
        let store = env.keys
        do {
            try await DedicatedThread.run("deleting CA \(n)'s key", timeout: env.options.keyTimeout) { try store.delete(.ca(n)) }
        } catch {
            env.log.warning("CA \(n)'s key can't be deleted from the keychain: \(error)")
        }
        keys.forget(.ca(n))
        do {
            try env.files.removeCA(n)
        } catch {
            env.log.warning("cas/\(n) can't be removed: \(error)")
        }
        cas[n] = nil
        caProblems[n] = nil
    }

    // MARK: Rules

    public func removeRule(id: String) async -> AdminResult<RuleRemoved> {
        await beginEdit()
        let result: AdminResult<RuleRemoved> = {
            guard case .ready = health, var next = config else { return .failure(notReady()) }
            guard let i = next.rules.firstIndex(where: { $0.id == id }) else {
                return .failure(AdminRefusal(404, "no-rule", "there's no network rule \(id)"))
            }
            let rule = next.rules.remove(at: i)
            if let refusal = commit(next) { return .failure(refusal) }
            let ca = next.ca(covering: rule.subnet.network).map { " CA \($0.number) stays, so trusting it again needs nothing on the devices." } ?? ""
            env.log.event("network rule \(id) removed (\(rule.subnet))")
            return .success(RuleRemoved(rule: rule, message: "\(id) is no longer trusted: its listeners close." + ca))
        }()
        endEdit()
        if case .success = result { await recompute() }
        return result
    }

    /// A rule's new id. Rules are known only by their id: config.json's `rules[].id` is the one place it's kept; the
    /// CAs' rules, the exposure plan's places, the state's interfaces and the trust verdicts are all worked out from it,
    /// so they follow at the recompute. What listens where doesn't depend on it, so nothing opens or closes, nothing is
    /// scanned again, and no CA, certificate, setup or device changes. The last verdicts the log compares with are
    /// renamed too, so the log has one line for it, not a trust change per interface.
    public func renameRule(id: String, to newID: String) async -> AdminResult<RuleRenamed> {
        await beginEdit()
        let result: AdminResult<RuleRenamed> = {
            guard case .ready = health, var next = config else { return .failure(notReady()) }
            guard let i = next.rules.firstIndex(where: { $0.id == id }) else {
                return .failure(AdminRefusal(404, "no-rule", "there's no network rule \(id)"))
            }
            guard Identifier.isValid(newID) else { return .failure(Self.badRuleID(newID)) }
            guard newID != id else { return .failure(AdminRefusal(422, "same-id", "\(id) is that rule's id already")) }
            guard next.rule(id: newID) == nil else {
                return .failure(AdminRefusal(409, "exists", "there's a network rule \(newID) already"))
            }
            next.rules[i].id = newID
            if let refusal = commit(next, rescan: false) { return .failure(refusal) }
            renameVerdicts(from: id, to: newID, config: next)
            env.log.event("rule \(id) renamed \(newID)")
            let rule = next.rules[i]
            return .success(RuleRenamed(
                from: id, rule: rule, ca: next.activeCAs.first { $0.covers(rule.subnet) }?.number,
                message: "\(id) is \(newID) now: nothing else changes, and no listener closes."))
        }()
        endEdit()
        if case .success = result { await recompute() }
        return result
    }

    /// SLL on or off on one interface rule `id` trusts now (docs/DESIGN.md 5): the rule and its trust stay as they are; the
    /// plan leaves out an interface that's switched off, so the recompute closes its listeners and their connections, or
    /// opens them again. Kept in the rule, by the interface's BSD name, so it's still off after the Mac left the network
    /// and came back, or restarted. Refused when the interface isn't on that rule now: the page showed another network.
    /// Already as asked: nothing is written.
    public func switchSLL(network id: String, interface bsd: String, on: Bool) async -> AdminResult<SLLSwitched> {
        await beginEdit()
        let result: AdminResult<SLLSwitched> = {
            guard case .ready = health, var next = config else { return .failure(notReady()) }
            guard let i = next.rules.firstIndex(where: { $0.id == id }) else {
                return .failure(AdminRefusal(404, "no-rule", "there's no network rule \(id)"))
            }
            guard let o = observations.first(where: { $0.bsdName == bsd }), next.trust(of: o).networkID == id else {
                return .failure(AdminRefusal(
                    409, "changed", "\(bsd) isn't on \(id) now: the Mac's connections changed, so look again"))
            }
            if next.rules[i].isSwitchedOff(bsd) == on {
                next.rules[i].setSwitchedOff(!on, on: bsd)
                let issues = next.validationIssues()
                guard issues.isEmpty else {
                    return .failure(AdminRefusal(
                        422, "invalid", "that would make config.json invalid", issues: issues.map(\.description)))
                }
                if let refusal = commit(next) { return .failure(refusal) }
                env.log.event("SLL switched \(on ? "on" : "off") on \(bsd), network \(id)")
            }
            let rule = next.rules[i]
            let place = InterfaceLabel.text(InterfaceFacts(o, next.trust(of: o)))
            return .success(SLLSwitched(
                rule: rule, ca: next.activeCAs.first { $0.covers(rule.subnet) }?.number,
                message: on
                    ? "SLL is on again on \(place)."
                    : "SLL is off on \(place): nothing is served there until you switch it on again. The network stays trusted."))
        }()
        endEdit()
        if case .success = result { await recompute() }
        return result
    }

    /// The last verdicts under rule `old`, as they are under `new` now: only where nothing else changed, so a real
    /// change of trust meanwhile is still logged.
    /// 422 `bad-id`: `id` can't be a rule's, whether renaming one or naming a new one.
    static func badRuleID(_ id: String) -> AdminRefusal {
        AdminRefusal(
            422, "bad-id",
            "\(id.isEmpty ? "an empty id" : String(id.prefix(40))) can't be a rule's id: it's lowercase letters, "
                + "digits and -, at most 32, and starts with a letter or a digit")
    }

    private func renameVerdicts(from old: String, to new: String, config: Config) {
        for (bsd, verdict) in lastVerdicts where verdict.networkID == old {
            guard let o = observations.first(where: { $0.bsdName == bsd }) else { continue }
            let now = config.trust(of: o)
            if now.networkID == new, now.reason == verdict.reason { lastVerdicts[bsd] = now }
        }
    }

    // MARK: Replace and Remove (explicit only)

    public func replaceCAs(subnets: [IPv4CIDR]) async -> AdminResult<CAReplaced> {
        await beginEdit()
        let result = await replaceLocked(subnets)
        endEdit()
        if case .success = result { await recompute() }
        return result
    }

    private func replaceLocked(_ subnets: [IPv4CIDR]) async -> AdminResult<CAReplaced> {
        guard case .ready = health, let config else { return .failure(notReady()) }
        // The ranges of CAs, the subnets of rules, and the subnets the Mac's connections report now: nothing typed.
        var known = Set(config.activeCAs.flatMap(\.ranges))
        known.formUnion(config.rules.map(\.subnet))
        known.formUnion(observations.compactMap(\.subnet))
        if let stranger = subnets.first(where: { !known.contains($0) }) {
            return .failure(AdminRefusal(
                422, "unknown-subnet", "\(stranger) is neither a CA's range, a rule's subnet, nor a connection's subnet now"))
        }
        let plan: ReplacePlan
        switch CAPlanner.replace(with: subnets, in: config) {
        case .success(let p): plan = p
        case .failure(let r): return .failure(AdminRefusal(422, "refused", r.description))
        }
        var next = config
        plan.apply(to: &next)
        let issues = next.validationIssues()
        guard issues.isEmpty else {
            return .failure(AdminRefusal(422, "invalid", "that would make config.json invalid", issues: issues.map(\.description)))
        }
        let made: LoadedCA
        switch await makeCA(plan.newCA, hostLabel: next.hostLabel) {
        case .success(let loaded): made = loaded
        case .failure(let refusal): return .failure(refusal)
        }
        if let refusal = commit(next) {
            await discardCA(plan.newCA.number)
            return .failure(refusal)
        }
        cas[made.ca.number] = made
        for n in plan.retired { cas[n] = nil }
        let ranges = Self.list(plan.newCA.ranges.map(\.description))
        let retired = plan.retired.map { "CA \($0)" }
        env.log.event(
            "CAs replaced: CA \(plan.newCA.number) made, naming \(plan.newCA.ranges.map(\.description).joined(separator: ", ")), "
                + "\(made.ca.fingerprint.short)" + (retired.isEmpty ? "" : "; retired: \(retired.joined(separator: ", "))"))
        casChanged()
        return .success(CAReplaced(
            newCA: plan.newCA, retired: plan.retired,
            message: "CA \(plan.newCA.number) now names \(ranges)"
                + (retired.isEmpty ? "" : ", in place of \(Self.list(retired))")
                + ". Every device must install its profile before those addresses work again: until then Safari shows "
                + "a certificate warning there."))
    }

    public func removeCA(number: Int) async -> AdminResult<CARemoved> {
        await beginEdit()
        let result = await removeCALocked(number)
        endEdit()
        if case .success = result { await recompute() }
        return result
    }

    private func removeCALocked(_ number: Int) async -> AdminResult<CARemoved> {
        guard case .ready = health, let config else { return .failure(notReady()) }
        switch CAPlanner.remove(ca: number, in: config) {
        case .success: break
        case .failure(let r):
            if case .noSuchCA = r { return .failure(AdminRefusal(404, "no-ca", r.description)) }
            return .failure(AdminRefusal(409, "in-use", r.description))
        }
        var next = config
        next.removeCA(number)
        // config.json first: it never names a CA whose key is gone.
        if let refusal = commit(next) { return .failure(refusal) }
        await discardCA(number)
        env.log.event("CA \(number) removed: its key and files are gone")
        casChanged()
        return .success(CARemoved(
            number: number,
            message: "CA \(number) is gone. Remove its profile from each device: Settings › General › VPN & Device Management."))
    }

    /// The CAs changed: an open setup's pages and window named the old ones, so it closes.
    func casChanged() {
        closeSetup()
    }
}
