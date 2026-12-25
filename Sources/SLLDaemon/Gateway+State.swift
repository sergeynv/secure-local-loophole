// The daemon's view, as the admin page shows it (docs/DESIGN.md 8): built from memory, never the disk, with a
// generation that moves only when something in it changed, for the API's ETag. The JSON is step 8's.

import Foundation
import SLLAdmin
import SLLCerts
import SLLCore
import SLLNet

extension Gateway: AdminGateway {
    public func state() async -> GatewayState {
        var s = GatewayState()
        s.health = health
        s.hostLabel = config?.hostLabel
        s.homePort = config?.homePort ?? Ports.home
        let rules = config ?? Config.fresh(hostLabel: "Mac")
        s.interfaces = observations.sorted { $0.bsdName < $1.bsdName }.map { o in
            InterfaceState(observation: o, trust: rules.trust(of: o), unusable: plan?.unusable[o.bsdName])
        }
        if let config {
            s.rules = config.rules
            s.cas = config.cas.map { record in
                let loaded = cas[record.number]
                let server = loaded?.identity.flatMap { id -> ServerCertificateState? in
                    guard let sha = try? id.certificate.sha256() else { return nil }
                    return ServerCertificateState(
                        fingerprint: sha, addresses: id.addresses ?? [], notAfter: id.certificate.notValidAfter)
                }
                let problem = record.retired ? nil : caProblems[record.number] ?? loaded?.issueProblem
                return CAState(
                    record: record, name: loaded?.ca.certificate.commonName, fingerprint: loaded?.ca.fingerprint,
                    rules: config.rules.filter { record.covers($0.subnet) }.map(\.id), server: server, problem: problem)
            }
            s.services = config.services.map { ServiceView(service: $0, state: plan?.state(of: .service($0.id)) ?? .off) }
            s.home = plan?.state(of: .home) ?? .waiting("the Mac isn't on a trusted network now")
        }
        var listeners: [ListenerState] = []
        for b in listenerStatus.open { listeners.append(ListenerState(binding: b, status: .open)) }
        for (b, why) in held { listeners.append(ListenerState(binding: b, status: .held(why))) }
        for (b, why) in listenerStatus.failed where !listenerStatus.open.contains(b) {
            listeners.append(ListenerState(binding: b, status: .failed(why)))
        }
        s.listeners = listeners.sorted {
            (SocketKey($0.binding), $0.binding.service.description) < (SocketKey($1.binding), $1.binding.service.description)
        }
        s.devices = devices.list.devices
        s.setup = setupStatus()
        s.notices = notices()
        // The generation moves only when something changed.
        var unchanged = lastState
        unchanged?.generation = 0
        if unchanged != s {
            generation += 1
            lastState = s
        }
        s.generation = generation
        lastState?.generation = 0
        return s
    }

    /// What the page says above everything else.
    func notices() -> [String] {
        var out: [String] = []
        if let config, config.rules.isEmpty { out.append("Trust a network to start: no network is trusted yet.") }
        if let config, !config.rules.isEmpty, config.services.isEmpty {
            out.append("Add a service to expose it: only the home page answers now.")
        }
        let (unsaved, problem) = devices.unsaved
        if unsaved, let problem { out.append(
                "devices.json can't be written (\(problem)): a removed device is refused now, but would be back after a "
                    + "restart; the write is tried again every 30 s.") }
        if let scanProblem { out.append("The listening sockets can't be read (\(scanProblem)): nothing new opens until they can.") }
        for n in caProblems.keys.sorted() { out.append("CA \(n) can't be used: \(caProblems[n]!)") }
        return out
    }
}
