// The daemon's view, as the admin page shows it (docs/DESIGN.md 8): built from memory, never the disk, with a
// generation that moves only when something in it changed, for the API's ETag. The JSON is step 8's.

import Foundation
import SLLAdmin
import SLLCerts
import SLLCore
import SLLNet
import X509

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
        s.deviceSigner = signer?.fingerprint
        // The generation moves only when something changed. A last-seen time isn't a change: while a device is in use,
        // every poll would fetch the whole state again. The state stays the last one, last-seen times included, until
        // something else changes, so one ETag always names one body.
        if let last = lastState, Self.ignoringLastSeen(last) == Self.ignoringLastSeen(s) {
            var same = last
            same.generation = generation
            return same
        }
        generation += 1
        s.generation = generation
        lastState = s
        return s
    }

    /// The state as the generation compares it: no generation, and no device's last-seen time.
    static func ignoringLastSeen(_ state: GatewayState) -> GatewayState {
        var s = state
        s.generation = 0
        s.devices = s.devices.map { d in
            var d = d
            d.lastSeen = nil
            return d
        }
        return s
    }

    /// A certificate held now, by kind and SHA-256: a loaded CA's, its server certificate, the device signer's, or an
    /// enrolled device's from devices/<id>.pem (named by the device list's own id, never by the request).
    public func certificate(_ id: CertificateID) async -> HeldCertificate? {
        let sha = id.sha256
        switch id.kind {
        case .ca:
            guard let c = cas.values.first(where: { $0.ca.fingerprint == sha }), let pem = try? c.ca.certificate.pem() else { return nil }
            return HeldCertificate(id: id, label: "CA \(c.ca.number)", pem: pem, filename: "sll-ca-\(c.ca.number).pem")
        case .server:
            for n in cas.keys.sorted() {
                guard let certificate = cas[n]?.identity?.certificate, (try? certificate.sha256()) == sha,
                    let pem = try? certificate.pem()
                else { continue }
                return HeldCertificate(id: id, label: "CA \(n)'s server certificate", pem: pem, filename: "sll-server-\(n).pem")
            }
            return nil
        case .signer:
            guard let signer, signer.fingerprint == sha, let pem = try? signer.certificate.pem() else { return nil }
            return HeldCertificate(id: id, label: "Device signing", pem: pem, filename: "sll-device-signing.pem")
        case .device:
            guard let entry = devices.list.devices.first(where: { $0.sha256 == sha }),
                let pem = try? env.files.readText(env.files.paths.deviceCertificate(entry.id)),
                let certificate = try? Certificate(pemEncoded: pem), (try? certificate.sha256()) == sha
            else { return nil }
            return HeldCertificate(id: id, label: entry.name, pem: pem, filename: "sll-device-\(entry.id).pem")
        }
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
