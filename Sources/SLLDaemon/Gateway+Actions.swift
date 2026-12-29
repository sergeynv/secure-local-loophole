// What the admin page changes (docs/DESIGN.md 5, 7, 8): services and devices. Every change to config.json is
// validated whole, written atomically, and then applied by a recompute. Removing a device needs no Touch ID and never
// waits on anything: memory first, then the device's connections closed, then devices.json.

import Foundation
import SLLAdmin
import SLLCore
import SLLNet

extension Gateway {
    func notReady() -> AdminRefusal {
        switch health {
        case .refused(let why): return AdminRefusal(503, "not-ready", "nothing is open: \(why)")
        default: return AdminRefusal(503, "starting", "the daemon is still starting")
        }
    }

    /// Validates and writes `next`, and makes it the config in force. Whatever would open is scanned again, unless
    /// `rescan` is false: a change that can't change what listens where (a rule's new id) keeps what the scans found.
    func commit(_ next: Config, rescan: Bool = true) -> AdminRefusal? {
        let issues = next.validationIssues()
        guard issues.isEmpty else {
            return AdminRefusal(422, "invalid", "that would make config.json invalid", issues: issues.map(\.description))
        }
        do {
            try env.files.writeConfig(next)
        } catch {
            return AdminRefusal(500, "not-written", "config.json can't be written: \(error)")
        }
        config = next
        if rescan {
            scannedFree = []
            conflicts = [:]
        }
        return nil
    }

    // MARK: Services (docs/DESIGN.md 5)

    public func addService(_ service: Service) async -> AdminResult<Service> {
        await beginEdit()
        let result: AdminResult<Service> = {
            guard case .ready = health, var next = config else { return .failure(notReady()) }
            guard next.service(id: service.id) == nil else {
                return .failure(AdminRefusal(409, "exists", "there's a service \(service.id) already"))
            }
            next.services.append(service)
            if let refusal = commit(next) { return .failure(refusal) }
            env.log.event(
                "service \(service.id) added: port \(service.port), \(service.enabled ? "on" : "off")"
                    + (service.websocket ? ", WebSockets allowed" : ""))
            return .success(service)
        }()
        endEdit()
        if case .success = result { await recompute() }
        return result
    }

    public func changeService(id: String, _ change: ServiceChange) async -> AdminResult<Service> {
        await beginEdit()
        let result: AdminResult<Service> = {
            guard case .ready = health, var next = config else { return .failure(notReady()) }
            guard let i = next.services.firstIndex(where: { $0.id == id }) else {
                return .failure(AdminRefusal(404, "no-service", "there's no service \(id)"))
            }
            let old = next.services[i]
            if let v = change.name { next.services[i].name = v }
            if let v = change.port { next.services[i].port = v }
            if let v = change.enabled { next.services[i].enabled = v }
            if let v = change.websocket { next.services[i].websocket = v }
            let new = next.services[i]
            guard new != old else { return .success(new) }
            if let refusal = commit(next) { return .failure(refusal) }
            // Connections set up while WebSockets were allowed close with their listeners, and reopen without.
            if new.websocket != old.websocket {
                restart.formUnion(listenerStatus.open.filter { $0.service == .service(id) })
            }
            var what: [String] = []
            if new.name != old.name { what.append("named \(new.name)") }
            if new.port != old.port { what.append("port \(new.port)") }
            if new.enabled != old.enabled { what.append(new.enabled ? "on" : "off") }
            if new.websocket != old.websocket { what.append(new.websocket ? "WebSockets allowed" : "WebSockets refused") }
            env.log.event("service \(id) changed: " + what.joined(separator: ", "))
            return .success(new)
        }()
        endEdit()
        if case .success = result { await recompute() }
        return result
    }

    public func removeService(id: String) async -> AdminResult<Service> {
        await beginEdit()
        let result: AdminResult<Service> = {
            guard case .ready = health, var next = config else { return .failure(notReady()) }
            guard let i = next.services.firstIndex(where: { $0.id == id }) else {
                return .failure(AdminRefusal(404, "no-service", "there's no service \(id)"))
            }
            let removed = next.services.remove(at: i)
            if let refusal = commit(next) { return .failure(refusal) }
            engine.upstreams.forget(id)
            env.log.event("service \(id) removed")
            return .success(removed)
        }()
        endEdit()
        if case .success = result { await recompute() }
        return result
    }

    // MARK: Devices (docs/DESIGN.md 7)

    /// Removes a device at once: off the list in memory (its next handshake and request are refused), then every
    /// connection it has open closed, keep-alive, SSE and WebSockets included, then off devices.json: the disk's fsync
    /// never stands between the removal and its connections. Never waits on the actor, the keychain or a prompt. A
    /// write that fails is tried again every 30 s; the device stays refused, and a reload doesn't bring it back.
    public nonisolated func removeDevice(id: DeviceID) -> AdminResult<DeviceEntry> {
        guard let entry = devices.remove(id: id) else {
            return .failure(AdminRefusal(404, "no-device", "there's no device \(id)"))
        }
        let closed = engine.reauthorizeConnections()
        env.log.event(
            "device \(id) (\(entry.name)) removed, certificate \(entry.sha256.short): "
                + "\(closed) connection\(closed == 1 ? "" : "s") closed")
        do {
            try devices.save()
        } catch {
            env.log.warning(
                "devices.json can't be written (\(error)): device \(id) is removed in memory, and the file is "
                    + "written again every 30 s until it can be")
        }
        StateFiles.remove(env.files.paths.deviceCertificate(id))
        return .success(entry)
    }

    /// For the page only: the certificate keeps the name it was issued with.
    public nonisolated func renameDevice(id: DeviceID, to name: String) -> AdminResult<DeviceEntry> {
        let entry: DeviceEntry
        do {
            entry = try devices.rename(id: id, to: name)
        } catch DeviceListError.noSuchDevice {
            return .failure(AdminRefusal(404, "no-device", "there's no device \(id)"))
        } catch {
            return .failure(AdminRefusal(422, "bad-name", "\(error)"))
        }
        do {
            try devices.save()
        } catch {
            env.log.warning("devices.json can't be written (\(error)): tried again every 30 s")
        }
        env.log.event("device \(id) renamed \(entry.name)")
        return .success(entry)
    }

    // MARK: Reading

    /// Scans the listening sockets now, for the page's pop-up: a thread of its own, with a deadline.
    public nonisolated func sockets() async -> AdminResult<SocketTable> {
        do {
            let table = try await env.scanSockets()
            let now = env.now()
            socketsServed.withLockedValue { $0 = now }
            return .success(table)
        } catch {
            return .failure(AdminRefusal(503, "no-sockets", "the listening sockets can't be read: \(error)"))
        }
    }

    public nonisolated func logTail(_ n: Int) -> [String] { env.log.tail(n) }
}
