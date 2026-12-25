// The device list in memory (docs/DESIGN.md 3, 7): what the engine asks at every handshake and before every request,
// under a lock, never the disk. Changes go to memory first, then to devices.json, written in order: a later change's
// write always ends up on disk after an earlier one's. Removal never waits on anything: no Touch ID, no prompt, no
// queue, no actor. Memory is what's in force: reading devices.json again never undoes a change it doesn't have yet.
//
// SLLProxy's `DeviceAuthorizer` is implemented here over SLLCore's `DeviceList.lookup`: `.allowed` is `.authorized`,
// `.expired` is `.expired`, `.unknown` is `.unknown`.

import Foundation
import NIOConcurrencyHelpers
import SLLCore
import SLLProxy
import SLLWeb

public final class DeviceStore: Sendable {
    private struct State {
        var list = DeviceList()
        /// Bumped by every change, a last-seen time included; the file holds the writer's `written`.
        var version: UInt64 = 0
        /// The version of the last change that isn't a last-seen time.
        var changed: UInt64 = 0
        /// Changes since the last good write, or a failed write of one to retry: written within 30 s. A last-seen time
        /// alone isn't one: it waits for the minute's save, so devices.json is written at most once a minute for it.
        var unsaved = false
        var problem: String?
    }

    private let state = NIOLockedValueBox(State())
    /// Held by the one write in progress, which writes the newest list there is then.
    private let writer = NIOLockedValueBox<UInt64>(0)
    let files: StateStore

    init(files: StateStore) { self.files = files }

    // MARK: Reading, from any thread

    public var list: DeviceList { state.withLockedValue { $0.list } }

    public func lookup(_ fingerprint: SHA256Fingerprint, at date: Date) -> DeviceList.Lookup {
        state.withLockedValue { $0.list.lookup(fingerprint, at: date) }
    }

    public func device(id: DeviceID) -> DeviceEntry? { state.withLockedValue { $0.list.device(id: id) } }

    /// Changes not on disk yet, last-seen times aside, and why, if a write failed.
    var unsaved: (Bool, String?) { state.withLockedValue { ($0.unsaved, $0.problem) } }

    // MARK: Changing

    /// Counts the changes that aren't last-seen times: read it before reading devices.json, for `replace`.
    var changes: UInt64 { state.withLockedValue { $0.changed } }

    /// The list as read from devices.json (at start, on SIGHUP), with nothing to write; or nothing, if memory has moved
    /// on: a change not written yet (a removal whose write failed), or one made since `readAt` (a removal while the file
    /// was read), stays in force, so a reload never brings back a removed device. Returns whether it replaced.
    @discardableResult
    func replace(with list: DeviceList, readAt: UInt64? = nil) -> Bool {
        let version = state.withLockedValue { s -> UInt64? in
            if s.unsaved { return nil }
            if let readAt, s.changed != readAt { return nil }
            s.list = list
            s.version += 1
            s.changed = s.version
            return s.version
        }
        guard let version else { return false }
        writer.withLockedValue { $0 = max($0, version) }
        return true
    }

    /// Adds an enrolled device to memory. Throws if the list refuses it (its id or certificate is listed already).
    func add(_ entry: DeviceEntry) throws {
        try state.withLockedValue { s in
            try s.list.add(entry)
            s.version += 1
            s.changed = s.version
            s.unsaved = true
        }
    }

    /// Takes a device off the list in memory: from now on it's unknown, at every handshake and request.
    func remove(id: DeviceID) -> DeviceEntry? {
        state.withLockedValue { s in
            guard let entry = s.list.remove(id: id) else { return nil }
            s.version += 1
            s.changed = s.version
            s.unsaved = true
            return entry
        }
    }

    func rename(id: DeviceID, to name: String) throws -> DeviceEntry {
        try state.withLockedValue { s in
            try s.list.rename(id: id, to: name)
            s.version += 1
            s.changed = s.version
            s.unsaved = true
            return s.list.device(id: id)!
        }
    }

    /// A request from this device: its last-seen time, written with the next save, the minute's at the latest. Not an
    /// unsaved change: the 30 s retry doesn't write for it.
    func noteSeen(id: DeviceID, at date: Date) {
        state.withLockedValue { s in
            if s.list.noteSeen(id: id, at: date) { s.version += 1 }
        }
    }

    /// Writes the newest list to devices.json, unless a write of it or of a newer one has been done. Throws what the
    /// write threw; the change stays unsaved, for the next try.
    func save() throws {
        try writer.withLockedValue { written in
            let (list, version) = state.withLockedValue { ($0.list, $0.version) }
            guard version > written else { return }
            do {
                try files.writeDevices(list)
            } catch {
                state.withLockedValue { $0.problem = "\(error)" }
                throw error
            }
            written = version
            state.withLockedValue { s in
                if s.changed <= version { s.unsaved = false }
                s.problem = nil
            }
        }
    }
}

/// The engine's view of the device list.
public struct DeviceListAuthorizer: DeviceAuthorizer {
    public let devices: DeviceStore

    public init(devices: DeviceStore) { self.devices = devices }

    public func authorization(forCertificateSHA256 fingerprint: CertificateFingerprint, at date: Date) -> DeviceAuthorization {
        guard let sha = try? SHA256Fingerprint(bytes: fingerprint.bytes) else { return .unknown }
        switch devices.lookup(sha, at: date) {
        case .allowed(let e): return .authorized(DeviceIdentity(id: e.id.rawValue, name: e.name))
        case .expired(let e): return .expired(DeviceIdentity(id: e.id.rawValue, name: e.name))
        case .unknown: return .unknown
        }
    }
}

/// The home page's view of the device list: the signed-in device's name, model and expiry.
extension DeviceStore: HomeDevices {
    public func homeDevice(id: String) -> HomeDevice? {
        guard let id = try? DeviceID(id), let e = device(id: id) else { return nil }
        return HomeDevice(name: e.name, model: e.model, notAfter: e.notAfter)
    }
}
