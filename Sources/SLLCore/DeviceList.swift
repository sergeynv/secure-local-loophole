// devices.json (docs/DESIGN.md 3, 7, 12): the enrolled devices' certificates by SHA-256, and what the page shows of
// them. The list decides who gets in, checked at the handshake and before every request: a valid signature alone isn't
// enough. Unsigned: what it defends against is the network, not the user's own processes (docs/DESIGN.md 1).
// Adapted from smgw's SMGCore/DeviceRegistry.swift, without grants, signed records or a `revoked` list: removing a
// device takes it off the list.

import Foundation

/// One enrolled device.
public struct DeviceEntry: Codable, Equatable, Sendable {
    public var id: DeviceID
    /// Typed on the device at enrollment, cleaned as a certificate name; in its certificate's CN. Renaming changes the
    /// page only.
    public var name: String
    /// "iPad" or "iPhone", from the enroll page.
    public var model: String
    /// SHA-256 of the device certificate's DER.
    public var sha256: SHA256Fingerprint
    /// The certificate's serial, lowercase hex.
    public var serial: String
    public var enrolled: Date
    /// The certificate's notAfter: the device is refused from then on.
    public var notAfter: Date
    /// Its last request, for the page; written at most once a minute.
    public var lastSeen: Date?

    enum CodingKeys: String, CodingKey {
        case id, name, model, sha256, serial, enrolled
        case notAfter = "not_after"
        case lastSeen = "last_seen"
    }

    public init(
        id: DeviceID, name: String, model: String, sha256: SHA256Fingerprint, serial: String, enrolled: Date,
        notAfter: Date, lastSeen: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.model = model
        self.sha256 = sha256
        self.serial = serial
        self.enrolled = enrolled.wholeSeconds
        self.notAfter = notAfter.wholeSeconds
        self.lastSeen = lastSeen?.wholeSeconds
    }

    /// Whether this device may come in at `date`: its certificate hasn't expired.
    public func isAllowed(at date: Date) -> Bool { date < notAfter }
}

public struct DeviceList: Codable, Equatable, Sendable {
    public static let currentFormat = "sll/devices/1"

    public var format: String
    public private(set) var devices: [DeviceEntry]

    enum CodingKeys: String, CodingKey {
        case format, devices
    }

    public init(devices: [DeviceEntry] = []) {
        format = Self.currentFormat
        self.devices = devices
    }

    /// What the list says about a client certificate.
    public enum Lookup: Equatable, Sendable {
        /// Enrolled, and its certificate valid at that date.
        case allowed(DeviceEntry)
        /// Enrolled, but its certificate has expired: refused, with a page that says so.
        case expired(DeviceEntry)
        /// Not on the list.
        case unknown
    }

    /// The device a certificate's SHA-256 belongs to, and whether it may come in at `date`. A handful of entries: a
    /// scan is as fast as an index, and needs no keeping in step.
    public func lookup(_ fingerprint: SHA256Fingerprint, at date: Date) -> Lookup {
        guard let entry = devices.first(where: { $0.sha256 == fingerprint }) else { return .unknown }
        return entry.isAllowed(at: date) ? .allowed(entry) : .expired(entry)
    }

    public func device(id: DeviceID) -> DeviceEntry? { devices.first { $0.id == id } }

    /// Adds an enrolled device. Refuses one whose id or certificate is already listed, or that isn't valid.
    public mutating func add(_ entry: DeviceEntry) throws {
        var next = self
        next.devices.append(entry)
        try next.validate()
        self = next
    }

    /// Takes a device off the list: from now on it's unknown. Returns it, or nil if it wasn't there.
    @discardableResult
    public mutating func remove(id: DeviceID) -> DeviceEntry? {
        guard let i = devices.firstIndex(where: { $0.id == id }) else { return nil }
        return devices.remove(at: i)
    }

    /// Renames a device, for the page only. Cleaned as certificate names are, so the list and Safari's sheet read
    /// alike; a name that cleans to nothing is refused.
    public mutating func rename(id: DeviceID, to name: String) throws {
        let clean = CertificateName.sanitize(name)
        guard !clean.isEmpty else { throw DeviceListError.emptyName }
        guard let i = devices.firstIndex(where: { $0.id == id }) else { throw DeviceListError.noSuchDevice(id) }
        devices[i].name = clean
    }

    /// Notes a device's request at `date`. True if that changed its last-seen time.
    @discardableResult
    public mutating func noteSeen(id: DeviceID, at date: Date) -> Bool {
        guard let i = devices.firstIndex(where: { $0.id == id }) else { return false }
        let t = date.wholeSeconds
        guard devices[i].lastSeen.map({ $0 < t }) ?? true else { return false }
        devices[i].lastSeen = t
        return true
    }

    public func validationIssues() -> [ValidationIssue] {
        var issues: [ValidationIssue] = []
        if format != Self.currentFormat {
            issues.append(.init("format", "is \"\(format)\", this version reads \"\(Self.currentFormat)\" only"))
        }
        var ids = Set<DeviceID>()
        var fingerprints = Set<SHA256Fingerprint>()
        for d in devices {
            let p = "devices[\(d.id)]"
            if !ids.insert(d.id).inserted { issues.append(.init("\(p).id", "is used twice")) }
            if !fingerprints.insert(d.sha256).inserted { issues.append(.init("\(p).sha256", "is another device's")) }
            if !CertificateName.isSanitized(d.name) {
                issues.append(.init("\(p).name", "must be 1 to 40 of A-Z a-z 0-9 space . _ -, with no leading or trailing space"))
            }
            if !(1...32).contains(d.model.count) || d.model.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) {
                issues.append(.init("\(p).model", "must be 1 to 32 characters, with no control characters"))
            }
            let hex = d.serial.utf8
            if hex.isEmpty || hex.count > 40 || hex.count % 2 != 0
                || !hex.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
            {
                issues.append(.init("\(p).serial", "must be 1 to 20 bytes in lowercase hex"))
            }
            if !(d.notAfter > d.enrolled) { issues.append(.init("\(p).not_after", "must be after enrolled")) }
        }
        return issues
    }

    public func validate() throws {
        let issues = validationIssues()
        if !issues.isEmpty { throw ValidationError(what: "devices.json", issues: issues) }
    }
}

public enum DeviceListError: Error, Equatable, CustomStringConvertible {
    case noSuchDevice(DeviceID)
    case emptyName

    public var description: String {
        switch self {
        case .noSuchDevice(let id): return "no device \(id) is enrolled"
        case .emptyName: return "a device's name needs a letter or a digit"
        }
    }
}

extension Date {
    /// The date without its fraction of a second: what a file keeps, so one read back is equal.
    public var wholeSeconds: Date { Date(timeIntervalSince1970: timeIntervalSince1970.rounded(.down)) }
}
