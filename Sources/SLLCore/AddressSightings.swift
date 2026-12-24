// cas/<n>/addresses.json (docs/DESIGN.md 3, 12): the Mac's addresses seen in a CA's ranges, each with when it was last
// seen. What the server certificate's reissue rules read: an address that goes away isn't a reason to reissue, and a
// reissue drops the addresses not seen for 24 hours. Kept on disk, so a restart doesn't reset them.

import Foundation

public struct AddressSightings: Codable, Equatable, Sendable {
    public static let currentFormat = "sll/addresses/1"

    public struct Sighting: Codable, Equatable, Sendable {
        public var address: IPv4Address
        public var lastSeen: Date

        enum CodingKeys: String, CodingKey {
            case address
            case lastSeen = "last_seen"
        }

        public init(address: IPv4Address, lastSeen: Date) {
            self.address = address
            self.lastSeen = lastSeen.wholeSeconds
        }
    }

    public var format: String
    /// By address, each once.
    public private(set) var addresses: [Sighting]

    enum CodingKeys: String, CodingKey {
        case format, addresses
    }

    public init(_ sightings: [Sighting] = []) {
        format = Self.currentFormat
        var latest: [IPv4Address: Date] = [:]
        for s in sightings { latest[s.address] = max(latest[s.address] ?? s.lastSeen, s.lastSeen) }
        addresses = latest.map { Sighting(address: $0.key, lastSeen: $0.value) }.sorted { $0.address < $1.address }
    }

    public func lastSeen(_ address: IPv4Address) -> Date? { addresses.first { $0.address == address }?.lastSeen }

    /// Notes `seen` as present at `date`. True if that changed anything.
    @discardableResult
    public mutating func note(_ seen: some Sequence<IPv4Address>, at date: Date) -> Bool {
        let t = date.wholeSeconds
        var changed = false
        for address in seen {
            if let i = addresses.firstIndex(where: { $0.address == address }) {
                if addresses[i].lastSeen < t {
                    addresses[i].lastSeen = t
                    changed = true
                }
            } else {
                addresses.append(Sighting(address: address, lastSeen: t))
                changed = true
            }
        }
        if changed { addresses.sort { $0.address < $1.address } }
        return changed
    }

    /// The addresses seen at `date` or after.
    public func seen(since date: Date) -> [IPv4Address] { addresses.filter { $0.lastSeen >= date.wholeSeconds }.map(\.address) }

    /// Forgets the addresses last seen before `date`.
    public mutating func forget(before date: Date) {
        addresses.removeAll { $0.lastSeen < date.wholeSeconds }
    }

    public func validationIssues() -> [ValidationIssue] {
        var issues: [ValidationIssue] = []
        if format != Self.currentFormat {
            issues.append(.init("format", "is \"\(format)\", this version reads \"\(Self.currentFormat)\" only"))
        }
        if Set(addresses.map(\.address)).count != addresses.count { issues.append(.init("addresses", "lists an address twice")) }
        if addresses.contains(where: { $0.address.isLoopback || $0.address.isLinkLocal }) {
            issues.append(.init("addresses", "lists a loopback or link-local address"))
        }
        return issues
    }

    public func validate() throws {
        let issues = validationIssues()
        if !issues.isEmpty { throw ValidationError(what: "addresses.json", issues: issues) }
    }
}
