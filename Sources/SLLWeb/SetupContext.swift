// What a setup needs from the Mac (docs/DESIGN.md 4, 6): its host label and LocalHostName, the home page's port, and
// the server CAs in use, each with its profile built once. Adapted from the `SetupContext` of smgw's
// SMGWeb/EnrollmentSetup.swift, whose one CA became a CA per trust step: the setup page names the CA covering the
// QR's address, and the enroll page, already https under that CA, offers the others.

import Foundation
import SLLCerts
import SLLCore

/// A server CA as the setup pages show and serve it.
public struct SetupCA: Sendable {
    /// `n` of "<host label>, SLL CA <n>": its download name, `sll-ca-<n>.mobileconfig`, and its path on the enroll page.
    public let number: Int
    /// Its common name, as Settings lists its profile and its trust switch.
    public let name: String
    /// The subnets it names.
    public let ranges: [IPv4CIDR]
    /// The SHA-256 the device compares with the Mac's window, once.
    public let fingerprint: SHA256Fingerprint
    /// Its profile (`Profiles.caProfile`). Public: it holds only the CA's certificate.
    public let profile: Data

    /// Whether one of its ranges holds `address`.
    public func covers(_ address: IPv4Address) -> Bool { ranges.contains { $0.contains(address) } }

    /// The ranges as the pages show them: `10.20.30.0/23, 10.20.40.0/23`.
    var rangesText: String { ranges.map(\.description).joined(separator: ", ") }
}

/// What a setup needs from the Mac. Built by the daemon when a setup starts, from the CAs in use then; a setup keeps
/// its own, so a CA change closes it (`SetupCloseReason.casChanged`) rather than changing it under the device.
public struct SetupContext: Sendable {
    /// The Mac's name on the pages: "Example MacBook Pro".
    public let hostLabel: String
    /// The Mac's LocalHostName, for the profiles' identifiers: "Example-MacBook-Pro".
    public let hostID: String
    /// The home page's port: the enroll page's "Open home" link.
    public let homePort: Int
    /// The active CAs, by number. At most one covers any address.
    public let cas: [SetupCA]

    /// Builds each CA's profile with `Profiles.caProfile(ca:hostID:)`. Throws for a bad host id, a retired CA, or two
    /// CAs that cover the same addresses (`CASet`'s checks: the config's validation should have stopped both).
    public init(hostLabel: String, hostID: String, homePort: Int = Ports.home, cas: [ServerCA]) throws {
        let set = try CASet(cas)
        self.hostLabel = hostLabel
        self.hostID = hostID
        self.homePort = homePort
        self.cas = try set.cas.map { ca in
            SetupCA(
                number: ca.number, name: ca.certificate.commonName, ranges: ca.ranges, fingerprint: ca.fingerprint,
                profile: try Profiles.caProfile(ca: ca, hostID: hostID))
        }
    }

    /// The CA whose ranges hold `address`, if any: the one the setup page names for a QR on that address.
    public func covering(_ address: IPv4Address) -> SetupCA? { cas.first { $0.covers(address) } }

    /// The CA numbered `number`, if it's in use.
    public func ca(number: Int) -> SetupCA? { cas.first { $0.number == number } }

    /// The identity profile's name, as Settings lists it: the device certificate's own name. Before the device is
    /// named, "…" holds its place (kept out of the cleaning, which would drop it).
    func identityProfileName(deviceName: String?) -> String {
        guard let deviceName else { return "\(Templates.clean(hostLabel)), SLL device (…)" }
        return Templates.deviceCommonName(hostLabel: hostLabel, deviceName: deviceName)
    }
}
