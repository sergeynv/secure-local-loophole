// The configuration profiles (docs/DESIGN.md 3, 6), as XML property lists. Both unsigned, so Settings shows "Not
// Verified"; identifiers and UUIDs are stable, so downloading one again replaces it. Adapted from smgw's
// SMGCerts/Profiles.swift, with each CA's own identifier (the spikes' B6: two CA profiles side by side).
//
//   a CA profile         one com.apple.security.root payload: one server CA, which may name several subnets;
//                        served over plain HTTP during a setup, and over HTTPS from the enroll and home pages
//   the identity profile one com.apple.security.pkcs12 payload with its Password, so Settings installs it unasked;
//                        served once, over HTTPS

import Crypto
import Foundation
import SLLCore

public enum ProfileError: Error, Equatable, CustomStringConvertible {
    case badHostID(String)

    public var description: String {
        switch self {
        case .badHostID(let s): return "\"\(s)\" isn't a host id: letters, digits and - only, as LocalHostName is"
        }
    }
}

/// The identity profile. It holds the device's key and the password that opens it, so it's a secret: served once,
/// kept only in memory, and redacted in descriptions.
public struct IdentityProfile: Sendable, CustomStringConvertible {
    public let data: Data
    public let identifier: String

    public var description: String { "IdentityProfile(\(identifier), \(data.count) bytes, redacted)" }
}

public enum Profiles {
    /// The content type both profiles are served with.
    public static let contentType = "application/x-apple-aspen-config"
    static let identifierPrefix = "local.secure-local-loophole"

    /// A server CA's profile. Its identifier is the CA's own, so a second CA's profile sits beside the first on the
    /// device instead of replacing it. Its description says what the CA can vouch for, and its fingerprint to compare.
    ///
    /// - Parameter hostID: the Mac's LocalHostName, e.g. `Example-MacBook-Pro`; lowercased in identifiers.
    public static func caProfile(ca: ServerCA, hostID: String) throws -> Data {
        let host = try identifierHost(hostID)
        let identifier = "\(identifierPrefix).\(host).ca.\(ca.number)"
        let name = ca.certificate.commonName
        let ranges = ca.ranges.map(\.description).joined(separator: ", ")
        let description = """
            Lets this device trust Secure Localhost Loophole on \(ca.hostLabel) at the addresses \(ranges), and for no \
            host name. Before you turn on its trust, check that its SHA-256 matches the one on the Mac: \(ca.fingerprint.grouped)
            """
        let root: [String: Any] = [
            "PayloadType": "com.apple.security.root",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(identifier).root",
            "PayloadUUID": uuid5("\(identifier).root:\(ca.fingerprint.hex)"),
            "PayloadDisplayName": name,
            "PayloadContent": Data(ca.der),
            "PayloadCertificateFileName": "\(host)-ca-\(ca.number).cer",
        ]
        return try serialize([
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": identifier,
            // Stable while the CA is: a replaced CA's profile gets another UUID.
            "PayloadUUID": uuid5("\(identifier):\(ca.fingerprint.hex)"),
            "PayloadDisplayName": name,
            "PayloadDescription": description,
            "PayloadOrganization": Templates.organization,
            "PayloadRemovalDisallowed": false,
            "PayloadContent": [root],
        ])
    }

    /// The device's identity profile: one `com.apple.security.pkcs12` payload with its `Password`, so Settings
    /// installs it without asking.
    public static func identityProfile(
        hostLabel: String, hostID: String, deviceID: DeviceID, deviceName: String, pkcs12: Data, password: PKCS12Password
    ) throws -> IdentityProfile {
        let host = try identifierHost(hostID)
        let identifier = "\(identifierPrefix).\(host).device.\(deviceID.rawValue)"
        let name = Templates.deviceCommonName(hostLabel: hostLabel, deviceName: deviceName)
        let identity: [String: Any] = [
            "PayloadType": "com.apple.security.pkcs12",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(identifier).identity",
            "PayloadUUID": uuid5("\(identifier).identity"),
            "PayloadDisplayName": name,
            "PayloadContent": pkcs12,
            "Password": password.text,
            "PayloadCertificateFileName": "device.p12",
        ]
        let data = try serialize([
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": identifier,
            "PayloadUUID": uuid5(identifier),
            "PayloadDisplayName": name,
            "PayloadDescription": "This device's certificate for Secure Localhost Loophole on \(Templates.clean(hostLabel)).",
            "PayloadOrganization": Templates.organization,
            "PayloadRemovalDisallowed": false,
            "PayloadContent": [identity],
        ])
        return IdentityProfile(data: data, identifier: identifier)
    }

    static func identifierHost(_ hostID: String) throws -> String {
        let u = hostID.utf8
        guard (1...63).contains(u.count),
            u.allSatisfy({ (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d })
        else { throw ProfileError.badHostID(hostID) }
        return hostID.lowercased()
    }

    static func serialize(_ plist: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    }

    /// RFC 9562 UUIDv5 (SHA-1, name-based) of `name` in the URL namespace, uppercase as profiles usually carry them.
    static func uuid5(_ name: String) -> String {
        // The URL namespace, 6ba7b811-9dad-11d1-80b4-00c04fd430c8.
        let namespace: [UInt8] = [0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8]
        var d = Array(Insecure.SHA1.hash(data: namespace + Array("urn:secure-local-loophole:\(name)".utf8)).prefix(16))
        d[6] = d[6] & 0x0f | 0x50
        d[8] = d[8] & 0x3f | 0x80
        return UUID(uuid: (d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15])).uuidString
    }
}
