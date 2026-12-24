// The configuration profiles, as XML property lists. Adapted from smgw's SMGCerts/Profiles.swift.
//
//   a CA profile         one com.apple.security.root payload: one server CA, which may name several subnets
//   the identity profile one com.apple.security.pkcs12 payload with its Password, so Settings installs it unasked
//
// Both unsigned (Settings shows "Not Verified"). Identifiers are stable, so downloading one again replaces it.

import Crypto
import Foundation
import X509

public enum Profiles {
    public static let contentType = "application/x-apple-aspen-config"

    /// A server CA's profile. Its identifier is the CA's own, so a second CA's profile sits beside the first on the
    /// device instead of replacing it. Its description says what the CA can vouch for, and its fingerprint.
    public static func caProfile(
        ca: Certificate, id: String, ranges: [IPv4CIDR], identifierPrefix: String, label: String
    ) throws -> Data {
        let identifier = "\(identifierPrefix).ca.\(id)"
        let name = ca.commonName
        let list = ranges.map(\.description).joined(separator: ", ")
        let description = """
            Lets this device trust \(label) at the addresses \(list), and for no host name. \
            Before you turn on its trust, check that its SHA-256 matches the one on the Mac: \(try ca.groupedSHA256())
            """
        let fingerprint = SHA256.hash(data: try ca.derBytes()).map { String(format: "%02x", $0) }.joined()
        let payload: [String: Any] = [
            "PayloadType": "com.apple.security.root",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(identifier).root",
            "PayloadUUID": uuid5("\(identifier).root:\(fingerprint)"),
            "PayloadDisplayName": name,
            "PayloadContent": Data(try ca.derBytes()),
            "PayloadCertificateFileName": "ca-\(id).cer",
        ]
        return try serialize([
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": identifier,
            "PayloadUUID": uuid5("\(identifier):\(fingerprint)"),
            "PayloadDisplayName": name,
            "PayloadDescription": description,
            "PayloadOrganization": label,
            "PayloadRemovalDisallowed": false,
            "PayloadContent": [payload],
        ])
    }

    /// The device's identity profile: the PKCS#12 and its password.
    public static func identityProfile(
        pkcs12: Data, password: String, deviceName: String, identifierPrefix: String, label: String
    ) throws -> Data {
        let identifier = "\(identifierPrefix).device"
        let name = "\(label) device (\(deviceName))"
        let payload: [String: Any] = [
            "PayloadType": "com.apple.security.pkcs12",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(identifier).identity",
            "PayloadUUID": uuid5("\(identifier).identity"),
            "PayloadDisplayName": name,
            "PayloadContent": pkcs12,
            "Password": password,
            "PayloadCertificateFileName": "device.p12",
        ]
        return try serialize([
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": identifier,
            "PayloadUUID": uuid5(identifier),
            "PayloadDisplayName": name,
            "PayloadDescription": "This device's certificate for \(label).",
            "PayloadOrganization": label,
            "PayloadRemovalDisallowed": false,
            "PayloadContent": [payload],
        ])
    }

    static func serialize(_ plist: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    }

    /// RFC 9562 UUIDv5 (SHA-1, name-based) in the URL namespace, uppercase.
    static func uuid5(_ name: String) -> String {
        let namespace: [UInt8] = [0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8]
        var d = Array(Insecure.SHA1.hash(data: namespace + Array("urn:secure-local-loophole:\(name)".utf8)).prefix(16))
        d[6] = d[6] & 0x0f | 0x50
        d[8] = d[8] & 0x3f | 0x80
        return UUID(uuid: (d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15])).uuidString
    }
}
