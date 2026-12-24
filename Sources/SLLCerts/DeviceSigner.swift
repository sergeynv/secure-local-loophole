// The device-signing key's issuer (docs/DESIGN.md 3): it signs device certificates and nothing else. Devices never
// trust it; every CertificateRequest names it, and it's the only trust root of the handshake's check. Its locks keep
// it useless for servers even if someone trusts it by mistake: EKU clientAuth only, and name constraints that permit
// only `sll.invalid` and exclude every IP address. Adapted from smgw's SMGCerts/CertificateAuthority.swift and
// DeviceIdentity.swift: the client half of its one CA.

import Crypto
import Foundation
import SLLCore
import SwiftASN1
import X509

public struct DeviceSigner: Sendable {
    public let certificate: Certificate
    public let der: [UInt8]
    public let fingerprint: SHA256Fingerprint
    public let hostLabel: String
    let key: any SigningKey

    var issuer: Templates.Issuer { .init(certificate: certificate, privateKey: key.certificateKey) }

    /// A new issuer: "<host label>, SLL device signing", 10 years, with its locks.
    public static func create(hostLabel: String, key: some SigningKey, now: Date = Date()) throws -> DeviceSigner {
        let certificate = try Templates.deviceSigning(hostLabel: hostLabel, key: key.certificateKey, now: now)
        return try DeviceSigner(certificate: certificate, key: key, now: now)
    }

    /// The stored issuer (`device-signing/issuer.pem`) with its key, checked to be exactly what `create` makes: the
    /// key's own self-signed CA, path length 0, both locks, its name, and still valid.
    public init(certificatePEM: String, key: some SigningKey, now: Date = Date()) throws {
        let certificate: Certificate
        do {
            certificate = try Certificate(pemEncoded: certificatePEM)
        } catch {
            throw CAError.unreadable("not a PEM certificate")
        }
        try self.init(certificate: certificate, key: key, now: now)
    }

    init(certificate cert: Certificate, key: some SigningKey, now: Date) throws {
        try ServerCA.checkSelfSignedCA(cert, key: key)
        let ext = cert.extensions
        guard let eku = try? ext.extendedKeyUsage, Array(eku) == [.clientAuth] else {
            throw CAError.notOurs("its EKU isn't clientAuth alone")
        }
        guard let nc = try? ext.nameConstraints, ext[oid: .X509ExtensionID.nameConstraints]?.critical == true,
            Array(nc.permittedDNSDomains) == [Templates.permittedDNSDomain], nc.excludedDNSDomains.isEmpty,
            Array(nc.permittedEmailAddresses) == [Templates.permittedDNSDomain],
            Array(nc.permittedURIDomains) == [Templates.permittedDNSDomain],
            nc.permittedIPRanges.isEmpty, Array(nc.excludedIPRanges) == [Templates.allIPv4, Templates.allIPv6]
        else { throw CAError.notOurs("its name constraints aren't the locks") }
        let suffix = ", SLL device signing"
        guard let cn = cert.subject.commonNames.first, cert.subject.commonNames.count == 1, cn.hasSuffix(suffix),
            cn.count > suffix.count
        else { throw CAError.notOurs("its name isn't \"<host label>\(suffix)\"") }
        guard now < cert.notValidAfter else { throw CAError.expired }
        self.certificate = cert
        self.der = try cert.derBytes()
        self.fingerprint = SHA256Fingerprint(of: der)
        self.hostLabel = String(cn.dropLast(suffix.count))
        self.key = key
    }

    /// A device's certificate: "<host label>, SLL device (<name>)", EKU clientAuth, no SANs, 825 days.
    public func issueDevice(name: String, publicKey: Certificate.PublicKey, now: Date = Date()) throws -> Certificate {
        try Templates.deviceLeaf(hostLabel: hostLabel, deviceName: name, publicKey: publicKey, issuer: issuer, now: now)
    }

    /// What redeeming an enrollment code makes (docs/DESIGN.md 6): a fresh key in memory, its certificate, a PKCS#12
    /// with a random password (key and certificate only, never an issuer), and the identity profile around them. The
    /// key is gone once this returns; only the profile, served once, still holds it.
    ///
    /// - Parameters:
    ///   - name: typed on the device; cleaned to `[A-Za-z0-9 ._-]`, at most 40 characters.
    ///   - hostID: the Mac's LocalHostName, for the profile's identifier.
    public func issueDeviceIdentity(
        name: String, hostID: String, deviceID: DeviceID = .random(), now: Date = Date()
    ) throws -> IssuedDeviceIdentity {
        let clean = CertificateName.sanitize(name)
        guard !clean.isEmpty else { throw Templates.Failure.emptyName }
        let key = PKCS12Builder.deviceKey()
        let certificate = try issueDevice(name: clean, publicKey: .init(key.publicKey), now: now)
        let password = PKCS12Password.random()
        let pkcs12 = try PKCS12Builder.export(
            key: key, certificate: certificate, friendlyName: certificate.commonName, password: password)
        let profile = try Profiles.identityProfile(
            hostLabel: hostLabel, hostID: hostID, deviceID: deviceID, deviceName: clean, pkcs12: pkcs12, password: password)
        return IssuedDeviceIdentity(
            deviceID: deviceID, name: clean, certificate: certificate, fingerprint: try certificate.sha256(), profile: profile)
    }
}

/// A device's new identity: its certificate, and the profile that carries its key.
public struct IssuedDeviceIdentity: Sendable, CustomStringConvertible {
    public let deviceID: DeviceID
    public let name: String
    public let certificate: Certificate
    public let fingerprint: SHA256Fingerprint
    /// A secret: keep it in memory, serve it once.
    public let profile: IdentityProfile

    /// Its entry for the device list.
    public func entry(model: String, enrolled: Date) -> DeviceEntry {
        DeviceEntry(
            id: deviceID, name: name, model: model, sha256: fingerprint, serial: certificate.serialHex, enrolled: enrolled,
            notAfter: certificate.notValidAfter)
    }

    public var description: String { "IssuedDeviceIdentity(\(deviceID), \(fingerprint.short), profile redacted)" }
}
