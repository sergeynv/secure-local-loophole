// Each CA's one server certificate (docs/DESIGN.md 3): its SANs the Mac's addresses in that CA's ranges, IP only, EKU
// serverAuth, 397 days, a fresh software key at each issuance. Every listener on an address in the CA's ranges presents
// it. When to reissue, each CA on its own:
//
//   a trusted address in the CA's ranges the certificate doesn't name     yes, before its listeners open
//   an address goes away (Ethernet unplugged)                             no
//   reissuing anyway                                                      drop addresses not seen for 24 hours
//   300 of its 397 days, expiry, another issuer, a SAN outside the ranges yes
//
// The last-seen times are the CA's addresses.json (SLLCore's AddressSightings), so a restart doesn't reset them.
// Devices never notice: the CA they trust is the same. Adapted from smgw's SMGCerts/CertificateAuthority.swift, whose
// leaves named one address each.

import Crypto
import Foundation
import SLLCore
import X509

/// A server certificate and its key. The key goes on disk (0600) for NIOSSL; it's a secret, so the description is
/// redacted.
public struct ServerIdentity: Sendable, CustomStringConvertible {
    public let certificate: Certificate
    public let privateKey: P256.Signing.PrivateKey

    public init(certificate: Certificate, privateKey: P256.Signing.PrivateKey) {
        self.certificate = certificate
        self.privateKey = privateKey
    }

    /// The certificate and key as they're stored (`cas/<n>/server.pem`, `server.key.pem`). Throws if the key isn't
    /// the certificate's.
    public init(certificatePEM: String, keyPEM: String) throws {
        let certificate = try Certificate(pemEncoded: certificatePEM)
        let key = try P256.Signing.PrivateKey(pemRepresentation: keyPEM)
        guard certificate.publicKey == Certificate.PublicKey(key.publicKey) else { throw CAError.keyMismatch }
        self.init(certificate: certificate, privateKey: key)
    }

    /// The addresses it names; nil if it names anything else too.
    public var addresses: [IPv4Address]? { Templates.ipv4Names(of: certificate) }

    /// PKCS#8 PEM. Write it with mode 0600, never log it.
    public var privateKeyPEM: String { privateKey.pemRepresentation }

    public var description: String { "ServerIdentity(\((try? certificate.sha256().short) ?? "?"), key redacted)" }
}

public enum ReissueReason: Equatable, Sendable, CustomStringConvertible {
    /// There's no certificate yet.
    case none
    case newAddresses([IPv4Address])
    case aged
    case expired
    case notYetValid
    case otherIssuer
    /// It names something outside the CA's ranges, or that isn't an IPv4 address.
    case outsideRanges

    public var description: String {
        switch self {
        case .none: return "there's none yet"
        case .newAddresses(let a): return "it doesn't name \(a.map(\.description).joined(separator: ", "))"
        case .aged: return "it's 300 days old"
        case .expired: return "it has expired"
        case .notYetValid: return "it isn't valid yet"
        case .otherIssuer: return "it isn't this CA's"
        case .outsideRanges: return "it names something outside the CA's ranges"
        }
    }
}

/// A certificate to issue: the addresses it names, and why.
public struct ServerCertificatePlan: Sendable, Equatable {
    public let addresses: [IPv4Address]
    public let reasons: [ReissueReason]
}

/// What one look at a CA's server certificate decided.
public struct ServerCertificateUpdate: Sendable {
    /// The certificate its listeners present now: the same one, a new one, or none while no address is present.
    public let identity: ServerIdentity?
    /// Why it was issued; empty when it wasn't.
    public let reasons: [ReissueReason]
    public var issued: Bool { !reasons.isEmpty && identity != nil }
}

public enum ServerCertificates {
    /// Renew once this old: 300 days of its 397.
    public static let renewalAge: TimeInterval = 300 * 86400
    /// A reissue keeps the addresses seen this recently, so a short unplug costs nothing.
    public static let keepSeen: TimeInterval = 24 * 3600

    /// Why `current` must be reissued for `ca`, with `present` the Mac's trusted addresses now; `[]` if it's still
    /// good. An address that went away is no reason.
    public static func reissueReasons(current: Certificate?, ca: ServerCA, present: [IPv4Address], now: Date) -> [ReissueReason] {
        guard let current else { return [.none] }
        if current.issuer != ca.certificate.subject || !ca.certificate.publicKey.isValidSignature(current.signature, for: current) {
            return [.otherIssuer]
        }
        var reasons: [ReissueReason] = []
        if now < current.notValidBefore { reasons.append(.notYetValid) }
        if now.timeIntervalSince(current.notValidBefore) >= renewalAge { reasons.append(.aged) }
        if now >= current.notValidAfter { reasons.append(.expired) }
        guard let named = Templates.ipv4Names(of: current), !named.isEmpty, named.allSatisfy(ca.covers) else {
            return reasons + [.outsideRanges]
        }
        let missing = Set(present.filter(ca.covers)).subtracting(named).sorted()
        if !missing.isEmpty { reasons.append(.newAddresses(missing)) }
        return reasons
    }

    /// The addresses a new certificate names: those present now, and those seen in the last 24 hours, in the CA's
    /// ranges.
    public static func addresses(present: [IPv4Address], sightings: AddressSightings, ca: ServerCA, now: Date) -> [IPv4Address] {
        let recent = sightings.seen(since: now.addingTimeInterval(-keepSeen))
        return Array(Set(present + recent).filter(ca.covers)).sorted()
    }

    /// A new certificate for `addresses`, with a fresh key.
    public static func issue(ca: ServerCA, addresses: [IPv4Address], now: Date = Date()) throws -> ServerIdentity {
        let key = P256.Signing.PrivateKey()
        let certificate = try Templates.serverLeaf(
            hostLabel: ca.hostLabel, publicKey: .init(key.publicKey), ipv4: addresses, issuer: ca.issuer, now: now)
        return ServerIdentity(certificate: certificate, privateKey: key)
    }

    /// One look, before `ca`'s listeners open and on every network change: notes the addresses present in its ranges,
    /// reissues if a rule above says so, and forgets addresses not seen for 24 hours once a reissue has dropped them.
    /// The caller writes `sightings` and any new identity to disk.
    public static func update(
        current: ServerIdentity?, ca: ServerCA, present: [IPv4Address], sightings: inout AddressSightings, now: Date = Date()
    ) throws -> ServerCertificateUpdate {
        guard let plan = plan(current: current, ca: ca, present: present, sightings: &sightings, now: now) else {
            return ServerCertificateUpdate(identity: current, reasons: [])
        }
        let identity = try issue(ca: ca, addresses: plan.addresses, now: now)
        issued(sightings: &sightings, now: now)
        return ServerCertificateUpdate(identity: identity, reasons: plan.reasons)
    }

    /// `update`'s look without the signature, for a caller that signs elsewhere (the daemon: on a thread of its own,
    /// with a deadline): notes the addresses present in `ca`'s ranges, and says what to issue, if anything. Once the
    /// plan's certificate is issued, call `issued(sightings:now:)`.
    public static func plan(
        current: ServerIdentity?, ca: ServerCA, present: [IPv4Address], sightings: inout AddressSightings, now: Date = Date()
    ) -> ServerCertificatePlan? {
        let here = present.filter(ca.covers)
        sightings.note(here, at: now)
        let reasons = reissueReasons(current: current?.certificate, ca: ca, present: here, now: now)
        guard !reasons.isEmpty else { return nil }
        let names = addresses(present: here, sightings: sightings, ca: ca, now: now)
        // No address of the CA's is present, so none of its listeners is open: the next look, once one is, issues.
        guard !here.isEmpty, !names.isEmpty else { return nil }
        return ServerCertificatePlan(addresses: names, reasons: reasons)
    }

    /// After a plan's certificate is issued: the addresses it dropped, not seen for 24 hours, are forgotten.
    public static func issued(sightings: inout AddressSightings, now: Date) {
        sightings.forget(before: now.addingTimeInterval(-keepSeen))
    }
}
