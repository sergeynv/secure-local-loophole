// The client-certificate check (docs/DESIGN.md 3, 10). Adapted from smgw's SMGProxy/ClientCertificatePolicy.swift:
// the one issuer is the device signer, which signs device certificates and nothing else, and no other checker can
// stand in for this one.
//
// NIOSSL's custom verification callback replaces all of BoringSSL's own checks, so everything a client certificate
// must satisfy is checked here: issued and signed by the device signer, a leaf, within its validity, EKU clientAuth,
// no SANs, no unknown critical extension. Then, where the listener asks for it, the device list (`DeviceAuthorizer`).
// A clientAuth leaf from a server CA fails the first check: the server CAs vouch for the Mac's addresses, never for a
// device.
//
// The same check runs again when the handshake completes, on the certificate NIOSSL reports for the session: a
// resumed TLS session doesn't call the callback, and this keeps such a session from skipping it. And NIOSSL sets the
// peer certificate even for a handshake it refuses, so only a completed handshake that passed this check counts.

import Foundation
import NIOCore
import NIOSSL
import SwiftASN1
import X509

/// Why a client certificate was refused. Logged, never shown to the client (the TLS alert is all it gets).
public enum ClientCertificateRejection: String, Sendable, Error {
    case noCertificate = "no certificate"
    case unparsable = "certificate can't be parsed"
    case isTheDeviceSigner = "the device signer's own certificate"
    case notIssuedByDeviceSigner = "not issued by the device signer"
    case badSignature = "signature doesn't verify under the device signer"
    case notYetValid = "not yet valid"
    case expired = "expired"
    case isACertificateAuthority = "a CA certificate"
    case noClientAuth = "no EKU clientAuth"
    case noDigitalSignature = "key usage without digitalSignature"
    case hasNames = "subject alternative names (device certificates have none)"
    case unknownCriticalExtension = "an unknown critical extension"
    case notEnrolled = "device not enrolled"
    case deviceExpired = "device expired"
}

/// The checks a client certificate must pass, for the device signer, and the device-list step that follows them.
public struct ClientCertificatePolicy: Sendable {
    /// The device-signing issuer: the only issuer accepted.
    public let deviceSigner: Certificate
    /// The signer's own fingerprint, refused as a client identity.
    public let deviceSignerFingerprint: CertificateFingerprint

    /// Extensions the leaf may mark critical. Anything else critical is refused (RFC 5280 4.2).
    static let understoodCriticalExtensions: Set<ASN1ObjectIdentifier> = [
        .X509ExtensionID.basicConstraints,
        .X509ExtensionID.keyUsage,
        .X509ExtensionID.extendedKeyUsage,
        .X509ExtensionID.subjectKeyIdentifier,
        .X509ExtensionID.authorityKeyIdentifier,
    ]

    public init(deviceSigner: Certificate) throws {
        self.deviceSigner = deviceSigner
        self.deviceSignerFingerprint = CertificateFingerprint(derBytes: try deviceSigner.derBytesForTLS())
    }

    /// The signer-side checks alone: nil if the leaf may be a client identity at `now`.
    public func rejection(leafDER: [UInt8], now: Date) -> ClientCertificateRejection? {
        if CertificateFingerprint(derBytes: leafDER) == deviceSignerFingerprint { return .isTheDeviceSigner }
        guard let leaf = try? Certificate(derEncoded: leafDER) else { return .unparsable }
        guard leaf.issuer == deviceSigner.subject else { return .notIssuedByDeviceSigner }
        guard deviceSigner.publicKey.isValidSignature(leaf.signature, for: leaf) else { return .badSignature }
        guard now >= leaf.notValidBefore else { return .notYetValid }
        guard now < leaf.notValidAfter else { return .expired }

        let extensions = leaf.extensions
        if extensions.contains(where: { $0.critical && !Self.understoodCriticalExtensions.contains($0.oid) }) {
            return .unknownCriticalExtension
        }
        // A leaf must say it isn't a CA; one that says nothing is refused too.
        switch Result(catching: { try extensions.basicConstraints }) {
        case .success(.some(.notCertificateAuthority)): break
        case .success(.some(.isCertificateAuthority)), .success(.none): return .isACertificateAuthority
        case .failure: return .unparsable
        }
        switch Result(catching: { try extensions.extendedKeyUsage }) {
        case .success(.some(let eku)) where eku.contains(.clientAuth): break
        case .success: return .noClientAuth
        case .failure: return .unparsable
        }
        switch Result(catching: { try extensions.keyUsage }) {
        case .success(.some(let usage)) where !usage.digitalSignature: return .noDigitalSignature
        case .success: break
        case .failure: return .unparsable
        }
        if extensions[oid: .X509ExtensionID.subjectAlternativeName] != nil { return .hasNames }
        return nil
    }

    /// The policy's checks, then the device list where required. Returns the fingerprint, or why not.
    ///
    /// - Parameter requireAuthorized: also require the list to say `.authorized` (required ports refuse everyone else
    ///   at the handshake). Without it, an unknown or expired certificate the device signer issued passes here, as on
    ///   the setup port, where a device re-enrolling may still have an old identity installed.
    public func evaluate(
        leafDER: [UInt8], now: Date, authorizer: any DeviceAuthorizer, requireAuthorized: Bool
    ) -> Result<CertificateFingerprint, ClientCertificateRejection> {
        if let rejection = rejection(leafDER: leafDER, now: now) { return .failure(rejection) }
        let fingerprint = CertificateFingerprint(derBytes: leafDER)
        if requireAuthorized {
            switch authorizer.authorization(forCertificateSHA256: fingerprint, at: now) {
            case .authorized: break
            case .expired: return .failure(.deviceExpired)
            case .unknown: return .failure(.notEnrolled)
            }
        }
        return .success(fingerprint)
    }

    /// The same, on the chain NIOSSL hands the callback (leaf first). Only the leaf counts: the devices send no chain,
    /// and anything after the leaf is ignored rather than trusted.
    func evaluate(
        peerChain: [NIOSSLCertificate], now: Date, authorizer: any DeviceAuthorizer, requireAuthorized: Bool
    ) -> Result<CertificateFingerprint, ClientCertificateRejection> {
        guard let leaf = peerChain.first else { return .failure(.noCertificate) }
        guard let der = try? leaf.toDERBytes() else { return .failure(.unparsable) }
        return evaluate(leafDER: der, now: now, authorizer: authorizer, requireAuthorized: requireAuthorized)
    }
}
