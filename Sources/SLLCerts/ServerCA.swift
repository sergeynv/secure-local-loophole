// A server CA (docs/DESIGN.md 3, 4): made when networks are trusted, naming their subnets; loaded and checked at every
// start; the issuer of its one server certificate. Its key sits behind `SigningKey`: a software key in the tests, a
// Secure Enclave key usable without asking in the daemon. Adapted from smgw's SMGCerts/CertificateAuthority.swift, whose
// one CA for everything became a CA per trust step (this file) and the device signer (DeviceSigner.swift).

import Crypto
import Foundation
import SLLCore
import SwiftASN1
import X509

public enum CAError: Error, Equatable, CustomStringConvertible {
    case keyMismatch
    case notSelfSigned
    case notOurs(String)
    case expired
    case unreadable(String)

    public var description: String {
        switch self {
        case .keyMismatch: return "the certificate isn't for this key"
        case .notSelfSigned: return "the certificate's self-signature doesn't verify"
        case .notOurs(let why): return "the certificate isn't the one SLL makes: \(why)"
        case .expired: return "the certificate has expired"
        case .unreadable(let why): return "the certificate can't be read: \(why)"
        }
    }
}

public struct ServerCA: Sendable {
    /// Its number and ranges, as config.json has them.
    public let record: CARecord
    public let certificate: Certificate
    public let der: [UInt8]
    public let fingerprint: SHA256Fingerprint
    public let hostLabel: String
    let key: any SigningKey

    public var number: Int { record.number }
    public var ranges: [IPv4CIDR] { record.ranges }
    public func covers(_ address: IPv4Address) -> Bool { record.covers(address) }

    var issuer: Templates.Issuer { .init(certificate: certificate, privateKey: key.certificateKey) }

    /// A new CA for `record`: "<host label>, SLL CA <n>", 10 years, its ranges and nothing else.
    public static func create(record: CARecord, hostLabel: String, key: some SigningKey, now: Date = Date()) throws -> ServerCA {
        let certificate = try Templates.serverCA(
            subnets: record.ranges, number: record.number, hostLabel: hostLabel, key: key.certificateKey, now: now)
        return try ServerCA(record: record, certificate: certificate, key: key, now: now)
    }

    /// A stored CA certificate with its key, checked to be exactly what `create` makes for `record`: the key's own
    /// self-signed CA, path length 0, EKU serverAuth alone, its name constraints `record`'s ranges and `sll.invalid`,
    /// its name "<host label>, SLL CA <n>", and still valid. Anything else is refused.
    public init(record: CARecord, certificatePEM: String, key: some SigningKey, now: Date = Date()) throws {
        let certificate: Certificate
        do {
            certificate = try Certificate(pemEncoded: certificatePEM)
        } catch {
            throw CAError.unreadable("not a PEM certificate")
        }
        try self.init(record: record, certificate: certificate, key: key, now: now)
    }

    init(record: CARecord, certificate cert: Certificate, key: some SigningKey, now: Date) throws {
        try Self.checkSelfSignedCA(cert, key: key)
        let ext = cert.extensions
        guard let eku = try? ext.extendedKeyUsage, Array(eku) == [.serverAuth] else {
            throw CAError.notOurs("its EKU isn't serverAuth alone")
        }
        guard let nc = try? ext.nameConstraints, ext[oid: .X509ExtensionID.nameConstraints]?.critical == true,
            Array(nc.permittedDNSDomains) == [Templates.permittedDNSDomain], nc.excludedDNSDomains.isEmpty,
            Array(nc.permittedEmailAddresses) == [Templates.permittedDNSDomain],
            Array(nc.permittedURIDomains) == [Templates.permittedDNSDomain],
            Array(nc.excludedIPRanges) == [Templates.allIPv6],
            Templates.permittedIPv4Ranges(of: cert) == record.ranges
        else { throw CAError.notOurs("its name constraints aren't its record's ranges and sll.invalid") }
        let suffix = ", SLL CA \(record.number)"
        guard let cn = cert.subject.commonNames.first, cert.subject.commonNames.count == 1, cn.hasSuffix(suffix),
            cn.count > suffix.count
        else { throw CAError.notOurs("its name isn't \"<host label>\(suffix)\"") }
        guard now < cert.notValidAfter else { throw CAError.expired }
        self.record = record
        self.certificate = cert
        self.der = try cert.derBytes()
        self.fingerprint = SHA256Fingerprint(of: der)
        self.hostLabel = String(cn.dropLast(suffix.count))
        self.key = key
    }

    /// The checks every issuer SLL makes must pass: the key's own self-signed certificate, critical CA:TRUE with path
    /// length 0, critical keyCertSign.
    static func checkSelfSignedCA(_ cert: Certificate, key: some SigningKey) throws {
        guard cert.publicKey == key.certificateKey.publicKey else { throw CAError.keyMismatch }
        guard cert.issuer == cert.subject, cert.publicKey.isValidSignature(cert.signature, for: cert) else {
            throw CAError.notSelfSigned
        }
        let ext = cert.extensions
        guard let bc = try? ext.basicConstraints, bc == .isCertificateAuthority(maxPathLength: 0),
            ext[oid: .X509ExtensionID.basicConstraints]?.critical == true
        else { throw CAError.notOurs("not a critical CA:TRUE, pathlen:0") }
        guard let ku = try? ext.keyUsage, ku.keyCertSign, ext[oid: .X509ExtensionID.keyUsage]?.critical == true else {
            throw CAError.notOurs("no critical keyCertSign")
        }
    }
}

/// The CAs in use, loaded: which one covers an address. At most one does: the config's invariant.
public struct CASet: Sendable {
    public let cas: [ServerCA]

    /// The active CAs, by number. Throws if one is retired, or two overlap: the config's validation should have
    /// stopped both.
    public init(_ cas: [ServerCA]) throws {
        let sorted = cas.sorted { $0.number < $1.number }
        for (i, a) in sorted.enumerated() {
            if a.record.retired { throw CASetError.retired(a.number) }
            for b in sorted[..<i] where a.ranges.contains(where: { r in b.ranges.contains { $0.overlaps(r) } }) {
                throw CASetError.overlap(b.number, a.number)
            }
        }
        self.cas = sorted
    }

    /// The CA whose ranges hold `address`, if any.
    public func covering(_ address: IPv4Address) -> ServerCA? { cas.first { $0.covers(address) } }

    public func ca(number: Int) -> ServerCA? { cas.first { $0.number == number } }
}

public enum CASetError: Error, Equatable, CustomStringConvertible {
    case retired(Int)
    case overlap(Int, Int)

    public var description: String {
        switch self {
        case .retired(let n): return "CA \(n) is retired"
        case .overlap(let a, let b): return "CAs \(a) and \(b) cover the same addresses"
        }
    }
}
