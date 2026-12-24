// Who a client is, and whether it may come in (docs/DESIGN.md 3, 7, 10). Adapted from smgw's
// SMGProxy/DeviceAuthorizer.swift.
//
// The engine knows a device only by its certificate's SHA-256. Whether that fingerprint is on the device list, and
// still in its time, is the daemon's decision: it implements `DeviceAuthorizer`, and the engine asks at every
// handshake and before every request, so a removal takes effect at once. There's no revocation list: a removed device
// is simply unknown.

import Crypto
import Foundation

/// The SHA-256 of a certificate's DER bytes: how the device list names a device.
public struct CertificateFingerprint: Hashable, Sendable, CustomStringConvertible {
    /// The 32 bytes of the digest.
    public let bytes: [UInt8]

    /// The fingerprint of these DER bytes.
    public init(derBytes: some DataProtocol) {
        self.bytes = Array(SHA256.hash(data: derBytes))
    }

    /// A fingerprint from 64 hex digits (any case, with or without `:` separators), or nil.
    public init?(hex: String) {
        let digits = Array(hex.lowercased().filter { $0 != ":" })
        guard digits.count == 64 else { return nil }
        var out: [UInt8] = []
        out.reserveCapacity(32)
        var i = 0
        while i < 64 {
            guard let byte = UInt8(String(digits[i...i + 1]), radix: 16) else { return nil }
            out.append(byte)
            i += 2
        }
        self.bytes = out
    }

    /// 64 lowercase hex digits.
    public var hex: String { bytes.map { String(format: "%02x", $0) }.joined() }

    /// The first 8 bytes in hex: all the log ever shows of a certificate (docs/DESIGN.md 10).
    public var short: String { String(hex.prefix(16)) }

    public var description: String { short }
}

/// An enrolled device, as the log and the pages name it. `id` is the device list's id.
public struct DeviceIdentity: Hashable, Sendable {
    public let id: String
    public let name: String

    public init(id: String, name: String) {
        self.id = id
        self.name = name
    }
}

/// What the device list says about a fingerprint right now.
public enum DeviceAuthorization: Hashable, Sendable {
    /// On the list, and in its time: allowed in.
    case authorized(DeviceIdentity)
    /// On the list, but its time is up (the certificate's 825 days): refused.
    case expired(DeviceIdentity)
    /// Not on the list: never enrolled, or removed. The server's own certificate included.
    case unknown

    /// The device, if the fingerprint belongs to one that may come in.
    public var authorizedDevice: DeviceIdentity? {
        if case .authorized(let device) = self { return device }
        return nil
    }
}

/// The device list, as the engine sees it. The daemon implements it over SLLCore's `DeviceList.lookup(_:at:)`:
/// `.allowed` is `.authorized`, `.expired` is `.expired`, `.unknown` is `.unknown`. (`CertificateFingerprint.bytes` is
/// what `SHA256Fingerprint(bytes:)` takes.)
///
/// Called on an event loop at every TLS handshake and before every request, so it must be fast, thread-safe and must
/// never block (a lock around the list in memory is right; disk or a subprocess is not). When the list shrinks, call
/// `GatewayEngine.reauthorizeConnections()` so that the open connections of a removed device close too.
public protocol DeviceAuthorizer: Sendable {
    /// What the device list says about this certificate at `date` (entries expire).
    func authorization(forCertificateSHA256 fingerprint: CertificateFingerprint, at date: Date) -> DeviceAuthorization
}

/// Who is on the other end of a connection, once the handshake is over.
public enum ClientIdentity: Hashable, Sendable {
    /// No certificate: plain http, or the setup port's optional request declined.
    case anonymous
    /// A certificate from the device signer that passed the handshake checks. Whether it's still allowed is asked per
    /// request.
    case certificate(CertificateFingerprint)

    public var fingerprint: CertificateFingerprint? {
        if case .certificate(let fp) = self { return fp }
        return nil
    }
}
