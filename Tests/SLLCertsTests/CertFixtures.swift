// Shared certificates for SLLCerts' tests: the design's sample subnets (docs/DESIGN.md 3), made once.

import Crypto
import Foundation
import SLLCerts
import SLLCore
import X509

enum CertFixtures {
    static let hostLabel = "Example MacBook Pro"
    static let hostID = "Example-MacBook-Pro"
    static let now = Date(timeIntervalSince1970: 1_798_099_200)  // 2026-12-24T08:00:00Z, a fixed sample time

    static func ip(_ s: String) -> IPv4Address { try! IPv4Address(s) }
    static func cidr(_ s: String) -> IPv4CIDR { try! IPv4CIDR(s) }

    /// Wi-Fi's and Ethernet's subnets, trusted in one step; and a subnet trusted later.
    static let subnetA = cidr("10.20.30.0/23")
    static let subnetB = cidr("10.20.40.0/23")
    static let subnetC = cidr("10.20.50.0/23")
    static let hostA = ip("10.20.30.15")
    static let hostB = ip("10.20.40.15")
    static let hostC = ip("10.20.50.15")

    static func ca(_ number: Int, _ ranges: [IPv4CIDR], key: P256.Signing.PrivateKey = .init(), now: Date = now) throws -> ServerCA {
        try ServerCA.create(
            record: CARecord(number: number, ranges: ranges), hostLabel: hostLabel, key: SoftwareSigningKey(key), now: now)
    }

    static func signer(key: P256.Signing.PrivateKey = .init(), now: Date = now) throws -> DeviceSigner {
        try DeviceSigner.create(hostLabel: hostLabel, key: SoftwareSigningKey(key), now: now)
    }

    /// A fresh folder under the temporary directory, removed by the caller.
    static func folder() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("sll-certs-tests-\(UUID().uuidString)", isDirectory: true)
    }
}
