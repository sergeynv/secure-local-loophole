// The setup listener's place in the daemon's core (docs/DESIGN.md 6): its one binding while a setup is open, and its
// deadlines. Enrollment itself arrives with docs/PLAN.md step 7.

import Foundation
import SLLAdmin
import SLLCore
import SLLProxy

extension Gateway {
    /// The setup's one binding, on the QR's address, while a setup is open there.
    func setupBinding(_ plan: ExposurePlan) -> Binding? { nil }

    func setupConfiguration(for b: Binding, tls: GatewayTLSIdentity) -> (ListenerConfiguration, String)? { nil }

    func tickSetup(now: Date) {}

    func setupNeedsRecompute() -> Bool { false }

    func closeSetup() {}

    public func startSetup(address: IPv4Address?) async -> AdminResult<SetupStarted> {
        .failure(AdminRefusal(503, "no-setup", "enrolling a device isn't part of this build yet"))
    }

    public func cancelSetup() async -> AdminResult<SetupCancelled> {
        .failure(AdminRefusal(409, "no-setup", "no setup is open"))
    }

    func setupStatus() -> SetupStatus? { nil }
}
