// Location in the daemon (docs/DESIGN.md 4): what the page shows of it, and its one action. The network source
// consults Core Location only when ipconfig hides a Wi-Fi network's name, and never asks from the agent (SLLNet's
// WiFiName.swift); this is the state's view of that, and the page's way to ask, which launches `loophole
// location-request` through LaunchServices: the one proven way to the prompt (LocationRequest.swift).
//
//   a name hidden, Location unknown or not answered ─► POST /api/v1/location/request ─► open -W -n <the app> --args
//       location-request ─► macOS's prompt on the Mac's screen; once it exits, Core Location is asked again
//   denied, restricted, off ─► 409: only System Settings changes it (macOS never asks twice)
//   no name hidden ─► 409: Location isn't needed, and the daemon doesn't ask for what it doesn't need

import Foundation
import SLLAdmin
import SLLCore
import SLLNet

extension Gateway {
    /// Where the page sends the user when only System Settings can help.
    static let locationSettings = "System Settings › Privacy & Security › Location Services"

    /// The state's view: whether a name is hidden now, what's known of Location without asking anything, and the
    /// page's requests.
    func locationState() -> LocationState {
        LocationState(
            needed: observations.contains { $0.ssidHidden }, status: env.location?.known ?? .unknown,
            asked: locationAsked, asking: locationAsking)
    }

    public func requestLocation() async -> AdminResult<LocationRequested> {
        guard observations.contains(where: { $0.ssidHidden }) else {
            return .failure(AdminRefusal(
                409, "location-not-needed",
                "macOS shows every Wi-Fi network's name to Secure Localhost Loophole now: Location isn't needed"))
        }
        guard let location = env.location, let launcher = env.locationRequest else {
            return .failure(AdminRefusal(503, "not-ready", "Location can't be asked for: the daemon doesn't use it"))
        }
        switch location.known {
        case .authorized:
            return .success(LocationRequested(
                status: .authorized, message: "Location is allowed already: macOS still hides this Wi-Fi's name"))
        case .denied:
            return .failure(AdminRefusal(
                409, "location-denied",
                "Location is off for Secure Localhost Loophole, and macOS won't ask again: turn it on in "
                    + "\(Self.locationSettings)"))
        case .restricted:
            return .failure(AdminRefusal(
                409, "location-restricted",
                "Location is restricted on this Mac, by a configuration profile or parental controls: it can't be "
                    + "turned on here"))
        case .off:
            return .failure(AdminRefusal(
                409, "location-off",
                "Location Services are off on this Mac: turn them on in \(Self.locationSettings), then allow Secure "
                    + "Localhost Loophole there"))
        case .unknown, .notDetermined:
            let asking = "macOS asks on this Mac's screen: choose Allow, so Secure Localhost Loophole can read the "
                + "Wi-Fi network's name"
            guard !locationAsking else { return .success(LocationRequested(status: location.known, message: asking)) }
            locationAsking = true
            locationAsked = true
            env.log.event("Location asked for, from the admin page: loophole location-request, through LaunchServices")
            launcher.launch { [weak self] failure in Task { await self?.locationRequestEnded(failure) } }
            return .success(LocationRequested(status: location.known, message: asking))
        }
    }

    /// The request has exited: Core Location is asked again, since the grant, if given, went to another process of
    /// the app, and its answer reaches the network source (which reads the Wi-Fi again).
    func locationRequestEnded(_ failure: String?) {
        locationAsking = false
        if let failure { env.log.warning("loophole location-request, through LaunchServices: \(failure)") }
        env.location?.refresh()
    }
}
