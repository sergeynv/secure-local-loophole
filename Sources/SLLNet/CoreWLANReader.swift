// CoreWLAN in the daemon (docs/DESIGN.md 4): a Wi-Fi interface's network read in process, for the one case ipconfig
// hides its name and Location allows it (WiFiName.swift). macOS gives the SSID to `CWInterface.ssid()` only with
// Location; the security doesn't need it. Both come back in ipconfig's words, so the rules match as they always did.
// Read on the main thread only, through MainThreadWiFiReader: that's where a LaunchAgent that checked in as an app is
// proven to get the name.

import CoreWLAN
import Foundation

public struct CoreWLANReader: WiFiReader {
    public init() {}

    public func reading(of bsdName: String) -> WiFiReading? {
        guard let interface = CWWiFiClient.shared().interface(withName: bsdName) else { return nil }
        return WiFiReading(ssid: interface.ssid(), security: Self.ipconfigSecurity(interface.security()))
    }

    public func interfaceNames() -> [String] { (CWWiFiClient.shared().interfaceNames() ?? []).sorted() }

    /// CoreWLAN's security as ipconfig writes it: `PSK` for a password (WPA2 or WPA3 Personal's transition mode),
    /// `SAE` for WPA3 Personal, `8021X` for Enterprise, so a rule's `PSK|SAE` or `8021X` matches as with ipconfig; the
    /// open and WEP kinds in the words NetworkRule.openSecurity refuses. Nil when CoreWLAN doesn't know (not
    /// associated).
    public static func ipconfigSecurity(_ security: CWSecurity) -> String? {
        switch security {
        case .none: return "NONE"
        case .WEP: return "WEP"
        case .dynamicWEP: return "DYNAMIC_WEP"
        case .wpaPersonal: return "WPA_PSK"
        case .wpaPersonalMixed, .personal: return "WPA_WPA2_PSK"
        case .wpa2Personal: return "WPA2_PSK"
        case .wpa3Transition: return "WPA2_PSK_WPA3_SAE"
        case .wpa3Personal: return "WPA3_SAE"
        case .wpaEnterprise: return "WPA_8021X"
        case .wpaEnterpriseMixed, .enterprise: return "WPA_WPA2_8021X"
        case .wpa2Enterprise: return "WPA2_8021X"
        case .wpa3Enterprise: return "WPA3_8021X"
        case .OWE: return "OWE"
        case .oweTransition: return "OWE_TRANSITION"
        case .unknown: return nil
        @unknown default: return "UNRECOGNIZED"
        }
    }
}
