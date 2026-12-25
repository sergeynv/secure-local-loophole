// The daemon's fixed names (docs/DESIGN.md 11, 12). Where the state is, is SLLCore's `StatePaths`; where the install
// is, `InstallPaths` (SLLSetup), which the setup app shares.
//
//   ~/Library/Application Support/secure-local-loophole/   0700: config.json, devices.json, cas/, device-signing/
//   ~/Library/Logs/secure-local-loophole/loophole.log       1 MiB × 3, no secrets
//   login keychain, service local.secure-local-loophole      accounts device-signing and ca-<n>: Secure Enclave blobs
//   /Library/LaunchAgents/local.secure-local-loophole.plist

import Foundation

public enum DaemonIdentity {
    /// What `loophole version` prints.
    public static let version = "0.1.0"
    public static let launchAgentLabel = "local.secure-local-loophole"
    public static let launchAgentPlist = "/Library/LaunchAgents/local.secure-local-loophole.plist"
    /// The keychain items' service: one generic-password item per Secure Enclave key.
    public static let keychainService = "local.secure-local-loophole"
}
