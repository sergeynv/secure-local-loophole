// The Secure Enclave keys (docs/DESIGN.md 3, 16): each server CA's and the device signer's, P-256, usable without
// asking, so a new address gets its server certificate at once and a redeemed code its device certificate (a CA's key
// from the first unlock on, the screen locked included; the device signer's only while the Mac is unlocked). Each key's
// blob is a generic-password item of its own in the login keychain, service `local.secure-local-loophole`, account
// `ca-<n>` or `device-signing`, whose ACL trusts only the binary that made it: any other binary reading it gets the
// keychain's password dialog. After a rebuild the first read asks once per item, which `loophole keys` raises in the
// terminal. Adapted from smgw's SMGDaemon/CAKey.swift (one item for one key) and SMGApprove/Platform/LoginKeychain.swift.
//
// The tests never touch the keychain: they hand the daemon software keys through `KeyStore`.

import Crypto
import Darwin
import Foundation
import NIOConcurrencyHelpers
import SLLCerts
import SLLCore
import Security
import X509

/// Which key: each is a keychain item of its own, so the CAs and the device signer stay independent.
public enum KeyAccount: Hashable, Sendable, CustomStringConvertible {
    case deviceSigning
    case ca(Int)

    /// The item's account name.
    public var account: String {
        switch self {
        case .deviceSigning: return "device-signing"
        case .ca(let n): return "ca-\(n)"
        }
    }

    public var description: String {
        switch self {
        case .deviceSigning: return "the device-signing key"
        case .ca(let n): return "CA \(n)'s key"
        }
    }
}

public enum KeyStoreError: Error, Equatable, CustomStringConvertible {
    case noSecureEnclave
    case exists(String)
    case unusable(String)
    case denied(String)

    public var description: String {
        switch self {
        case .noSecureEnclave: return "this Mac has no Secure Enclave"
        case .exists(let what): return "\(what) exists already"
        case .unusable(let why): return why
        case .denied(let why): return "the keychain refused: \(why)"
        }
    }
}

/// Where the keys live. Every call may block on the keychain (its password dialog, after a rebuild): the daemon makes
/// them on a thread of its own, with a deadline.
public protocol KeyStore: Sendable {
    /// The key, or nil if none was ever made.
    func load(_ account: KeyAccount) throws -> (any SigningKey)?
    /// A new key, stored. Throws `exists` if there is one.
    func create(_ account: KeyAccount) throws -> any SigningKey
    /// Removes the key; a missing one is fine.
    func delete(_ account: KeyAccount) throws
}

/// A Secure Enclave key, as swift-certificates signs with it.
struct SecureEnclaveSigningKey: SigningKey {
    let key: SecureEnclave.P256.Signing.PrivateKey
    var certificateKey: Certificate.PrivateKey { Certificate.PrivateKey(key) }
}

public struct KeychainKeyStore: KeyStore {
    public let service: String

    public init(service: String = DaemonIdentity.keychainService) { self.service = service }

    func item(_ account: KeyAccount) -> LoginKeychainItem {
        LoginKeychainItem(service: service, account: account.account, label: "Secure Localhost Loophole: \(account)")
    }

    public func load(_ account: KeyAccount) throws -> (any SigningKey)? {
        guard let blob = try item(account).read() else { return nil }
        do {
            return SecureEnclaveSigningKey(key: try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob))
        } catch {
            throw KeyStoreError.unusable("\(account)'s blob doesn't open in this Mac's Secure Enclave")
        }
    }

    public func create(_ account: KeyAccount) throws -> any SigningKey {
        guard SecureEnclave.isAvailable else { throw KeyStoreError.noSecureEnclave }
        let item = item(account)
        if try item.read() != nil { throw KeyStoreError.exists("\(account)") }
        var error: Unmanaged<CFError>?
        // No presence: the daemon signs on its own. This device only, never in a backup.
        guard let access = SecAccessControlCreateWithFlags(nil, Self.accessibility(account), [.privateKeyUsage], &error)
        else {
            throw KeyStoreError.unusable("no access control: \(error.map { "\($0.takeRetainedValue())" } ?? "unknown")")
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: access)
        try item.add(key.dataRepresentation)
        return SecureEnclaveSigningKey(key: key)
    }

    public func delete(_ account: KeyAccount) throws {
        try item(account).delete()
    }

    /// When the Secure Enclave lets a key sign (docs/DESIGN.md 3). A server CA's from the first unlock after a boot on,
    /// the screen locked included: a new address's certificate, or a renewal, is signed at once, with no one at the
    /// Mac. The device signer's only while the Mac is unlocked: it signs only for an enrollment, which starts with
    /// Touch ID at the Mac, so nothing is lost, and a locked Mac can't mint a device certificate.
    static func accessibility(_ account: KeyAccount) -> CFString {
        switch account {
        case .ca: return kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        case .deviceSigning: return kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
    }
}

/// A generic-password item in the file-based login keychain, whose ACL trusts only the creating binary (an ad hoc
/// signature: its cdhash). No entitlement is needed, unlike the data-protection keychain.
struct LoginKeychainItem: Sendable {
    let service: String
    let account: String
    let label: String

    /// The login keychain by its path under the user's home from the password database, not `$HOME` or the search
    /// list, which whoever started this process may have changed.
    static func loginKeychain() throws -> SecKeychain {
        guard let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir else {
            throw KeyStoreError.unusable("this user has no home folder in the password database")
        }
        let path = String(cString: dir) + "/Library/Keychains/login.keychain-db"
        var keychain: SecKeychain?
        let status = SecKeychainOpen(path, &keychain)
        guard status == errSecSuccess, let keychain else { throw failure(status, "open the login keychain") }
        return keychain
    }

    private func query(_ keychain: SecKeychain) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account,
            kSecUseDataProtectionKeychain: false, kSecMatchSearchList: [keychain] as CFArray,
        ]
    }

    /// The item's data, or nil if there's none.
    func read() throws -> Data? {
        let keychain = try Self.loginKeychain()
        var q = query(keychain)
        q[kSecReturnData] = true
        q[kSecMatchLimit] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data else { throw Self.failure(status, "read \(account)") }
        return data
    }

    /// Creates the item, readable without a dialog only by this binary.
    func add(_ data: Data) throws {
        let keychain = try Self.loginKeychain()
        var me: SecTrustedApplication?
        var status = SecTrustedApplicationCreateFromPath(nil, &me)
        guard status == errSecSuccess, let me else { throw Self.failure(status, "name this app in the item's ACL") }
        var access: SecAccess?
        status = SecAccessCreate(label as CFString, [me] as CFArray, &access)
        guard status == errSecSuccess, let access else { throw Self.failure(status, "make the item's ACL") }
        var q = query(keychain)
        q.removeValue(forKey: kSecMatchSearchList)
        q[kSecUseKeychain] = keychain
        q[kSecAttrLabel] = label
        q[kSecAttrAccess] = access
        q[kSecValueData] = data
        status = SecItemAdd(q as CFDictionary, nil)
        if status == errSecDuplicateItem { throw KeyStoreError.exists("the keychain item \(account)") }
        guard status == errSecSuccess else { throw Self.failure(status, "add \(account)") }
    }

    func delete() throws {
        let keychain = try Self.loginKeychain()
        let status = SecItemDelete(query(keychain) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Self.failure(status, "delete \(account)") }
    }

    static func failure(_ status: OSStatus, _ what: String) -> KeyStoreError {
        let text = SecCopyErrorMessageString(status, nil).map { $0 as String } ?? "OSStatus \(status)"
        if status == errSecUserCanceled || status == errSecAuthFailed { return .denied("couldn't \(what): \(text)") }
        return .unusable("couldn't \(what): \(text)")
    }
}

// MARK: Bounded loads

/// The keys, each loaded once and kept in memory, every load on a thread of its own and every caller bounded by a
/// deadline. A load still running when its caller gave up (the keychain's dialog is up) is joined by the next caller,
/// never started again, so dialogs don't stack up.
final class KeyCache: Sendable {
    private struct State {
        var keys: [KeyAccount: any SigningKey] = [:]
        var loading: [KeyAccount: Eventual<Result<(any SigningKey)?, KeyLoadFailure>>] = [:]
    }

    struct KeyLoadFailure: Error, CustomStringConvertible {
        let description: String
    }

    let store: any KeyStore
    private let state = NIOLockedValueBox(State())

    init(store: any KeyStore) { self.store = store }

    /// The key, from memory or the store; nil if there's none. Throws `DeadlinePassed` after `timeout`.
    func load(_ account: KeyAccount, timeout: TimeInterval) async throws -> (any SigningKey)? {
        let (eventual, start): (Eventual<Result<(any SigningKey)?, KeyLoadFailure>>?, Bool) = state.withLockedValue { s in
            if s.keys[account] != nil { return (nil, false) }
            if let e = s.loading[account] { return (e, false) }
            let e = Eventual<Result<(any SigningKey)?, KeyLoadFailure>>()
            s.loading[account] = e
            return (e, true)
        }
        guard let eventual else { return state.withLockedValue { $0.keys[account] } }
        if start {
            let store = self.store
            let state = self.state
            DedicatedThread.start("loading \(account)") {
                let result = Result { try store.load(account) }.mapError { KeyLoadFailure(description: "\($0)") }
                state.withLockedValue { s in
                    s.loading[account] = nil
                    if case .success(let key?) = result { s.keys[account] = key }
                }
                eventual.set(result)
            }
        }
        return try await Deadline.wait(for: eventual, timeout: timeout, what: "reading \(account) from the keychain").get()
    }

    /// Keeps a key just made.
    func keep(_ key: any SigningKey, for account: KeyAccount) {
        state.withLockedValue { $0.keys[account] = key }
    }

    /// Forgets a key just deleted.
    func forget(_ account: KeyAccount) {
        _ = state.withLockedValue { $0.keys.removeValue(forKey: account) }
    }
}

enum Deadline {
    /// The eventual's value, or `DeadlinePassed` once `timeout` has passed, whichever comes first.
    static func wait<T: Sendable>(for eventual: Eventual<T>, timeout: TimeInterval, what: String) async throws -> T {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, any Error>) in
            let once = Once(continuation)
            Task { once.resume(.success(await eventual.value())) }
            DedicatedThread.after(timeout) { once.resume(.failure(DeadlinePassed(what: what, seconds: timeout))) }
        }
    }

    final class Once<T: Sendable>: Sendable {
        private let continuation: NIOLockedValueBox<CheckedContinuation<T, any Error>?>

        init(_ c: CheckedContinuation<T, any Error>) { continuation = NIOLockedValueBox(c) }

        func resume(_ result: Result<T, any Error>) {
            let c = continuation.withLockedValue { c -> CheckedContinuation<T, any Error>? in
                defer { c = nil }
                return c
            }
            c?.resume(with: result)
        }
    }
}
