// The state folder (docs/DESIGN.md 12): ~/Library/Application Support/secure-local-loophole/, mode 0700. Files are 0600,
// written atomically (a temporary file in the same folder, fsync, rename), read without following links and within a
// size. Each part is independent: replacing a CA touches only `cas/`. The read and write helpers are smgw's
// (SMGDaemon/StateFiles.swift); the layout and the JSON files are SLL's.
//
// This file stores bytes and JSON. Certificates and keys are PEM text to it: SLLCerts reads them.

import Darwin
import Foundation

public enum StateFileError: Error, Equatable, CustomStringConvertible {
    case noHome
    case notAFolder(String)
    case notAPlainFile(String)
    case tooLarge(String)
    case io(String, String)

    public var description: String {
        switch self {
        case .noHome: return "this user has no home folder in the password database"
        case .notAFolder(let p): return "\(p) isn't a plain folder of this user's"
        case .notAPlainFile(let p): return "\(p) isn't a plain file"
        case .tooLarge(let p): return "\(p) is too large"
        case .io(let p, let why): return "\(p): \(why)"
        }
    }
}

/// Where everything is.
public struct StatePaths: Sendable, Equatable {
    public let directory: URL
    public let logDirectory: URL

    public init(directory: URL, logDirectory: URL) {
        self.directory = directory
        self.logDirectory = logDirectory
    }

    /// The current user's, from the password database rather than `$HOME`, which whoever started this process could
    /// have pointed anywhere.
    public static func forCurrentUser() throws -> StatePaths {
        guard let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir else { throw StateFileError.noHome }
        let home = URL(fileURLWithPath: String(cString: dir), isDirectory: true)
        return StatePaths(
            directory: home.appendingPathComponent("Library/Application Support/secure-local-loophole", isDirectory: true),
            logDirectory: home.appendingPathComponent("Library/Logs/secure-local-loophole", isDirectory: true))
    }

    /// The host label, the rules, the services, the home port, the CAs in use.
    public var config: URL { directory.appendingPathComponent("config.json") }
    public var cas: URL { directory.appendingPathComponent("cas", isDirectory: true) }
    public func ca(_ n: Int) -> URL { cas.appendingPathComponent(String(n), isDirectory: true) }
    /// The CA's own certificate.
    public func caCertificate(_ n: Int) -> URL { ca(n).appendingPathComponent("ca.pem") }
    /// Its server certificate and that certificate's key (a software key, made at each issuance).
    public func serverCertificate(_ n: Int) -> URL { ca(n).appendingPathComponent("server.pem") }
    public func serverKey(_ n: Int) -> URL { ca(n).appendingPathComponent("server.key.pem") }
    /// The addresses seen in its ranges, with when.
    public func addresses(_ n: Int) -> URL { ca(n).appendingPathComponent("addresses.json") }
    public var deviceSigning: URL { directory.appendingPathComponent("device-signing", isDirectory: true) }
    /// The device-signing issuer's certificate.
    public var issuerCertificate: URL { deviceSigning.appendingPathComponent("issuer.pem") }
    /// The device list.
    public var deviceList: URL { directory.appendingPathComponent("devices.json") }
    public var devices: URL { directory.appendingPathComponent("devices", isDirectory: true) }
    /// Each device's certificate, public, for the page. Named by the device's id, never by anything from a request.
    public func deviceCertificate(_ id: DeviceID) -> URL { devices.appendingPathComponent("\(id.rawValue).pem") }
    public var log: URL { logDirectory.appendingPathComponent("loophole.log") }
}

// MARK: Reading and writing

public enum StateFiles {
    /// The largest file read: a config, a device list, a certificate.
    public static let maxFile = 1 << 20

    /// Creates `url` and the folders above it, 0700, or makes it 0700. Refuses a link or someone else's folder.
    public static func ensureFolder(_ url: URL) throws {
        let path = url.path
        var st = stat()
        if lstat(path, &st) != 0 {
            guard errno == ENOENT else { throw StateFileError.io(path, String(cString: strerror(errno))) }
            try FileManager.default.createDirectory(
                at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            guard lstat(path, &st) == 0 else { throw StateFileError.io(path, String(cString: strerror(errno))) }
        }
        guard st.st_mode & S_IFMT == S_IFDIR, st.st_uid == getuid() else { throw StateFileError.notAFolder(path) }
        if st.st_mode & 0o777 != 0o700, chmod(path, 0o700) != 0 {
            throw StateFileError.io(path, String(cString: strerror(errno)))
        }
    }

    /// The file's bytes, or nil if there's none. Never follows a link; refuses anything but a plain file of `max`
    /// bytes or fewer.
    public static func read(_ url: URL, max: Int = maxFile) throws -> Data? {
        let path = url.path
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        if fd < 0 {
            if errno == ENOENT { return nil }
            if errno == ELOOP { throw StateFileError.notAPlainFile(path) }
            throw StateFileError.io(path, String(cString: strerror(errno)))
        }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { throw StateFileError.notAPlainFile(path) }
        guard st.st_size <= max else { throw StateFileError.tooLarge(path) }
        var data = Data(count: Int(st.st_size))
        var done = 0
        let total = data.count
        try data.withUnsafeMutableBytes { raw in
            while done < total {
                let n = Darwin.read(fd, raw.baseAddress! + done, total - done)
                if n < 0, errno == EINTR { continue }
                guard n > 0 else { throw StateFileError.io(path, "short read") }
                done += n
            }
        }
        return data
    }

    /// Writes `data` to `url` atomically: a new file beside it, synced, then renamed over it.
    public static func writeAtomically(_ data: Data, to url: URL, mode: mode_t = 0o600) throws {
        let folder = url.deletingLastPathComponent().path
        let temp = folder + "/." + url.lastPathComponent + ".tmp." + DeviceID.random().rawValue.prefix(12)
        let fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
        guard fd >= 0 else { throw StateFileError.io(temp, String(cString: strerror(errno))) }
        var ok = false
        defer {
            if !ok { unlink(temp) }
        }
        do {
            defer { close(fd) }
            try data.withUnsafeBytes { raw in
                var done = 0
                while done < raw.count {
                    let n = write(fd, raw.baseAddress! + done, raw.count - done)
                    if n < 0, errno == EINTR { continue }
                    guard n > 0 else { throw StateFileError.io(temp, String(cString: strerror(errno))) }
                    done += n
                }
            }
            guard fchmod(fd, mode) == 0, fsync(fd) == 0 else {
                throw StateFileError.io(temp, String(cString: strerror(errno)))
            }
        }
        guard rename(temp, url.path) == 0 else { throw StateFileError.io(url.path, String(cString: strerror(errno))) }
        ok = true
    }

    /// Removes a file; a missing one is fine.
    public static func remove(_ url: URL) {
        unlink(url.path)
    }
}

// MARK: The files

/// The state folder's files, read strictly and written atomically.
public struct StateStore: Sendable {
    public let paths: StatePaths

    public init(paths: StatePaths) { self.paths = paths }

    /// The state folder and its subfolders, 0700.
    public func ensureFolders() throws {
        for url in [paths.directory, paths.cas, paths.deviceSigning, paths.devices] { try StateFiles.ensureFolder(url) }
    }

    public func ensureLogFolder() throws { try StateFiles.ensureFolder(paths.logDirectory) }

    /// config.json, or nil before the first write (a fresh install). One that can't be read, or isn't valid, throws:
    /// then nothing opens.
    public func readConfig() throws -> Config? {
        guard let data = try StateFiles.read(paths.config) else { return nil }
        let config = try StrictJSON.decode(Config.self, from: data, what: "config.json")
        try config.validate()
        return config
    }

    /// Writes config.json, if it's valid.
    public func writeConfig(_ config: Config) throws {
        try config.validate()
        try StateFiles.writeAtomically(try StrictJSON.encode(config), to: paths.config)
    }

    /// devices.json, or an empty list before the first enrollment.
    public func readDevices() throws -> DeviceList {
        guard let data = try StateFiles.read(paths.deviceList) else { return DeviceList() }
        let list = try StrictJSON.decode(DeviceList.self, from: data, what: "devices.json")
        try list.validate()
        return list
    }

    public func writeDevices(_ list: DeviceList) throws {
        try list.validate()
        try StateFiles.writeAtomically(try StrictJSON.encode(list), to: paths.deviceList)
    }

    /// CA `n`'s addresses.json, or none seen yet.
    public func readAddresses(ca n: Int) throws -> AddressSightings {
        guard let data = try StateFiles.read(paths.addresses(n)) else { return AddressSightings() }
        let sightings = try StrictJSON.decode(AddressSightings.self, from: data, what: "cas/\(n)/addresses.json")
        try sightings.validate()
        return sightings
    }

    public func writeAddresses(_ sightings: AddressSightings, ca n: Int) throws {
        try sightings.validate()
        try StateFiles.ensureFolder(paths.ca(n))
        try StateFiles.writeAtomically(try StrictJSON.encode(sightings), to: paths.addresses(n))
    }

    /// A PEM file's text, or nil if there's none.
    public func readText(_ url: URL) throws -> String? {
        try StateFiles.read(url, max: 64 * 1024).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Writes a PEM file, 0600, creating its folder.
    public func writeText(_ text: String, to url: URL) throws {
        try StateFiles.ensureFolder(url.deletingLastPathComponent())
        try StateFiles.writeAtomically(Data(text.utf8), to: url)
    }

    /// Deletes CA `n`'s folder: its certificate, its server certificate and key, its addresses.
    public func removeCA(_ n: Int) throws {
        let url = paths.ca(n)
        var st = stat()
        guard lstat(url.path, &st) == 0 else { return }
        guard st.st_mode & S_IFMT == S_IFDIR else { throw StateFileError.notAFolder(url.path) }
        try FileManager.default.removeItem(at: url)
    }
}
