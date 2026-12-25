// loophole.log (docs/DESIGN.md 10, 12): one line per request (from the engine) and per event: trust changes, listeners,
// certificates issued, enrollments, removals. 1 MiB × 3. Copied from smgw's SMGDaemon/GatewayLog.swift.
//
// What's never written, by construction of what callers pass: query strings, headers, cookies, bodies, enrollment
// codes, download tickets, PKCS#12 passwords, keys, and certificates beyond a short fingerprint (16 hex digits). The
// engine's lines come from SLLProxy's `ProxyLogEvent.line`, which cuts the path at `?`; the daemon's own lines name
// devices, addresses, ports, CAs and reasons only.

import Foundation
import NIOConcurrencyHelpers

public final class GatewayLog: Sendable {
    public static let maxBytes = 1 << 20
    /// loophole.log, loophole.log.1, loophole.log.2.
    public static let keep = 3
    /// Lines kept in memory, for the tests, and for /api/v1/log when there's no file.
    static let ringSize = 2000

    private struct State {
        var handle: FileHandle?
        var size = 0
        var ring: [String] = []
    }

    private let file: URL?
    private let echo: Bool
    private let state = NIOLockedValueBox(State())
    private let queue = DispatchQueue(label: "secure-local-loophole.log")

    /// - Parameters:
    ///   - file: loophole.log, or nil to keep lines in memory only (the tests, the CLI).
    ///   - echo: also write each line to stderr (`loophole serve -v`).
    public init(file: URL?, echo: Bool = false) {
        self.file = file
        self.echo = echo
    }

    /// An event: the time, then the text.
    public func event(_ text: String) { raw("\(Self.timestamp(Date())) \(text)") }

    /// What needs a look: a file that can't be written, a key that can't be used, wrong enrollment codes.
    public func warning(_ text: String) { raw("\(Self.timestamp(Date())) WARNING \(text)") }

    /// A line that carries its own time (the engine's).
    public func raw(_ line: String) {
        let clean = String(line.unicodeScalars.map { $0.value < 0x20 || $0.value == 0x7f ? " " : Character($0) })
        state.withLockedValue { s in
            s.ring.append(clean)
            if s.ring.count > Self.ringSize { s.ring.removeFirst(s.ring.count - Self.ringSize) }
        }
        if echo { FileHandle.standardError.write(Data((clean + "\n").utf8)) }
        guard file != nil else { return }
        queue.async { self.append(clean) }
    }

    /// The last `n` lines: from the file when there is one, else from memory.
    public func tail(_ n: Int) -> [String] {
        let n = max(0, min(n, 1000))
        if let file {
            queue.sync {}  // what was logged so far is on disk
            if let text = Self.tailText(of: file, bytes: 256 * 1024) {
                let lines = text.split(separator: "\n").map(String.init)
                return Array(lines.suffix(n))
            }
        }
        return state.withLockedValue { Array($0.ring.suffix(n)) }
    }

    /// Lines in memory: for the tests.
    public var recent: [String] { state.withLockedValue { $0.ring } }

    /// Waits for every line written so far to reach the file.
    public func flush() { queue.sync {} }

    // MARK: The file

    private func append(_ line: String) {
        guard let file else { return }
        let data = Data((line + "\n").utf8)
        state.withLockedValue { s in
            if s.handle == nil { s.handle = Self.open(file, size: &s.size) }
            if s.size + data.count > Self.maxBytes {
                try? s.handle?.close()
                s.handle = nil
                Self.rotate(file)
                s.handle = Self.open(file, size: &s.size)
            }
            guard let h = s.handle else { return }
            do {
                try h.write(contentsOf: data)
                s.size += data.count
            } catch {
                try? h.close()
                s.handle = nil
            }
        }
    }

    private static func open(_ file: URL, size: inout Int) -> FileHandle? {
        let fd = Darwin.open(file.path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return nil }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG else {
            Darwin.close(fd)
            return nil
        }
        size = Int(st.st_size)
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    private static func rotate(_ file: URL) {
        let path = file.path
        unlink(path + ".\(keep - 1)")
        for i in stride(from: keep - 2, through: 1, by: -1) { rename(path + ".\(i)", path + ".\(i + 1)") }
        rename(path, path + ".1")
    }

    static func tailText(of file: URL, bytes: Int) -> String? {
        let fd = Darwin.open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { return nil }
        let start = max(0, Int(st.st_size) - bytes)
        guard lseek(fd, off_t(start), SEEK_SET) >= 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: Int(st.st_size) - start)
        let n = Darwin.read(fd, &buffer, buffer.count)
        guard n >= 0 else { return nil }
        var text = String(decoding: buffer[..<n], as: UTF8.self)
        if start > 0, let nl = text.firstIndex(of: "\n") { text = String(text[text.index(after: nl)...]) }
        return text
    }

    static func timestamp(_ date: Date) -> String {
        date.formatted(.iso8601.year().month().day().time(includingFractionalSeconds: true))
    }
}
