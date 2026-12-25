// `loophole selftest --sockets` (docs/DESIGN.md 3, 5, 10; docs/PLAN.md step 9): the checks that need real sockets,
// which a sandboxed session can't make. The user runs it in a terminal, as the installed binary, so the application
// firewall's entry is what's tested too. Nothing here touches the Secure Enclave, the keychain or the daemon: the TLS
// checks use throwaway keys. Adapted from smgw's SMGDaemon/Selftest.swift: a server CA and a device signer apart, the
// signer named in the CertificateRequest while the server certificate comes from the server CA.
//
//   1. the socket options: the kernel takes the listeners' and the connections' values
//   2. pinning: on each interface config.json's rules trust now, a listener through SLLNet's NIO factory, IP_BOUND_IF
//      read back after the bind
//   3. TLS on 127.0.0.1, against the real engine (the device signer named, a client certificate required), with
//      /usr/bin/openssl s_client, never a verifying NIO client:
//        - TLS 1.3 and 1.2: "Acceptable client certificate CA names" lists the device signer, and an enrolled identity
//          gets 200
//        - the server certificate is the server CA's and names 127.0.0.1 alone
//        - no identity, and an identity from the signer that isn't enrolled: no answer
//      In TLS 1.3 the names travel in the CertificateRequest's certificate_authorities extension, which macOS's
//      LibreSSL may not decode: then s_client says "No client certificate CA names sent" whatever the server sent,
//      and the check is inconclusive rather than failed. Spike B2 on the iPad (Safari's one-tap sheet under TLS 1.3)
//      settled it for the platform; this checks this build.

import Crypto
import Darwin
import Foundation
import NIOConcurrencyHelpers
import NIOCore
import NIOPosix
import NIOSSL
import SLLCerts
import SLLCore
import SLLNet
import SLLProxy
import X509

public enum Selftest {
    struct Check {
        enum Outcome: Equatable { case ok, failed, inconclusive }

        let name: String
        let outcome: Outcome
        let detail: String

        init(name: String, ok: Bool, detail: String) {
            self.init(name: name, outcome: ok ? .ok : .failed, detail: detail)
        }

        init(name: String, outcome: Outcome, detail: String) {
            self.name = name
            self.outcome = outcome
            self.detail = detail
        }
    }

    static let hostLabel = "Selftest"

    public static func run(io: CLIOutput) async -> ExitCode {
        var checks: [Check] = []
        checks += socketOptions()
        checks += await pinnedListeners()
        checks += await tls()
        return report(checks, io: io)
    }

    /// One line per check, then the tally. Exit 1 if any failed; an inconclusive one doesn't fail the run.
    static func report(_ checks: [Check], io: CLIOutput) -> ExitCode {
        for c in checks {
            let mark = switch c.outcome {
            case .ok: "ok    "
            case .failed: "FAIL  "
            case .inconclusive: "??    "
            }
            io.out(mark + c.name + (c.detail.isEmpty ? "" : ": \(c.detail)") + "\n")
        }
        let failed = checks.filter { $0.outcome == .failed }.count
        let unsure = checks.filter { $0.outcome == .inconclusive }.count
        var tally = failed == 0 ? "all \(checks.count - unsure) conclusive checks passed" : "\(failed) of \(checks.count) checks failed"
        if unsure > 0 { tally += ", \(unsure) inconclusive (??: read its line)" }
        io.out(tally + "\n")
        return failed == 0 ? .ok : .failure
    }

    // MARK: 1. Socket options

    static func socketOptions() -> [Check] {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return [Check(name: "socket options", ok: false, detail: "no socket: \(String(cString: strerror(errno)))")] }
        defer { close(fd) }
        guard let server = SocketOptions.server(interfaceIndex: if_nametoindex("lo0")) else {
            return [Check(name: "socket options", ok: false, detail: "lo0 has no interface index")]
        }
        let options = server + SocketOptions.child
        do {
            try SocketOptions.apply(options, to: fd)
        } catch {
            return [Check(name: "socket options", ok: false, detail: "\(error)")]
        }
        var wrong: [String] = []
        for o in options {
            guard let v = try? SocketOptions.read(o, from: fd) else {
                wrong.append("\(o.label) unreadable")
                continue
            }
            let boolean = o.name == SO_KEEPALIVE || o.name == TCP_NODELAY || o.name == SO_REUSEADDR
            if boolean ? v == 0 : v != o.value { wrong.append("\(o.label) reads \(v)") }
        }
        return [Check(
            name: "socket options (\(options.map(\.description).joined(separator: ", ")))", ok: wrong.isEmpty,
            detail: wrong.joined(separator: "; "))]
    }

    // MARK: 2. Pinned listeners

    /// The interfaces config.json's rules trust now, with an address and an index; none without a config.json.
    static func trustedInterfaces() -> (String?, [InterfaceObservation]) {
        guard let paths = try? StatePaths.forCurrentUser() else { return ("the state folder can't be found", []) }
        let config: Config
        do {
            guard let c = try StateStore(paths: paths).readConfig() else { return ("there's no config.json yet", []) }
            config = c
        } catch {
            return ("config.json can't be read: \(error)", [])
        }
        let observed = NetworkClassifier.observations(SystemNetworkSource().snapshot())
        let trusted = observed.filter { config.trust(of: $0).isTrusted && $0.ipv4 != nil && $0.index != nil }
        return (trusted.isEmpty ? "no interface is on a trusted network now" : nil, trusted)
    }

    static func pinnedListeners() async -> [Check] {
        let (why, trusted) = trustedInterfaces()
        guard !trusted.isEmpty else {
            return [Check(name: "pinned listeners", ok: true, detail: "skipped: \(why ?? "nothing to try")")]
        }
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let checks = await pinnedListeners(trusted, group: group)
        try? await group.shutdownGracefully()
        return checks
    }

    static func pinnedListeners(_ trusted: [InterfaceObservation], group: any EventLoopGroup) async -> [Check] {
        let factory = NIOListenerFactory(group: group) { channel, _ in channel.close() }
        var checks: [Check] = []
        for o in trusted {
            guard let address = o.ipv4, let index = o.index else { continue }
            let name = "a listener pinned to \(o.bsdName) at \(address)"
            guard let port = freePort(on: address) else {
                checks.append(Check(name: name, ok: false, detail: "no free port to try"))
                continue
            }
            let binding = Binding(service: .service("selftest"), port: port, interface: o.bsdName, interfaceIndex: index, address: address, ca: 1)
            do {
                // The factory reads IP_BOUND_IF back after the bind, and refuses a listener that isn't pinned.
                let listener = try await factory.open(binding, isWanted: { _ in true })
                await listener.close()
                checks.append(Check(name: name, ok: true, detail: "port \(port), IP_BOUND_IF \(index)"))
            } catch {
                checks.append(Check(name: name, ok: false, detail: "\(error)"))
            }
        }
        return checks
    }

    /// A port nobody listens on at `address` now (racy, but fine for a test), that a service could have.
    static func freePort(on address: IPv4Address) -> Int? {
        for _ in 0..<8 {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { return nil }
            defer { close(fd) }
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = 0
            addr.sin_addr.s_addr = in_addr_t(address.value.bigEndian)
            let ok = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            guard ok == 0 else { return nil }
            var out = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let got = withUnsafeMutablePointer(to: &out) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
            }
            guard got == 0 else { return nil }
            let port = Int(UInt16(bigEndian: out.sin_port))
            if Ports.isAllowedServicePort(port) { return port }
        }
        return nil
    }

    // MARK: 3. TLS, against the real engine

    struct Enrolled: DeviceAuthorizer {
        let fingerprint: CertificateFingerprint
        func authorization(forCertificateSHA256 f: CertificateFingerprint, at date: Date) -> DeviceAuthorization {
            f == fingerprint ? .authorized(DeviceIdentity(id: "selftest", name: "selftest")) : .unknown
        }
    }

    struct OK: LocalResponder {
        func respond(to request: LocalRequest, on eventLoop: any EventLoop) -> EventLoopFuture<LocalResponse> {
            eventLoop.makeSucceededFuture(LocalResponse(
                status: .ok, headers: ["Content-Type": "text/plain"], body: ByteBuffer(string: "loophole selftest ok\n")))
        }
    }

    static func tls() async -> [Check] {
        let folder: URL
        do {
            folder = try temporaryFolder()
        } catch {
            return [Check(name: "TLS", ok: false, detail: "no temporary folder: \(error)")]
        }
        defer { try? FileManager.default.removeItem(at: folder) }
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let checks = await tls(folder: folder, group: group)
        try? await group.shutdownGracefully()
        return checks
    }

    static func tls(folder: URL, group: any EventLoopGroup) async -> [Check] {
        do {
            // Throwaway keys, as the daemon's are made: a server CA naming 127.0.0.0/24, its server certificate for
            // 127.0.0.1, a device signer apart, an enrolled device and one the list doesn't know.
            let loopback = IPv4Address(127, 0, 0, 1)
            let ca = try ServerCA.create(
                record: CARecord(number: 1, ranges: [try IPv4CIDR("127.0.0.0/24")]), hostLabel: hostLabel, key: SoftwareSigningKey())
            let server = try ServerCertificates.issue(ca: ca, addresses: [loopback])
            let signer = try DeviceSigner.create(hostLabel: hostLabel, key: SoftwareSigningKey())
            let (deviceCert, deviceKey) = try device(signer, "selftest", folder: folder)
            let (strangerCert, strangerKey) = try device(signer, "stranger", folder: folder)

            let identity = GatewayTLSIdentity(
                certificateChain: [try NIOSSLCertificate(bytes: try server.certificate.derBytes(), format: .der)],
                privateKey: try NIOSSLPrivateKey(bytes: Array(server.privateKeyPEM.utf8), format: .pem),
                deviceSigner: signer.certificate)
            let enrolled = try Certificate(pemEncoded: try String(contentsOf: deviceCert, encoding: .utf8))
            let engine = GatewayEngine(authorizer: Enrolled(fingerprint: CertificateFingerprint(derBytes: try enrolled.derBytes())))
            let base = ListenerConfiguration(
                service: ServiceOptions(name: "selftest", listenPort: 1, target: .local(OK())), clientCertificates: .required,
                plainHTTP: .redirectToHTTPS, tls: identity)
            // The engine checks Host against the listening port, so bind first, then set it up for that port.
            let channel = try await ServerBootstrap(group: group)
                .childChannelInitializer { channel in
                    var c = base
                    c.service.listenPort = channel.localAddress?.port ?? 0
                    return channel.eventLoop.makeCompletedFuture { try engine.listener(c).configure(channel) }
                }
                .bind(host: "127.0.0.1", port: 0).get()
            defer { channel.close(promise: nil) }
            guard let port = channel.localAddress?.port else {
                return [Check(name: "TLS", ok: false, detail: "the test listener has no port")]
            }
            let signerName = Templates.deviceSigningCommonName(hostLabel: hostLabel)
            let tool = opensslVersion()
            var checks: [Check] = []
            for version in ["-tls1_3", "-tls1_2"] {
                let label = version == "-tls1_3" ? "TLS 1.3" : "TLS 1.2"
                let out = sClient(port: port, version: version, cert: deviceCert, key: deviceKey)
                checks.append(caNamesCheck(label: label, output: out, signerName: signerName, tool: tool))
                checks.append(Check(
                    name: "\(label): an enrolled identity gets an answer", ok: answered(out),
                    detail: answered(out) ? "" : "no 200" + tail(out)))
            }
            let presented = sClient(port: port, version: "-tls1_2", cert: deviceCert, key: deviceKey)
            checks.append(serverCertificateCheck(output: presented, address: loopback, caName: ca.certificate.commonName))
            let anonymous = sClient(port: port, version: "-tls1_3", cert: nil, key: nil)
            checks.append(Check(
                name: "no identity gets no answer (a certificate is required)", ok: !answered(anonymous),
                detail: answered(anonymous) ? "it got 200" : ""))
            let stranger = sClient(port: port, version: "-tls1_3", cert: strangerCert, key: strangerKey)
            checks.append(Check(
                name: "an identity from the device signer that isn't enrolled gets no answer", ok: !answered(stranger),
                detail: answered(stranger) ? "it got 200" : ""))
            return checks
        } catch {
            return [Check(name: "TLS", ok: false, detail: "\(error)")]
        }
    }

    /// A device certificate from `signer`, and its key, as PEM files for s_client.
    static func device(_ signer: DeviceSigner, _ name: String, folder: URL) throws -> (URL, URL) {
        let key = P256.Signing.PrivateKey()
        let certificate = try signer.issueDevice(name: name, publicKey: .init(key.publicKey))
        let certFile = folder.appendingPathComponent("\(name).pem")
        let keyFile = folder.appendingPathComponent("\(name)-key.pem")
        try StateFiles.writeAtomically(Data(try certificate.pem().utf8), to: certFile)
        try StateFiles.writeAtomically(Data(key.pemRepresentation.utf8), to: keyFile)
        return (certFile, keyFile)
    }

    static func answered(_ output: String) -> Bool { output.contains("HTTP/1.1 200") && output.contains("loophole selftest ok") }

    /// The certificate the listener presented: the server CA's, naming exactly the address connected to, and no DNS
    /// name. s_client prints it as PEM.
    static func serverCertificateCheck(output: String, address: IPv4Address, caName: String) -> Check {
        let name = "the server certificate is the server CA's and names \(address) alone"
        guard let begin = output.range(of: "-----BEGIN CERTIFICATE-----"),
            let end = output.range(of: "-----END CERTIFICATE-----", range: begin.upperBound..<output.endIndex),
            let cert = try? Certificate(pemEncoded: String(output[begin.lowerBound..<end.upperBound]))
        else { return Check(name: name, ok: false, detail: "s_client showed no certificate" + tail(output)) }
        let names = Templates.ipv4Names(of: cert) ?? []
        let issuer = cert.issuer.commonNames.first ?? "?"
        let ok = names == [address] && issuer == caName
        return Check(
            name: name, ok: ok,
            detail: ok ? "" : "it names \(names.map(\.description).joined(separator: ", ")), issued by \(issuer)")
    }

    /// Whether s_client saw the device signer named. Under TLS 1.3, with LibreSSL, no names at all after a handshake
    /// that got through is inconclusive: LibreSSL may not decode certificate_authorities, so its silence proves nothing.
    static func caNamesCheck(label: String, output: String, signerName: String, tool: String) -> Check {
        let name = "\(label): the CertificateRequest names the device signer (openssl s_client)"
        let names = caNames(output)
        if names.contains(where: { $0.contains(signerName) }) {
            return Check(name: name, ok: true, detail: "it saw \(names.joined(separator: "; "))")
        }
        if label == "TLS 1.3", names.isEmpty, answered(output), tool.hasPrefix("LibreSSL") {
            return Check(
                name: name, outcome: .inconclusive,
                detail: "\(tool)'s s_client reported no CA names, but it may not decode TLS 1.3's certificate_authorities "
                    + "extension. Safari settles it: the iPad's one-tap \"Use the certificate\" sheet means the names arrive")
        }
        return Check(
            name: name, ok: false,
            detail: names.isEmpty ? "openssl saw no CA names" + tail(output) : "it saw \(names.joined(separator: "; "))")
    }

    /// `openssl version`'s first line, e.g. "LibreSSL 3.3.6".
    static func opensslVersion() -> String {
        let out = (try? run("/usr/bin/openssl", ["version"], input: Data(), timeout: 5)) ?? ""
        return out.split(separator: "\n").first.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
    }

    /// `/usr/bin/openssl s_client` (root-owned LibreSSL), with an HTTP request on stdin.
    static func sClient(port: Int, version: String, cert: URL?, key: URL?) -> String {
        var arguments = ["s_client", "-connect", "127.0.0.1:\(port)", version, "-ign_eof"]
        if let cert, let key { arguments += ["-cert", cert.path, "-key", key.path] }
        let request = "GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\r\n"
        return (try? run("/usr/bin/openssl", arguments, input: Data(request.utf8), timeout: 20)) ?? ""
    }

    /// The lines after "Acceptable client certificate CA names", up to the next separator.
    static func caNames(_ output: String) -> [String] {
        let lines = output.split(separator: "\n").map(String.init)
        guard let start = lines.firstIndex(where: { $0.contains("Acceptable client certificate CA names") }) else { return [] }
        let after = ["---", "Client Certificate Types", "Server Temp Key", "Peer sign", "Requested Signature", "Shared Requested"]
        return Array(lines[(start + 1)...].prefix { line in !line.isEmpty && !after.contains { line.hasPrefix($0) } })
    }

    static func tail(_ output: String) -> String {
        let last = output.split(separator: "\n").suffix(3).joined(separator: " / ")
        return last.isEmpty ? "" : " (openssl: \(last))"
    }

    static func temporaryFolder() throws -> URL {
        let base = NSTemporaryDirectory()
        var template = Array((base + "loophole-selftest.XXXXXX").utf8CString)
        guard let made = mkdtemp(&template) else {
            throw StateFileError.io(base, String(cString: strerror(errno)))
        }
        return URL(fileURLWithPath: String(cString: made), isDirectory: true)
    }

    /// Runs a tool with `input` on stdin; its stdout and stderr together, as far as they came. After `timeout` (its
    /// output not closed, or it not exited), SIGTERM; after `grace` more, SIGKILL. Returns within `timeout` and three
    /// graces whatever the tool does: a child that ignores both signals, or a grandchild holding the pipe open, is left
    /// behind rather than waited for.
    static func run(_ path: String, _ arguments: [String], input: Data, timeout: TimeInterval, grace: TimeInterval = 2) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin"]
        let stdin = Pipe()
        let stdout = Pipe()
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stdout
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()
        try? stdin.fileHandleForWriting.write(contentsOf: input)
        try? stdin.fileHandleForWriting.close()
        let collected = NIOLockedValueBox(Data())
        let done = DispatchSemaphore(value: 0)
        let reader = stdout.fileHandleForReading
        DedicatedThread.start("the selftest's openssl") {
            while true {
                let chunk = reader.availableData
                if chunk.isEmpty { break }
                collected.withLockedValue { $0.append(chunk) }
            }
            done.signal()
        }
        let deadline = DispatchTime.now() + timeout
        if done.wait(timeout: deadline) == .timedOut || exited.wait(timeout: deadline) == .timedOut {
            process.terminate()
            if exited.wait(timeout: .now() + grace) == .timedOut {
                kill(process.processIdentifier, SIGKILL)
                _ = exited.wait(timeout: .now() + grace)
            }
            _ = done.wait(timeout: .now() + grace)
        }
        return String(decoding: collected.withLockedValue { $0 }, as: UTF8.self)
    }
}
