// The live readings behind a `NetworkSnapshot`: getifaddrs, SystemConfiguration and the routing table in process,
// `ipconfig getsummary` as a subprocess (docs/DESIGN.md 4: on some releases, 26.6 among them, it shows the SSID without
// Location permission, even sandboxed; others redact it), and CoreWLAN in process, on the main thread, for a Wi-Fi name
// ipconfig hides, once Location allows it (WiFiName.swift). Thin on purpose: the decisions are in
// NetworkClassifier.swift, WiFiName.swift and SLLCore, tested over fixtures. Copied from smgw's SMGNet/SystemNetworkSource.swift, without the VPN services' state (SCNetworkConnection).

import Darwin
import Foundation
import SLLCore
import SystemConfiguration

/// Where snapshots come from: the system, or a test.
public protocol NetworkSource: Sendable {
    /// Reads everything now. Never throws: what can't be read is recorded as such, and classified as untrusted.
    func snapshot() -> NetworkSnapshot
}

public struct SystemNetworkSource: NetworkSource {
    public static let ipconfig = "/usr/sbin/ipconfig"

    public var runner: any CommandRunning
    /// Per `ipconfig getsummary`; it answers in a few milliseconds.
    public var ipconfigTimeout: TimeInterval
    /// Core Location, consulted only when ipconfig hides a Wi-Fi network's name; nil: a hidden name stays hidden.
    public var location: (any LocationAccess)?
    /// Where a hidden name is read once Location allows it.
    public var wifi: any WiFiReader

    public init(
        runner: any CommandRunning = SystemCommandRunner(), ipconfigTimeout: TimeInterval = 5,
        location: (any LocationAccess)? = nil, wifi: any WiFiReader = MainThreadWiFiReader(CoreWLANReader())
    ) {
        self.runner = runner
        self.ipconfigTimeout = ipconfigTimeout
        self.location = location
        self.wifi = wifi
    }

    public func snapshot() -> NetworkSnapshot {
        let interfaces = Self.interfaceAddresses()
        let ports = HardwarePorts.system()
        var summaries: [String: Result<IPConfigSummary, ObservationFailure>] = [:]
        for i in interfaces where NetworkClassifier.needsSummary(i, hardwarePorts: ports) {
            summaries[i.bsdName] = summary(of: i.bsdName)
        }
        // A Wi-Fi network's name ipconfig hides: read in process where Location allows, Location asked for if needed.
        summaries = WiFiNames.resolve(summaries, interfaces: interfaces, location: location, wifi: wifi)
        // The routers' hardware addresses, only when there's a network to read them for: one store read, one sysctl.
        let any = !summaries.isEmpty
        return NetworkSnapshot(
            interfaces: interfaces, hardwarePorts: ports, summaries: summaries,
            services: any ? RouterHardwareAddress.services() : [], linkLayer: any ? RouterHardwareAddress.linkLayerEntries() : nil)
    }

    public func summary(of bsdName: String) -> Result<IPConfigSummary, ObservationFailure> {
        guard Self.isBSDName(bsdName) else { return .failure(ObservationFailure("not an interface name")) }
        do {
            let text = try runner.text(Self.ipconfig, ["getsummary", bsdName], timeout: ipconfigTimeout)
            return .success(try IPConfigSummary(parsing: text))
        } catch {
            return .failure(ObservationFailure("ipconfig getsummary: \(error)"))
        }
    }

    /// Lowercase letters then digits, at most 15 characters (IFNAMSIZ - 1): `en0`, `en8`, `utun4`. What may go into
    /// ipconfig's argv.
    static func isBSDName(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard (2...15).contains(u.count) else { return false }
        guard let firstDigit = u.firstIndex(where: { (0x30...0x39).contains($0) }), firstDigit > 0 else { return false }
        return u[..<firstDigit].allSatisfy { (0x61...0x7a).contains($0) }
            && u[firstDigit...].allSatisfy { (0x30...0x39).contains($0) }
    }

    /// Every interface getifaddrs lists, with its IPv4 addresses. Empty if getifaddrs fails, so nothing is trusted.
    public static func interfaceAddresses() -> [InterfaceAddresses] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var byName: [String: InterfaceAddresses] = [:]
        var order: [String] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let p = cursor {
            defer { cursor = p.pointee.ifa_next }
            guard let cName = p.pointee.ifa_name else { continue }
            let name = String(cString: cName)
            let flags = p.pointee.ifa_flags
            let up = flags & UInt32(IFF_UP) != 0 && flags & UInt32(IFF_RUNNING) != 0
            if byName[name] == nil {
                let index = if_nametoindex(cName)
                byName[name] = InterfaceAddresses(bsdName: name, index: index == 0 ? nil : index, isUp: up)
                order.append(name)
            }
            guard let sa = p.pointee.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET),
                Int(sa.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size
            else { continue }
            let address = inAddr(sa)
            // A netmask's sockaddr may be cut short (its sa_len covers only the non-zero bytes); a zero mask means
            // none, never 0.0.0.0/0, a subnet that would hold every address.
            let mask = p.pointee.ifa_netmask.map { inAddr($0) }.flatMap { $0.value == 0 ? nil : $0 }
            byName[name]?.ipv4.append(.init(address: address, mask: mask))
        }
        return order.compactMap { byName[$0] }
    }

    /// The four bytes of `sin_addr`, reading only within `sa_len`: bytes past it count as zero.
    private static func inAddr(_ sa: UnsafeMutablePointer<sockaddr>) -> IPv4Address {
        let length = Int(sa.pointee.sa_len)
        let raw = UnsafeRawPointer(sa)
        var value: UInt32 = 0
        for offset in 4..<8 {
            value = value << 8 | UInt32(offset < length ? raw.load(fromByteOffset: offset, as: UInt8.self) : 0)
        }
        return IPv4Address(value)
    }
}
