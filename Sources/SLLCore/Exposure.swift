// What listens where (docs/DESIGN.md 5), as a pure function: every service that's on, and the home page, at every
// address the Mac has on a trusted network where SLL isn't switched off, each presenting the certificate of the CA
// covering that address. Adapted from smgw's SMGCore/Exposure.swift: no grid of selectors, no source filter.
//
//     bindings = { (service, place) : service on } ∪ { (home, place) } ,
//     places   = trusted interfaces a CA covers, but those their rule has switched off
//
// The setup listener isn't in the plan: the daemon adds its one binding while a setup is open.

import Foundation

/// What a listener serves.
public enum ServiceRef: Hashable, Sendable, Comparable, CustomStringConvertible {
    case home
    case service(String)
    /// The setup listener, on 9171 at the QR's address: never in a plan. SLLNet's last check allows the reserved 9171
    /// for it alone, never on loopback (where 9171 is the admin page's).
    case setup

    public var description: String {
        switch self {
        case .home: return "home"
        case .service(let id): return "service \(id)"
        case .setup: return "setup"
        }
    }
}

/// One listener to open: a server on `address:port`, pinned to `interfaceIndex` with `IP_BOUND_IF`, presenting the
/// server certificate of CA `ca`.
public struct Binding: Hashable, Sendable, CustomStringConvertible {
    public let service: ServiceRef
    public let port: Int
    public let interface: String
    public let interfaceIndex: UInt32
    public let address: IPv4Address
    /// The number of the CA whose ranges hold `address`.
    public let ca: Int

    public init(service: ServiceRef, port: Int, interface: String, interfaceIndex: UInt32, address: IPv4Address, ca: Int) {
        self.service = service
        self.port = port
        self.interface = interface
        self.interfaceIndex = interfaceIndex
        self.address = address
        self.ca = ca
    }

    public var description: String { "\(service) on \(address):\(port) (\(interface))" }
}

/// A trusted interface that listeners open on.
public struct Place: Hashable, Sendable {
    public let interface: String
    public let index: UInt32
    public let address: IPv4Address
    /// The id of the rule that trusts it.
    public let network: String
    public let ca: Int
}

public enum ServiceState: Equatable, Sendable {
    /// Switched off.
    case off
    /// On, and listening at these addresses.
    case live([IPv4Address])
    /// On, but there's nothing to listen on right now, and why.
    case waiting(String)
}

public struct ExposurePlan: Equatable, Sendable {
    /// Every interface's trust now.
    public let trust: [String: TrustVerdict]
    /// The trusted interfaces listeners open on, by BSD name.
    public let places: [Place]
    /// Trusted interfaces nothing can open on, and why: no CA covers the address, or no index to pin to.
    public let unusable: [String: String]
    /// Trusted interfaces SLL is switched off on: trusted all the same, with nothing listening there.
    public let switchedOff: Set<String>
    /// The home page's and every service's state, by `ServiceRef`.
    public let states: [ServiceRef: ServiceState]
    /// The listener set.
    public let bindings: Set<Binding>

    public func state(of service: ServiceRef) -> ServiceState { states[service] ?? .off }
}

extension Config {
    /// The listeners to have open for these interfaces (what the network watcher sees now), and every service's
    /// state.
    public func exposurePlan(interfaces: [InterfaceObservation]) -> ExposurePlan {
        var trust: [String: TrustVerdict] = [:]
        var places: [Place] = []
        var unusable: [String: String] = [:]
        var switchedOff = Set<String>()
        for o in interfaces.sorted(by: { $0.bsdName < $1.bsdName }) {
            let verdict = self.trust(of: o)
            trust[o.bsdName] = verdict
            guard let network = verdict.networkID else { continue }
            if rule(id: network)?.isSwitchedOff(o.bsdName) == true {
                switchedOff.insert(o.bsdName)
                continue
            }
            guard let address = o.ipv4 else { continue }
            guard let index = o.index else {
                unusable[o.bsdName] = "it has no interface index to pin to"
                continue
            }
            guard let ca = ca(covering: address) else {
                unusable[o.bsdName] = "no CA names \(address): trust its network again, or replace the CAs"
                continue
            }
            places.append(Place(interface: o.bsdName, index: index, address: address, network: network, ca: ca.number))
        }

        var states: [ServiceRef: ServiceState] = [:]
        var bindings = Set<Binding>()
        let waiting = ServiceState.waiting(
            rules.isEmpty ? "no network is trusted yet"
                : switchedOff.isEmpty || !unusable.isEmpty ? "the Mac isn't on a trusted network now"
                : "SLL is switched off on every trusted interface")
        func plan(_ service: ServiceRef, port: Int) {
            guard !places.isEmpty else {
                states[service] = waiting
                return
            }
            states[service] = .live(places.map(\.address))
            for p in places {
                bindings.insert(
                    Binding(service: service, port: port, interface: p.interface, interfaceIndex: p.index, address: p.address, ca: p.ca))
            }
        }
        plan(.home, port: homePort)
        for s in services {
            if s.enabled { plan(.service(s.id), port: s.port) } else { states[.service(s.id)] = .off }
        }
        return ExposurePlan(
            trust: trust, places: places, unusable: unusable, switchedOff: switchedOff, states: states, bindings: bindings)
    }
}
