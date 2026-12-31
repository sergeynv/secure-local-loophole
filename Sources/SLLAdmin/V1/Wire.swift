// The admin API's JSON (docs/DESIGN.md 8): every answer of /api/v1, built from the typed answers of `AdminGateway` in
// one place, so the bytes the tests check against web/api/v1/schema.json are the bytes served. Adapted from smgw's
// SMGDaemon/GatewayView.swift (StateView) and SMGLocalAPI/APIReply.swift, much smaller: no grid, no approver, no
// leaves per address, no socket table in the state.
//
// Keys are snake_case (the encoder converts), dates ISO 8601 in whole seconds, absent values left out. The state's
// JSON is a pure function of the `GatewayState`, never of the clock, so its generation can be its ETag: whatever
// depends on the time (a device's certificate running out) the page works out from the dates.

import Foundation
import SLLCerts
import SLLCore
import SLLNet

public enum Wire {
    public static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        e.dateEncodingStrategy = .iso8601
        e.keyEncodingStrategy = .convertToSnakeCase
        return e
    }()

    public static func encode(_ value: some Encodable) -> Data {
        (try? encoder.encode(value)) ?? Data("{}".utf8)
    }

    /// `{error, message, issues?}`: one shape for every refusal.
    public struct Failure: Encodable, Equatable, Sendable {
        public let error: String
        public let message: String
        public let issues: [String]?

        public init(error: String, message: String, issues: [String]? = nil) {
            self.error = error
            self.message = message
            self.issues = issues?.isEmpty == false ? issues : nil
        }

        public init(_ refusal: AdminRefusal) {
            self.init(error: refusal.code, message: refusal.message, issues: refusal.issues)
        }
    }
}

// MARK: GET /api/v1/state

public struct StateWire: Encodable, Sendable {
    public struct Health: Encodable, Sendable {
        /// `starting`, `ready` or `refused`.
        let state: String
        /// Why nothing is open, when refused.
        let reason: String?
    }

    /// An interface the network watcher sees, with the facts its label is made of (the rule shared with the page,
    /// web/fixtures/v1/labels.json) and its trust.
    public struct Interface: Encodable, Sendable {
        let bsd: String
        /// `wifi`, `ethernet`, `other`; `loopback` in the sockets' tree.
        let kind: String
        /// The hardware port's name as macOS gives it; "" for none.
        let label: String
        /// `label` without a trailing "(<bsd>)", or SLL's own word for one macOS doesn't name.
        let name: String?
        let address: String?
        let subnet: String?
        let ssid: String?
        let security: String?
        let router: String?
        /// The router's hardware address, once macOS knows it.
        let routerMAC: String?
        /// The rule that trusts it now.
        let network: String?
        let trusted: Bool
        /// Why it is or isn't trusted, as a clause about it.
        let reason: String
        /// Trusted, but nothing can open on it, and why.
        let unusable: String?
        /// A Wi-Fi interface whose network's name macOS hides from the daemon: `location` says what would show it.
        let ssidHidden: Bool?
        /// Trusted, but SLL is switched off here: nothing listens on it. true or absent.
        let switchedOff: Bool?
    }

    /// Location for the app (docs/DESIGN.md 4).
    public struct Location: Encodable, Sendable {
        /// A Wi-Fi network's name is hidden now: Location would show it.
        let needed: Bool
        /// `unknown` (Core Location hasn't answered: not consulted, no name hidden yet, or no answer yet),
        /// `not_determined`, `authorized`, `denied`, `restricted`, `off`.
        let status: String
        /// The page's Ask for Location launched the request during this run.
        let asked: Bool
        /// The request runs now: macOS's prompt may be on the Mac's screen.
        let asking: Bool
    }

    /// A service's or home's state: `off`; `live` at these addresses; `waiting`, and why.
    public struct ServiceStatus: Encodable, Sendable, Hashable {
        let state: String
        let addresses: [String]?
        let reason: String?
    }

    public struct Home: Encodable, Sendable {
        let port: Int
        let state: ServiceStatus
    }

    /// A network rule as config.json holds it, and the CA covering its subnet.
    public struct Rule: Encodable, Sendable {
        let id: String
        let kind: String
        let subnet: String
        let ssid: String?
        let security: String?
        let routerIn: String?
        let routerMAC: String?
        let serverIn: String?
        let dhcpDomain: String?
        /// The interfaces SLL is switched off on while this rule trusts them, by BSD name; absent for none.
        let switchedOff: [String]?
        /// The active CA whose ranges hold its subnet.
        let ca: Int?
    }

    public struct Server: Encodable, Sendable {
        let sha256: String
        /// Its id for /api/v1/certificates.
        let certificate: String
        let addresses: [String]
        let notAfter: Date
    }

    public struct CA: Encodable, Sendable {
        let number: Int
        /// Its certificate's CN, once loaded: "Example MacBook Pro, SLL CA 1".
        let name: String?
        let ranges: [String]
        let retired: Bool
        let sha256: String?
        let certificate: String?
        /// Until when its certificate is valid, once loaded.
        let notAfter: Date?
        /// The rules whose subnets it covers: it can't be removed while there are any.
        let rules: [String]
        let server: Server?
        let problem: String?
    }

    public struct Service: Encodable, Sendable {
        let id: String
        let name: String
        let port: Int
        let enabled: Bool
        let websocket: Bool
        let state: ServiceStatus
        /// Its last connect to 127.0.0.1:<port>, a device's request's; absent before its first since the daemon
        /// started. The page weighs it against its own scan, the newer deciding whether anybody answers there.
        let backend: Backend?
    }

    /// `{connect: "ok" | "failed", at}`: only the TCP connect, never an HTTP status.
    public struct Backend: Encodable, Sendable {
        let connect: String
        let at: Date
    }

    public struct Listener: Encodable, Sendable {
        /// `home`, `setup`, or the service's id.
        let service: String
        /// `home`, `setup` or `service`.
        let kind: String
        let address: String
        let port: Int
        let interface: String
        let ca: Int
        /// `open`, `held` (wanted, not opened) or `failed`.
        let status: String
        let reason: String?
    }

    public struct Device: Encodable, Sendable {
        let id: String
        let name: String
        /// `iPad` or `iPhone`.
        let model: String
        let sha256: String
        let certificate: String
        let serial: String
        let enrolled: Date
        let notAfter: Date
        let lastSeen: Date?
    }

    public struct Setup: Encodable, Sendable {
        let address: String
        let expires: Date
        /// `open`, `ca_downloaded`, `ca_trusted`, `redeemed` (waiting for the setup window's Approve), `approved`,
        /// `profile_fetched`, `closed`.
        let stage: String
        let wrongCodes: Int
        let redeemedBy: String?
        let enrolled: Bool
        let closed: String?
    }

    public struct Signer: Encodable, Sendable {
        let sha256: String
        let certificate: String
        let notAfter: Date?
    }

    let generation: UInt64
    let version: String
    let health: Health
    let notices: [String]
    let hostLabel: String?
    let home: Home
    let interfaces: [Interface]
    let rules: [Rule]
    let cas: [CA]
    let services: [Service]
    let listeners: [Listener]
    let devices: [Device]
    let setup: Setup?
    let deviceSigner: Signer?
    let location: Location

    public init(_ s: GatewayState, version: String) {
        generation = s.generation
        self.version = version
        switch s.health {
        case .starting: health = Health(state: "starting", reason: nil)
        case .ready: health = Health(state: "ready", reason: nil)
        case .refused(let why): health = Health(state: "refused", reason: why)
        }
        notices = s.notices
        hostLabel = s.hostLabel
        home = Home(port: s.homePort, state: ServiceStatus(s.home))
        interfaces = s.interfaces.map(Interface.init)
        let covering: [String: Int] = Dictionary(
            s.cas.filter { !$0.record.retired }.flatMap { ca in ca.rules.map { ($0, ca.record.number) } },
            uniquingKeysWith: { a, _ in a })
        rules = s.rules.map { Rule($0, ca: covering[$0.id]) }
        cas = s.cas.map(CA.init)
        services = s.services.map(Service.init)
        listeners = s.listeners.map(Listener.init)
        devices = s.devices.map(Device.init)
        setup = s.setup.map(Setup.init)
        deviceSigner = s.deviceSigner.map {
            Signer(
                sha256: $0.hex, certificate: CertificateID(kind: .signer, sha256: $0).description,
                notAfter: s.deviceSignerNotAfter?.wholeSeconds)
        }
        location = Location(
            needed: s.location.needed, status: s.location.status.rawValue, asked: s.location.asked,
            asking: s.location.asking)
    }
}

extension StateWire.Interface {
    init(_ i: InterfaceState) {
        let o = i.observation
        let facts = InterfaceFacts(o, i.trust)
        self.init(
            bsd: o.bsdName, kind: o.kind.rawValue, label: o.label, name: facts.name, address: o.ipv4?.description,
            subnet: o.subnet?.description, ssid: o.ssid, security: o.security, router: o.router?.description,
            routerMAC: o.routerMAC?.description, network: i.trust.networkID, trusted: i.trust.isTrusted, reason: i.trust.reason,
            unusable: i.unusable, ssidHidden: o.ssidHidden ? true : nil,
            switchedOff: i.switchedOff ? true : nil)
    }
}

extension StateWire.ServiceStatus {
    init(_ s: ServiceState) {
        switch s {
        case .off: self.init(state: "off", addresses: nil, reason: nil)
        case .live(let addresses): self.init(state: "live", addresses: addresses.map(\.description), reason: nil)
        case .waiting(let why): self.init(state: "waiting", addresses: nil, reason: why)
        }
    }
}

extension StateWire.Rule {
    init(_ r: NetworkRule, ca: Int?) {
        self.init(
            id: r.id, kind: r.kind.rawValue, subnet: r.subnet.description, ssid: r.ssid, security: r.security,
            routerIn: r.routerIn?.description, routerMAC: r.routerMAC?.description, serverIn: r.serverIn?.description,
            dhcpDomain: r.dhcpDomain, switchedOff: r.switchedOff, ca: ca)
    }
}

extension StateWire.CA {
    init(_ c: CAState) {
        self.init(
            number: c.record.number, name: c.name, ranges: c.record.ranges.map(\.description), retired: c.record.retired,
            sha256: c.fingerprint?.hex, certificate: c.fingerprint.map { CertificateID(kind: .ca, sha256: $0).description },
            notAfter: c.notAfter?.wholeSeconds, rules: c.rules,
            server: c.server.map {
                StateWire.Server(
                    sha256: $0.fingerprint.hex, certificate: CertificateID(kind: .server, sha256: $0.fingerprint).description,
                    addresses: $0.addresses.map(\.description), notAfter: $0.notAfter.wholeSeconds)
            },
            problem: c.problem)
    }
}

extension StateWire.Service {
    init(_ v: ServiceView) {
        let s = v.service
        self.init(
            id: s.id, name: s.name, port: s.port, enabled: s.enabled, websocket: s.websocket,
            state: StateWire.ServiceStatus(v.state),
            backend: v.backend.map { StateWire.Backend(connect: $0.connected ? "ok" : "failed", at: $0.at.wholeSeconds) })
    }
}

extension StateWire.Listener {
    init(_ l: ListenerState) {
        let b = l.binding
        let (service, kind): (String, String) = {
            switch b.service {
            case .home: return ("home", "home")
            case .setup: return ("setup", "setup")
            case .service(let id): return (id, "service")
            }
        }()
        let (status, reason): (String, String?) = {
            switch l.status {
            case .open: return ("open", nil)
            case .held(let why): return ("held", why)
            case .failed(let why): return ("failed", why)
            }
        }()
        self.init(
            service: service, kind: kind, address: b.address.description, port: b.port, interface: b.interface, ca: b.ca,
            status: status, reason: reason)
    }
}

extension StateWire.Device {
    init(_ d: DeviceEntry) {
        self.init(
            id: d.id.rawValue, name: d.name, model: d.model, sha256: d.sha256.hex,
            certificate: CertificateID(kind: .device, sha256: d.sha256).description, serial: d.serial,
            enrolled: d.enrolled.wholeSeconds, notAfter: d.notAfter.wholeSeconds, lastSeen: d.lastSeen?.wholeSeconds)
    }
}

extension StateWire.Setup {
    init(_ s: SetupStatus) {
        self.init(
            address: s.address.description, expires: s.expires.wholeSeconds, stage: s.stage.rawValue,
            wrongCodes: s.wrongCodes, redeemedBy: s.redeemedBy, enrolled: s.enrolled, closed: s.closed)
    }
}

// MARK: Trusting networks

public struct ProposalWire: Encodable, Sendable {
    public struct Candidate: Encodable, Sendable {
        let interface: String
        /// The interface's label, as the log writes it: "Office Wi-Fi (en0 · Wi-Fi)".
        let label: String
        let kind: String
        let subnet: String
        /// The rule confirming adds; absent when it can't be trusted, and `problem` says why.
        let rule: StateWire.Rule?
        let problem: String?
        let warning: String?
    }

    public struct Cover: Encodable, Sendable {
        let subnet: String
        let ca: Int
        /// The CA is the new one: each device installs its profile once.
        let isNew: Bool
    }

    let candidates: [Candidate]
    /// The interfaces the plan below is for.
    let chosen: [String]
    /// Their subnets: the confirmation carries them back.
    let subnets: [String]
    let covers: [Cover]
    let newCA: NewCA?
    let reused: [Int]
    /// Why confirming would be refused.
    let refusal: String?
    /// The refusal can be answered only by replacing the CAs.
    let replaceOffered: Bool
    /// The services that will answer on these networks.
    let services: [ServiceRecord]
    /// The dialog's sentences, in order.
    let notes: [String]

    public init(_ p: TrustProposal) {
        candidates = p.candidates.map {
            Candidate(
                interface: $0.interface, label: $0.label, kind: $0.kind.rawValue, subnet: $0.subnet.description,
                rule: $0.rule.map { StateWire.Rule($0, ca: nil) }, problem: $0.problem, warning: $0.warning)
        }
        chosen = p.chosen
        subnets = p.subnets.map(\.description)
        covers = p.covers.map { Cover(subnet: $0.subnet.description, ca: $0.ca, isNew: $0.isNew) }
        newCA = p.newCA.map(NewCA.init)
        reused = p.reused
        refusal = p.refusal
        replaceOffered = p.replaceOffered
        services = p.services.map(ServiceRecord.init)
        notes = p.notes
    }
}

/// A CA's number and ranges, as an action names it.
public struct NewCA: Encodable, Sendable {
    let number: Int
    let ranges: [String]

    init(_ r: CARecord) {
        number = r.number
        ranges = r.ranges.map(\.description)
    }
}

/// A service as config.json holds it.
public struct ServiceRecord: Encodable, Sendable {
    let id: String
    let name: String
    let port: Int
    let enabled: Bool
    let websocket: Bool

    public init(_ s: Service) {
        id = s.id
        name = s.name
        port = s.port
        enabled = s.enabled
        websocket = s.websocket
    }
}

/// What an action says it did.
public struct ActionWire: Encodable, Sendable {
    /// `POST /api/v1/networks/trust`: the rules added.
    var rules: [String]? = nil
    /// `POST /api/v1/networks/<id>/remove`: the rule removed; `…/rename`: the rule, under its new id;
    /// `…/sll`: the rule, with the interfaces SLL is switched off on.
    var rule: StateWire.Rule? = nil
    var newCA: NewCA? = nil
    var reused: [Int]? = nil
    var retired: [Int]? = nil
    /// `POST /api/v1/cas/<n>/remove`.
    var number: Int? = nil
    let message: String

    public init(_ o: TrustOutcome) {
        rules = o.rules
        newCA = o.newCA.map(NewCA.init)
        reused = o.reused
        message = o.message
    }

    public init(_ r: RuleRemoved) {
        rule = StateWire.Rule(r.rule, ca: nil)
        message = r.message
    }

    public init(_ r: RuleRenamed) {
        rule = StateWire.Rule(r.rule, ca: r.ca)
        message = r.message
    }

    public init(_ r: SLLSwitched) {
        rule = StateWire.Rule(r.rule, ca: r.ca)
        message = r.message
    }

    public init(_ r: CAReplaced) {
        newCA = NewCA(r.newCA)
        retired = r.retired
        message = r.message
    }

    public init(_ r: CARemoved) {
        number = r.number
        message = r.message
    }
}

// MARK: Setup

public struct SetupWire: Encodable, Sendable {
    let started: Bool?
    let cancelled: Bool?
    let address: String?
    let expires: Date?

    public init(_ s: SetupStarted) {
        started = true
        cancelled = nil
        address = s.address.description
        expires = s.expires.wholeSeconds
    }

    public init(_: SetupCancelled) {
        started = nil
        cancelled = true
        address = nil
        expires = nil
    }
}

// MARK: Location

/// `POST /api/v1/location/request`: what asking did.
public struct LocationWire: Encodable, Sendable {
    let status: String
    let message: String

    public init(_ r: LocationRequested) {
        status = r.status.rawValue
        message = r.message
    }
}

// MARK: The log, certificates

public struct LogWire: Encodable, Sendable {
    let lines: [String]

    public init(lines: [String]) { self.lines = lines }
}

/// `GET /api/v1/certificates/<id>`: the certificate taken apart.
public struct CertificateWire: Encodable, Sendable {
    let id: String
    /// `ca`, `server`, `signer` or `device`.
    let kind: String
    let label: String
    let certificate: CertificateDetails

    public init(_ held: HeldCertificate, details: CertificateDetails) {
        id = held.id.description
        kind = held.id.kind.rawValue
        label = held.label
        certificate = details
    }
}
