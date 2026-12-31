// What the admin page's API asks of the daemon (docs/DESIGN.md 8): the seam between SLLAdmin and SLLDaemon. Step 8
// adds the 9171 server, its router and guards (Host, loopback, the peer a process of this user, CSRF, Origin) and the
// peer lookup; they call the daemon only through this protocol, so the API's tests can drive a fake in memory. Adapted
// from smgw's SMGLocalAPI/LocalGateway.swift: typed answers instead of encoded bytes, so the wire format (web/api/v1)
// is decided in one place, step 8's.
//
// Every action is answered within a bound, whatever the keychain, the network or the setup app do: the daemon runs
// blocking work on threads of its own, with deadlines.

import Foundation
import SLLCore
import SLLNet

/// What the daemon decided about a request: the HTTP status the API answers with, a stable code, and words for the
/// page.
public struct AdminRefusal: Error, Equatable, Sendable, CustomStringConvertible {
    /// 404 (no such thing), 409 (the state moved on, or it's in use), 422 (refused as asked), 500, 503 (not ready).
    public let status: Int
    /// Stable, for the page's code: `no-device`, `changed`, `refused`, `in-use`, `not-ready`, …
    public let code: String
    public let message: String
    /// Every problem, when there are several (a config that wouldn't validate).
    public let issues: [String]

    public init(_ status: Int, _ code: String, _ message: String, issues: [String] = []) {
        self.status = status
        self.code = code
        self.message = message
        self.issues = issues
    }

    public var description: String { "\(status) \(code): \(message)" }
}

public typealias AdminResult<T: Sendable> = Result<T, AdminRefusal>

public protocol AdminGateway: Sendable {
    /// `GET /api/v1/state`: everything the page shows, with a generation that moves only when something changed
    /// (the `ETag`).
    func state() async -> GatewayState
    /// `GET /api/v1/networks/proposal`: what trusting these interfaces would do now; nil means every one that can be.
    func networksProposal(interfaces: [String]?) async -> TrustProposal
    /// `POST /api/v1/networks/trust`: confirm, with the subnets the page showed. 409 if the Mac reports others now.
    func trustNetworks(_ request: TrustRequest) async -> AdminResult<TrustOutcome>
    /// `POST /api/v1/networks/<id>/remove`: the rule goes; its CA stays.
    func removeRule(id: String) async -> AdminResult<RuleRemoved>
    /// `POST /api/v1/networks/<id>/rename`: the rule's id, and so every reference to it; no listener opens or closes,
    /// no CA, certificate or device changes. 422 for an id that isn't one or is the rule's already, 409 for one another
    /// rule has.
    func renameRule(id: String, to newID: String) async -> AdminResult<RuleRenamed>
    /// `POST /api/v1/networks/<id>/sll`: SLL on or off on one interface the rule trusts now. The trust doesn't change; off
    /// closes every listener there, and stays off, the Mac leaving and coming back included, until it's switched on. 409
    /// when that interface isn't on that rule now.
    func switchSLL(network id: String, interface bsd: String, on: Bool) async -> AdminResult<SLLSwitched>
    /// `POST /api/v1/cas/replace`: one new CA for these subnets, the CAs it covers retired. Explicit only.
    func replaceCAs(subnets: [IPv4CIDR]) async -> AdminResult<CAReplaced>
    /// `POST /api/v1/cas/<n>/remove`: only a CA no rule uses.
    func removeCA(number: Int) async -> AdminResult<CARemoved>
    /// `POST /api/v1/services`: on by default, as Expose makes it.
    func addService(_ service: Service) async -> AdminResult<Service>
    /// `POST /api/v1/services/<id>`.
    func changeService(id: String, _ change: ServiceChange) async -> AdminResult<Service>
    /// `POST /api/v1/services/<id>/remove`.
    func removeService(id: String) async -> AdminResult<Service>
    /// `POST /api/v1/devices/<id>/remove`: no Touch ID, no prompt, no queue: memory, then devices.json, then the
    /// device's connections closed.
    func removeDevice(id: DeviceID) async -> AdminResult<DeviceEntry>
    /// `POST /api/v1/devices/<id>/name`: for the page only.
    func renameDevice(id: DeviceID, to name: String) async -> AdminResult<DeviceEntry>
    /// `POST /api/v1/setup`: Touch ID in the setup app, then its QR window. Never answers with the code.
    func startSetup(address: IPv4Address?) async -> AdminResult<SetupStarted>
    /// `POST /api/v1/setup/cancel`.
    func cancelSetup() async -> AdminResult<SetupCancelled>
    /// `GET /api/v1/sockets`: the listening sockets, scanned now, on a thread of its own with a deadline.
    func sockets() async -> AdminResult<SocketTable>
    /// `GET /api/v1/log?n=`: the log's last lines, which hold no secrets.
    func logTail(_ n: Int) async -> [String]
    /// `GET /api/v1/certificates/<id>`: a certificate the daemon holds now, found by its kind and SHA-256, never by a
    /// path from the request; nil if it holds none such. Certificates only: no key is ever read for this.
    func certificate(_ id: CertificateID) async -> HeldCertificate?
    /// `POST /api/v1/location/request`: launches `loophole location-request` through LaunchServices, which asks macOS
    /// for Location (its prompt, on the Mac's screen), while a Wi-Fi network's name is hidden and Location hasn't been
    /// answered. 409 when it isn't needed, or when only System Settings can change the answer.
    func requestLocation() async -> AdminResult<LocationRequested>
}

// MARK: Certificates

/// A certificate's id on the API: its kind and its SHA-256, `ca-<64 hex>`, parsed strictly. The page builds it from
/// the state's fingerprints.
public struct CertificateID: Hashable, Sendable, CustomStringConvertible {
    public enum Kind: String, Sendable, CaseIterable {
        /// A server CA's certificate, the one each device trusts.
        case ca
        /// A CA's server certificate, which the listeners present.
        case server
        /// The device-signing issuer's: named in every CertificateRequest, never on a device.
        case signer
        /// An enrolled device's certificate.
        case device
    }

    public let kind: Kind
    public let sha256: SHA256Fingerprint

    public init(kind: Kind, sha256: SHA256Fingerprint) {
        self.kind = kind
        self.sha256 = sha256
    }

    /// Exactly `<kind>-<64 lowercase hex>`, or nil.
    public init?(_ text: String) {
        guard text.utf8.count <= 71, let dash = text.firstIndex(of: "-"),
            let kind = Kind(rawValue: String(text[..<dash]))
        else { return nil }
        let hex = String(text[text.index(after: dash)...])
        guard hex.utf8.count == 64, hex.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }),
            let sha = try? SHA256Fingerprint(hex: hex)
        else { return nil }
        self.kind = kind
        sha256 = sha
    }

    public var description: String { "\(kind.rawValue)-\(sha256.hex)" }
}

/// A certificate as the daemon holds it, for the certificate dialog.
public struct HeldCertificate: Equatable, Sendable {
    public let id: CertificateID
    /// What the page calls it: "CA 1", "CA 1's server certificate", "Device signing", "My iPad".
    public let label: String
    public let pem: String
    /// The file name a download gets: `sll-ca-1.pem`.
    public let filename: String

    public init(id: CertificateID, label: String, pem: String, filename: String) {
        self.id = id
        self.label = label
        self.pem = pem
        self.filename = filename
    }
}

// MARK: The state

/// Whether the daemon is serving, and if not, why: nothing is open on the network then.
public enum GatewayHealth: Equatable, Sendable {
    case starting
    case ready
    case refused(String)
}

/// One interface as the page lists it: what the watcher saw, its trust, and why nothing listens there if nothing does.
public struct InterfaceState: Equatable, Sendable {
    public let observation: InterfaceObservation
    public let trust: TrustVerdict
    /// The label's plain text, as InterfaceLabel words it.
    public let label: String
    /// A trusted interface nothing can open on, and why (no CA names its address, no index to pin to).
    public let unusable: String?
    /// Trusted, but SLL is switched off here: nothing listens on it.
    public let switchedOff: Bool
}

/// A server CA as the page lists it.
public struct CAState: Equatable, Sendable {
    public let record: CARecord
    /// Its certificate's CN and SHA-256, once loaded.
    public let name: String?
    public let fingerprint: SHA256Fingerprint?
    /// Until when its certificate is valid, once loaded.
    public let notAfter: Date?
    /// The rules whose subnets it covers: it can't be removed while there are any.
    public let rules: [String]
    /// Its server certificate now: SHA-256, the addresses it names, until when.
    public let server: ServerCertificateState?
    /// Why it isn't serving, if it isn't: its key or files can't be used, or its certificate can't be issued.
    public let problem: String?

    public init(
        record: CARecord, name: String?, fingerprint: SHA256Fingerprint?, notAfter: Date? = nil, rules: [String],
        server: ServerCertificateState?, problem: String?
    ) {
        self.record = record
        self.name = name
        self.fingerprint = fingerprint
        self.notAfter = notAfter
        self.rules = rules
        self.server = server
        self.problem = problem
    }
}

public struct ServerCertificateState: Equatable, Sendable {
    public let fingerprint: SHA256Fingerprint
    public let addresses: [IPv4Address]
    public let notAfter: Date

    public init(fingerprint: SHA256Fingerprint, addresses: [IPv4Address], notAfter: Date) {
        self.fingerprint = fingerprint
        self.addresses = addresses
        self.notAfter = notAfter
    }
}

/// One listener the plan wants, and how it is.
public struct ListenerState: Equatable, Sendable {
    public enum Status: Equatable, Sendable {
        case open
        /// Wanted, but not opened, and why: another app has the port, the scan failed, no certificate yet.
        case held(String)
        /// The bind or the pin failed.
        case failed(String)
    }

    public let binding: Binding
    public let status: Status

    public init(binding: Binding, status: Status) {
        self.binding = binding
        self.status = status
    }
}

/// How a service's last connect to its app on 127.0.0.1:<port> went, a device's request's: connected or not, and when
/// (whole seconds). In the daemon's memory only, since it started; never a probe of its own.
public struct BackendConnect: Equatable, Sendable {
    public let connected: Bool
    public let at: Date

    public init(connected: Bool, at: Date) {
        self.connected = connected
        self.at = at
    }
}

public struct ServiceView: Equatable, Sendable {
    public let service: Service
    public let state: ServiceState
    /// Its last connect to its app since the daemon started; nil before its first.
    public var backend: BackendConnect?

    public init(service: Service, state: ServiceState, backend: BackendConnect? = nil) {
        self.service = service
        self.state = state
        self.backend = backend
    }
}

public struct GatewayState: Equatable, Sendable {
    /// Moves whenever anything below changes.
    public var generation: UInt64
    public var health: GatewayHealth
    /// What the page says above everything: "Trust a network to start", a file that can't be written.
    public var notices: [String]
    public var hostLabel: String?
    public var homePort: Int
    public var home: ServiceState
    public var interfaces: [InterfaceState]
    public var rules: [NetworkRule]
    public var cas: [CAState]
    public var services: [ServiceView]
    public var listeners: [ListenerState]
    public var devices: [DeviceEntry]
    /// The open setup's progress, as the page shows it: never the code.
    public var setup: SetupStatus?
    /// The device-signing issuer's SHA-256, once it's loaded: for the certificate dialog.
    public var deviceSigner: SHA256Fingerprint?
    /// Until when its certificate is valid.
    public var deviceSignerNotAfter: Date?
    /// Location for the app, which shows a Wi-Fi network's name macOS hides otherwise.
    public var location: LocationState

    public init(
        generation: UInt64 = 0, health: GatewayHealth = .starting, notices: [String] = [], hostLabel: String? = nil,
        homePort: Int = Ports.home, home: ServiceState = .off, interfaces: [InterfaceState] = [],
        rules: [NetworkRule] = [], cas: [CAState] = [], services: [ServiceView] = [], listeners: [ListenerState] = [],
        devices: [DeviceEntry] = [], setup: SetupStatus? = nil, deviceSigner: SHA256Fingerprint? = nil,
        deviceSignerNotAfter: Date? = nil, location: LocationState = LocationState()
    ) {
        self.generation = generation
        self.health = health
        self.notices = notices
        self.hostLabel = hostLabel
        self.homePort = homePort
        self.home = home
        self.interfaces = interfaces
        self.rules = rules
        self.cas = cas
        self.services = services
        self.listeners = listeners
        self.devices = devices
        self.setup = setup
        self.deviceSigner = deviceSigner
        self.deviceSignerNotAfter = deviceSignerNotAfter
        self.location = location
    }
}

/// Location, as the page shows it (docs/DESIGN.md 4): whether a Wi-Fi network's name is hidden, so that Location
/// would show it, and what macOS says about Location for the app.
public struct LocationState: Equatable, Sendable {
    /// A Wi-Fi interface that's up has its network's name hidden from the daemon.
    public var needed: Bool
    /// `unknown` until a name was first hidden: Core Location isn't consulted before.
    public var status: LocationAuthorization
    /// The page's Ask for Location launched the request during this run.
    public var asked: Bool
    /// The request runs now: macOS's prompt may be on the Mac's screen.
    public var asking: Bool

    public init(
        needed: Bool = false, status: LocationAuthorization = .unknown, asked: Bool = false, asking: Bool = false
    ) {
        self.needed = needed
        self.status = status
        self.asked = asked
        self.asking = asking
    }
}

/// What asking for Location did.
public struct LocationRequested: Equatable, Sendable {
    /// The authorization as known when the answer was made: the prompt's answer shows in the state later.
    public let status: LocationAuthorization
    public let message: String

    public init(status: LocationAuthorization, message: String) {
        self.status = status
        self.message = message
    }
}

extension InterfaceState {
    public init(observation: InterfaceObservation, trust: TrustVerdict, unusable: String?, switchedOff: Bool = false) {
        self.observation = observation
        self.trust = trust
        self.label = InterfaceLabel.text(InterfaceFacts(observation, trust))
        self.unusable = unusable
        self.switchedOff = switchedOff
    }
}

/// A setup's progress for the page (docs/DESIGN.md 6): never the code.
public struct SetupStatus: Equatable, Sendable {
    public enum Stage: String, Sendable {
        /// `redeemed`: waiting for the setup window's Approve; `approved`: the device listed, its profile waiting.
        case open, caDownloaded = "ca_downloaded", caTrusted = "ca_trusted", redeemed, approved
        case profileFetched = "profile_fetched", closed
    }

    public let address: IPv4Address
    public let expires: Date
    public let stage: Stage
    public let wrongCodes: Int
    /// Who redeemed the code: the name typed on the device, its model, its address.
    public let redeemedBy: String?
    /// Whether the new certificate has made its first request.
    public let enrolled: Bool
    /// Why it closed, once it has.
    public let closed: String?

    public init(
        address: IPv4Address, expires: Date, stage: Stage, wrongCodes: Int, redeemedBy: String?, enrolled: Bool,
        closed: String?
    ) {
        self.address = address
        self.expires = expires
        self.stage = stage
        self.wrongCodes = wrongCodes
        self.redeemedBy = redeemedBy
        self.enrolled = enrolled
        self.closed = closed
    }
}

// MARK: Trusting networks (docs/DESIGN.md 4)

/// An interface Trust a network lists: a Wi-Fi or Ethernet interface with an address, not trusted yet.
public struct TrustCandidate: Equatable, Sendable {
    public let interface: String
    public let label: String
    public let kind: NetworkKind
    public let subnet: IPv4CIDR
    /// The rule confirming would add, read from what the interface reports; nil when it can't be trusted.
    public let rule: NetworkRule?
    /// Why it can't be trusted: an open Wi-Fi, no SSID, no router or its hardware address not known yet, a subnet wider
    /// than /16.
    public let problem: String?
    /// What to know before trusting it (an Ethernet rule's limits).
    public let warning: String?

    public init(
        interface: String, label: String, kind: NetworkKind, subnet: IPv4CIDR, rule: NetworkRule?, problem: String?,
        warning: String?
    ) {
        self.interface = interface
        self.label = label
        self.kind = kind
        self.subnet = subnet
        self.rule = rule
        self.problem = problem
        self.warning = warning
    }
}

/// What confirming a trust step would do now, shown before the user confirms.
public struct TrustProposal: Equatable, Sendable {
    public struct Cover: Equatable, Sendable {
        public let subnet: IPv4CIDR
        public let ca: Int
        /// The CA is new: each device installs its profile once.
        public let isNew: Bool

        public init(subnet: IPv4CIDR, ca: Int, isNew: Bool) {
            self.subnet = subnet
            self.ca = ca
            self.isNew = isNew
        }
    }

    public let candidates: [TrustCandidate]
    /// The interfaces the plan below is for.
    public let chosen: [String]
    /// Their subnets, as the confirmation must carry them.
    public let subnets: [IPv4CIDR]
    public let covers: [Cover]
    /// The new CA's number and ranges, if confirming makes one.
    public let newCA: CARecord?
    public let reused: [Int]
    /// Why confirming would be refused, if it would.
    public let refusal: String?
    /// The refusal can be answered only by replacing the CAs.
    public let replaceOffered: Bool
    /// The services that will answer on these networks once trusted (on, with their ports).
    public let services: [Service]
    /// The dialog's sentences, in order.
    public let notes: [String]

    public init(
        candidates: [TrustCandidate], chosen: [String], subnets: [IPv4CIDR], covers: [Cover], newCA: CARecord?,
        reused: [Int], refusal: String?, replaceOffered: Bool, services: [Service], notes: [String]
    ) {
        self.candidates = candidates
        self.chosen = chosen
        self.subnets = subnets
        self.covers = covers
        self.newCA = newCA
        self.reused = reused
        self.refusal = refusal
        self.replaceOffered = replaceOffered
        self.services = services
        self.notes = notes
    }
}

/// The confirmation: the interfaces ticked and the subnets the page showed for them.
public struct TrustRequest: Equatable, Sendable {
    public let interfaces: [String]
    public let subnets: [IPv4CIDR]
    /// The id chosen for each new rule, by its interface's name; an interface not here gets the id the proposal
    /// suggested.
    public let ids: [String: String]

    public init(interfaces: [String], subnets: [IPv4CIDR], ids: [String: String] = [:]) {
        self.interfaces = interfaces
        self.subnets = subnets
        self.ids = ids
    }
}

public struct TrustOutcome: Equatable, Sendable {
    /// The rules added, by id.
    public let rules: [String]
    public let newCA: CARecord?
    public let reused: [Int]
    public let message: String

    public init(rules: [String], newCA: CARecord?, reused: [Int], message: String) {
        self.rules = rules
        self.newCA = newCA
        self.reused = reused
        self.message = message
    }
}

public struct RuleRemoved: Equatable, Sendable {
    public let rule: NetworkRule
    public let message: String

    public init(rule: NetworkRule, message: String) {
        self.rule = rule
        self.message = message
    }
}

public struct RuleRenamed: Equatable, Sendable {
    /// Its id until now.
    public let from: String
    /// The rule, under its new id.
    public let rule: NetworkRule
    /// The active CA whose ranges hold its subnet.
    public let ca: Int?
    public let message: String

    public init(from: String, rule: NetworkRule, ca: Int?, message: String) {
        self.from = from
        self.rule = rule
        self.ca = ca
        self.message = message
    }
}

public struct SLLSwitched: Equatable, Sendable {
    /// The rule, with the interfaces SLL is switched off on now.
    public let rule: NetworkRule
    /// The active CA whose ranges hold its subnet.
    public let ca: Int?
    public let message: String

    public init(rule: NetworkRule, ca: Int?, message: String) {
        self.rule = rule
        self.ca = ca
        self.message = message
    }
}

public struct CAReplaced: Equatable, Sendable {
    public let newCA: CARecord
    public let retired: [Int]
    /// Says plainly that every device must install the new profile before those addresses work again.
    public let message: String

    public init(newCA: CARecord, retired: [Int], message: String) {
        self.newCA = newCA
        self.retired = retired
        self.message = message
    }
}

public struct CARemoved: Equatable, Sendable {
    public let number: Int
    public let message: String

    public init(number: Int, message: String) {
        self.number = number
        self.message = message
    }
}

/// A service's change: only the fields given.
public struct ServiceChange: Equatable, Sendable {
    public var name: String?
    public var port: Int?
    public var enabled: Bool?
    public var websocket: Bool?

    public init(name: String? = nil, port: Int? = nil, enabled: Bool? = nil, websocket: Bool? = nil) {
        self.name = name
        self.port = port
        self.enabled = enabled
        self.websocket = websocket
    }
}

public struct SetupStarted: Equatable, Sendable {
    public let address: IPv4Address
    public let expires: Date

    public init(address: IPv4Address, expires: Date) {
        self.address = address
        self.expires = expires
    }
}

public struct SetupCancelled: Equatable, Sendable {
    public init() {}
}

