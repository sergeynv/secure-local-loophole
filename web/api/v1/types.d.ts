// Generated from schema.json by web/tools/gen-types.mjs: don't edit; run npm run types in web/.
// The admin API's bodies, v1 (docs/DESIGN.md 8), for the page's JSDoc types.

export type Action = {
  rules?: Array<Identifier>;
  rule?: Rule;
  new_ca?: NewCA;
  reused?: Array<number>;
  retired?: Array<number>;
  number?: number;
  message: string;
};

export type AddServiceRequest = {
  id?: Identifier;
  name: string;
  port: Port;
  enabled?: boolean;
  websocket?: boolean;
};

export type Algorithm = {
  oid: string;
  name: string;
};

export type Attribute = {
  oid: string;
  short?: string;
  name: string;
  value: string;
};

export type Backend = {
  connect: "ok" | "failed";
  at: Date;
};

export type CA = {
  number: number;
  name?: string;
  ranges: Array<Subnet>;
  retired: boolean;
  sha256?: SHA256;
  certificate?: CertificateID;
  not_after?: Date;
  rules: Array<Identifier>;
  server?: Server;
  problem?: string;
};

export type Candidate = {
  interface: string;
  label: string;
  kind: "wifi" | "ethernet";
  subnet: Subnet;
  rule?: Rule;
  problem?: string;
  warning?: string;
};

export type Certificate = {
  id: CertificateID;
  kind: "ca" | "server" | "signer" | "device";
  label: string;
  certificate: CertificateDetails;
};

export type CertificateDetails = {
  version: number;
  serial: string;
  signature_algorithm: Algorithm;
  issuer: Array<Array<Attribute>>;
  subject: Array<Array<Attribute>>;
  common_name?: string;
  validity: Validity;
  public_key: PublicKey;
  extensions: Array<Extension>;
  signature: string;
  fingerprints: Fingerprints;
  pem: string;
};

export type CertificateID = string;

export type ChangeServiceRequest = {
  name?: string;
  port?: Port;
  enabled?: boolean;
  websocket?: boolean;
};

export type Cover = {
  subnet: Subnet;
  ca: number;
  is_new: boolean;
};

export type Date = string;

export type Device = {
  id: DeviceID;
  name: string;
  model: "iPad" | "iPhone";
  sha256: SHA256;
  certificate: CertificateID;
  serial: string;
  enrolled: Date;
  not_after: Date;
  last_seen?: Date;
};

export type DeviceID = string;

export type EmptyRequest = Record<string, never>;

export type Error = {
  error: string;
  message: string;
  issues?: Array<string>;
};

export type Expose = {
  action: "add" | "edit" | "none";
  service?: Identifier;
  reason?: string;
};

export type Exposure = {
  targets: Array<Target>;
  wildcard_ports: Array<Holder>;
  claimed: Array<Holder>;
  port_range: Array<Port>;
  reserved: Array<Port>;
};

export type Extension = {
  oid: string;
  name: string;
  critical: boolean;
  value: ExtensionValue;
};

export type ExtensionValue = {
  kind: "basic-constraints";
  ca: boolean;
  path_length?: number;
} | {
  kind: "key-usage";
  usages: Array<string>;
} | {
  kind: "extended-key-usage";
  usages: Array<Usage>;
} | {
  kind: "subject-alternative-names";
  names: Array<GeneralName>;
} | {
  kind: "name-constraints";
  permitted: Array<GeneralName>;
  excluded: Array<GeneralName>;
} | {
  kind: "key-identifier";
  key_identifier: string;
} | {
  kind: "authority-key-identifier";
  key_identifier?: string;
  issuer?: Array<GeneralName>;
  serial?: string;
} | {
  kind: "unknown";
  hex: string;
} | {
  kind: "malformed";
  reason: string;
  hex: string;
};

export type Fingerprints = {
  sha256: SHA256;
  sha1: string;
};

export type GeneralName = {
  type: "dns" | "ip" | "ip-range" | "email" | "uri" | "directory" | "registered-id" | "other";
  value: string;
};

export type HardwareAddress = string;

export type Health = {
  state: "starting" | "ready" | "refused";
  reason?: string;
};

export type Holder = {
  port: Port;
  by: string;
  service?: Identifier;
};

export type Home = {
  port: Port;
  state: ServiceStatus;
};

export type IPv4 = string;

export type Identifier = string;

export type Interface = {
  bsd: string;
  kind: "wifi" | "ethernet" | "other" | "loopback";
  label: string;
  name?: string;
  address?: IPv4;
  subnet?: Subnet;
  ssid?: string;
  security?: string;
  router?: IPv4;
  router_mac?: HardwareAddress;
  network?: Identifier;
  trusted: boolean;
  reason: string;
  unusable?: string;
  ssid_hidden?: true;
  switched_off?: true;
};

export type Listener = {
  service: string;
  kind: "service" | "home" | "setup";
  address: IPv4;
  port: Port;
  interface: string;
  ca: number;
  status: "open" | "held" | "failed";
  reason?: string;
};

export type Location = {
  needed: boolean;
  status: "unknown" | "not_determined" | "authorized" | "denied" | "restricted" | "off";
  asked: boolean;
  asking: boolean;
};

export type LocationAnswer = {
  status: "unknown" | "not_determined" | "authorized" | "denied" | "restricted" | "off";
  message: string;
};

export type Log = {
  lines: Array<string>;
};

export type NameRequest = {
  name: string;
};

export type NewCA = {
  number: number;
  ranges: Array<Subnet>;
};

export type Port = number;

export type Proposal = {
  candidates: Array<Candidate>;
  chosen: Array<string>;
  subnets: Array<Subnet>;
  covers: Array<Cover>;
  new_ca?: NewCA;
  reused: Array<number>;
  refusal?: string;
  replace_offered: boolean;
  services: Array<ServiceRecord>;
  notes: Array<string>;
};

export type PublicKey = {
  algorithm: Algorithm;
  curve?: Algorithm;
  key_size?: number;
  spki_sha256: SHA256;
  bytes: string;
};

export type Reach = {
  families: Array<"4" | "6">;
  any: number;
  pinned: number;
  unknown: number;
};

export type RenameRequest = {
  id: Identifier;
};

export type ReplaceRequest = {
  subnets: Array<Subnet>;
};

export type Rule = {
  id: Identifier;
  kind: "wifi" | "ethernet";
  subnet: Subnet;
  ssid?: string;
  security?: string;
  router_in?: Subnet;
  router_mac?: HardwareAddress;
  server_in?: Subnet;
  dhcp_domain?: string;
  ca?: number;
  switched_off?: Array<string>;
};

export type SHA256 = string;

export type Server = {
  sha256: SHA256;
  certificate: CertificateID;
  addresses: Array<IPv4>;
  not_after: Date;
};

export type Service = {
  id: Identifier;
  name: string;
  port: Port;
  enabled: boolean;
  websocket: boolean;
  state: ServiceStatus;
  backend?: Backend;
};

export type ServiceRecord = {
  id: Identifier;
  name: string;
  port: Port;
  enabled: boolean;
  websocket: boolean;
};

export type ServiceStatus = {
  state: "off" | "live" | "waiting";
  addresses?: Array<IPv4>;
  reason?: string;
};

export type Setup = {
  address: IPv4;
  expires: Date;
  stage: "open" | "ca_downloaded" | "ca_trusted" | "redeemed" | "approved" | "profile_fetched" | "closed";
  wrong_codes: number;
  redeemed_by?: string;
  enrolled: boolean;
  closed?: string;
};

export type SetupAnswer = {
  started: true;
  address: IPv4;
  expires: Date;
} | {
  cancelled: true;
};

export type SetupRequest = {
  address?: IPv4;
};

export type Signer = {
  sha256: SHA256;
  certificate: CertificateID;
  not_after?: Date;
};

export type Socket = {
  port: Port;
  proto: "tcp" | "udp";
  family: "4" | "6" | "46";
  binding: "loopback" | "pinned" | "wildcard" | "address";
  address: string;
  pinned?: boolean;
  pinned_to?: string;
  interface?: string;
  process: string;
  pid: number;
  own: boolean;
  service?: string;
  upstream_of?: string;
  expose?: Expose;
  count: number;
};

export type SocketGroup = {
  kind: "wildcard" | "wildcard_pinned_unknown" | "interface" | "no_interface";
  key: string;
  interface?: Interface;
  listed?: boolean;
  count: number;
  own: number;
  reach?: Reach;
  unreadable?: number;
  subgroups: Array<SocketSubgroup>;
};

export type SocketSubgroup = {
  kind: "any4" | "any46" | "any6" | "address";
  key: string;
  address: string;
  count: number;
  own: number;
  sockets: Array<Socket>;
};

export type Sockets = {
  pinned_readable: boolean;
  problems: Array<string>;
  groups: Array<SocketGroup>;
  exposure: Exposure;
};

export type State = {
  generation: number;
  version: string;
  health: Health;
  notices: Array<string>;
  host_label?: string;
  home: Home;
  interfaces: Array<Interface>;
  rules: Array<Rule>;
  cas: Array<CA>;
  services: Array<Service>;
  listeners: Array<Listener>;
  devices: Array<Device>;
  setup?: Setup;
  device_signer?: Signer;
  location: Location;
};

export type Subnet = string;

export type SwitchRequest = {
  interface: string;
  on: boolean;
};

export type Target = {
  bsd: string;
  address: IPv4;
  interface?: Interface;
  taken: Array<Holder>;
};

export type TrustRequest = {
  interfaces: Array<string>;
  subnets: Array<Subnet>;
  ids?: Record<string, Identifier>;
};

export type Usage = {
  oid: string;
  name: string;
};

export type Validity = {
  not_before: Date;
  not_after: Date;
  days_left: number;
  state: "valid" | "expired" | "not-yet-valid";
};
