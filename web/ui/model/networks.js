// @ts-check
// Networks and CAs (docs/DESIGN.md 4): a rule in words (a line for its card and for the trust dialog, fields for its
// Edit dialog), the interfaces that pass it now and those no rule trusts, the addresses SLL is live at now (each with its
// interface, its rule and the CAs whose server certificates it presents), what the trust dialog offers and sends, and the
// subnets Replace the CAs can choose from. The daemon reads every rule from the system and decides what confirming does (the proposal); this only words it
// and carries its subnets back. No DOM: the model tier tests this alone. Adapted from smgw's web/ui/model/networks.js:
// no rule is typed or staged here.

import { list } from "../lib/format.js";

/** At most this many subnets in one CA (docs/DESIGN.md 16), so in one Replace. */
export const REPLACE_MAX = 8;

/** A rule's id, as the daemon takes one (SLLCore's Identifier; schema.json's Identifier): lowercase letters, digits
 * and -, at most 32, starting with a letter or a digit. */
export const RULE_ID = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** What a rule's name may be, in words: the page calls a rule's id its name. */
export const RULE_ID_WORDS = "lowercase letters, digits and -, at most 32, starting with a letter or a digit";

/** Why `id` can't be the new name (id) of the rule `current`, or "" when it can, checked here before anything is sent
 * (the daemon checks again): it must be an id, and not another rule's. Its own is no change, so "" too; "" for a new
 * rule's, which has none yet. @param {string} id @param {string} current @param {any} state */
export function ruleIDProblem(id, current, state) {
  if (id === current) return "";
  if (!RULE_ID.test(id)) return "“" + id + "” can't be a rule's name: use " + RULE_ID_WORDS + ".";
  if (((state && state.rules) || []).some((/** @type {any} */ r) => r.id === id)) return "There's a rule " + id + " already: choose another name.";
  return "";
}

/** What the field for a rule's name says beneath it. */
export const RULE_NAME_HINT = RULE_ID_WORDS.charAt(0).toUpperCase() + RULE_ID_WORDS.slice(1)
  + ". Capitals and spaces become lowercase and - as you type.";

/** A rule's name as it's typed: spaces before it dropped, capitals lowercase, a space, tab or _ a -, so "Office Wi-Fi"
 * becomes "office-wi-fi" as it's typed. Anything else stays, for ruleIDProblem to explain. @param {string} v */
export const foldID = (v) => v.replace(/^\s+/, "").toLowerCase().replace(/[\s_]/g, "-");

/** Where Location is turned on for an app, in macOS's words. */
export const LOCATION_SETTINGS = "System Settings › Privacy & Security › Location Services";

/** Why a Wi-Fi interface's network has no name the page can show, in plain words, and what can be done, by the state's
 * `location` (docs/DESIGN.md 4): `ask` when asking can show macOS's prompt (Location never answered, or macOS hasn't
 * said yet) and no request runs, else nothing to click, and the words say where it's changed. Only for an interface
 * whose `ssid_hidden` is set. "Unknown" is never read as "not allowed": it's that macOS hasn't answered.
 * @param {any} location @returns {{text: string, ask: boolean}} */
export function hiddenName(location) {
  const status = (location && location.status) || "unknown";
  const why = "macOS hides this Wi-Fi's name until Secure Localhost Loophole may use Location.";
  const asking = !!(location && location.asking) && (status === "unknown" || status === "not_determined");
  if (asking) return { text: why + " macOS is asking on this Mac's screen: choose Allow there.", ask: false };
  switch (status) {
    case "authorized":
      return { text: "macOS hides this Wi-Fi's name, even though Secure Localhost Loophole may use Location.", ask: false };
    case "denied":
      return { text: why + " It's turned off: turn it on in " + LOCATION_SETTINGS + ".", ask: false };
    case "restricted":
      return { text: why + " It's restricted on this Mac, by a configuration profile or parental controls.", ask: false };
    case "off":
      return { text: why + " Location Services are off: turn them on in " + LOCATION_SETTINGS + ".", ask: false };
    case "not_determined":
      return { text: why + " It hasn't been allowed or refused yet.", ask: true };
    default:
      return { text: why + " macOS hasn't said yet whether it may.", ask: true };
  }
}

/** "10.20.40.1" for a /32, the block as it is otherwise. @param {string | undefined} cidr */
const host = (cidr) => (cidr || "").replace(/\/32$/, "");

/** What a Wi-Fi rule's security must hold, in words: `PSK|SAE` is WPA2 or WPA3 Personal, `8021X` is 802.1X.
 * @param {string | undefined} s */
export function securityWords(s) {
  if (!s) return "";
  if (s === "PSK|SAE" || s === "SAE|PSK") return "WPA2 or WPA3 Personal";
  return s.split("|").map((a) => (a === "8021X" ? "802.1X" : a === "PSK" ? "WPA2 Personal" : a === "SAE" ? "WPA3 Personal" : a)).join(" or ");
}

/** A Wi-Fi rule's security as people read it, for its card and its Edit dialog: `8021X` is 802.1X, `PSK|SAE` WPA2/WPA3 Personal,
 * `PSK` WPA2 Personal, `SAE` WPA3 Personal; anything else is its alternatives as stored, "A or B".
 * @param {string | undefined} s */
export function securityName(s) {
  if (!s) return "";
  if (s === "PSK|SAE" || s === "SAE|PSK") return "WPA2/WPA3 Personal";
  if (s === "8021X") return "802.1X";
  if (s === "PSK") return "WPA2 Personal";
  if (s === "SAE") return "WPA3 Personal";
  return s.split("|").join(" or ");
}

/** A field of a rule's network, as YAML would write it: a key and its value, or a key and the fields beneath it.
 * @typedef {{key: string, value?: string, fields?: RuleField[]}} RuleField */

/** A rule's network as fields, for its Edit dialog: its kind, and beneath it what it pins, first its subnet, one of
 * its conditions like the rest. Wi-Fi: then the SSID and the security. Ethernet (IPv4): then the router, its IP address
 * (a /32 as the bare address, a wider block as written) and its hardware address when the rule pins it; an older rule's
 * DHCP server; the DHCP domain when the rule has one. @param {any} r @returns {RuleField} */
export function ruleFields(r) {
  /** @type {RuleField[]} */
  const fields = r.subnet ? [{ key: "Subnet", value: r.subnet }] : [];
  if (r.kind === "wifi") {
    if (r.ssid) fields.push({ key: "SSID", value: r.ssid });
    if (r.security) fields.push({ key: "Security", value: securityName(r.security) });
    return { key: "Wi-Fi", fields };
  }
  /** @type {RuleField[]} */
  const router = [];
  if (r.router_in) router.push({ key: "IP address", value: host(r.router_in) });
  if (r.router_mac) router.push({ key: "Hardware address", value: r.router_mac });
  if (router.length) fields.push({ key: "Router", fields: router });
  if (r.server_in) fields.push({ key: "DHCP server", value: host(r.server_in) });
  if (r.dhcp_domain) fields.push({ key: "DHCP domain", value: r.dhcp_domain });
  return { key: "Ethernet (IPv4)", fields };
}

/** A rule in words: "Wi-Fi “Office Wi-Fi”, 802.1X", "Ethernet, router 10.20.40.1 (aa:bb:cc:dd:ee:ff), domain
 * office.example": the router, and its hardware address when the rule pins it. An older rule's DHCP server too,
 * "DHCP server 10.20.40.2". @param {any} r */
export function ruleWhat(r) {
  if (r.kind === "wifi") return "Wi-Fi “" + (r.ssid || "") + "”" + (r.security ? ", " + securityWords(r.security) : "");
  const parts = ["Ethernet"];
  const mac = r.router_mac ? " (" + r.router_mac + ")" : "";
  if (r.router_in) parts.push((r.router_in.endsWith("/32") ? "router " : "router in ") + host(r.router_in) + mac);
  else if (mac) parts.push("router" + mac);
  if (r.server_in) parts.push((r.server_in.endsWith("/32") ? "DHCP server " : "DHCP server in ") + host(r.server_in));
  if (r.dhcp_domain) parts.push("domain " + r.dhcp_domain);
  return parts.join(", ");
}

/** A rule in a line, under its id on its card: what a network must be to pass it, "Wi-Fi “Office Wi-Fi”, 802.1X
 * security, subnet 10.20.30.0/23", "Ethernet with router 10.20.40.1, subnet 10.20.40.0/23". The rest of what it pins is
 * in its Edit dialog. @param {any} r */
export function ruleLine(r) {
  const what = r.kind === "wifi"
    ? ["Wi-Fi “" + (r.ssid || "") + "”", r.security ? securityName(r.security) + " security" : ""]
    : [!r.router_in ? "Ethernet" : r.router_in.endsWith("/32") ? "Ethernet with router " + host(r.router_in) : "Ethernet with a router in " + r.router_in];
  return [...what, "subnet " + r.subnet].filter(Boolean).join(", ");
}

/** The security an interface reports, as people read it: ipconfig's `WPA2_8021X` is 802.1X, `WPA2_PSK` WPA2 Personal,
 * `WPA3_SAE` WPA3 Personal; anything else as reported. @param {string | undefined} s */
export function reportedSecurity(s) {
  if (!s) return "";
  if (s.includes("8021X")) return "802.1X";
  if (s.includes("SAE")) return "WPA3 Personal";
  if (s.includes("PSK")) return "WPA2 Personal";
  return s;
}

/** The interfaces a rule trusts now: those that pass it. @param {any} r @param {any} state @returns {any[]} */
export function interfacesOn(r, state) {
  return ((state && state.interfaces) || []).filter((/** @type {any} */ i) => i.trusted && i.network === r.id);
}

/** An IPv4 address as a number, for sorting. @param {string} a */
const ipNumber = (a) => a.split(".").reduce((n, o) => n * 256 + (Number(o) || 0), 0);

/** Whether an IPv4 address is in a block, "10.20.30.0/23". @param {string} address @param {string} cidr */
export function inSubnet(address, cidr) {
  const [base, bits] = cidr.split("/"), size = 2 ** (32 - Number(bits));
  return Math.floor(ipNumber(address) / size) === Math.floor(ipNumber(base) / size);
}

/** The untrusted interfaces with no network, as the line that folds them says: "9 interfaces not connected to a network".
 * @param {number} n */
export const idleWords = (n) => (n === 1 ? "1 interface" : n + " interfaces") + " not connected to a network";

/** Where SLL is live now: each address with a listener open, whatever it serves, in the order of the interfaces that
 * have them (an address no interface has now after them, by address). Each with that interface (or null), the rule
 * that trusts it (or null, as for an interface that isn't trusted now), and the numbers of the CAs whose server
 * certificates its listeners present: one, since one active CA names an address, unless the state ever says otherwise.
 * @param {any} state @returns {{address: string, iface: any, rule: any, cas: number[]}[]} */
export function liveAddresses(state) {
  /** @type {Map<string, number[]>} */
  const at = new Map();
  for (const l of (state && state.listeners) || []) {
    if (l.status !== "open") continue;
    const cas = at.get(l.address) || [];
    if (!cas.includes(l.ca)) cas.push(l.ca);
    at.set(l.address, cas);
  }
  const ifaces = (state && state.interfaces) || [];
  /** @param {string} a */
  const place = (a) => { const i = ifaces.findIndex((/** @type {any} */ x) => x.address === a); return i < 0 ? ifaces.length : i; };
  return [...at.keys()].sort((a, b) => place(a) - place(b) || ipNumber(a) - ipNumber(b)).map((address) => {
    const iface = ifaces.find((/** @type {any} */ i) => i.address === address) || null;
    const rule = iface && iface.trusted ? ((state && state.rules) || []).find((/** @type {any} */ r) => r.id === iface.network) || null : null;
    return { address, iface, rule, cas: (at.get(address) || []).sort((a, b) => a - b) };
  });
}

/** The interfaces no rule trusts now, for their card: `connected`, those with an address of their own on a network, each
 * worth a row whose tooltip says why it isn't trusted (and a Wi-Fi whose name macOS hides, whose row says what to do about it);
 * `idle`, the rest (nothing plugged in, a link-local address, a bridge), a plain list.
 * @param {any} state @returns {{connected: any[], idle: any[]}} */
export function untrusted(state) {
  const all = ((state && state.interfaces) || []).filter((/** @type {any} */ i) => !i.trusted);
  const connected = (/** @type {any} */ i) => !!i.ssid_hidden || (!!i.address && !i.address.startsWith("169.254."));
  return { connected: all.filter(connected), idle: all.filter((/** @type {any} */ i) => !connected(i)) };
}

/** Whether a candidate can be ticked: it has a rule to add; without one, its `problem` says why.
 * @param {any} c */
export const tickable = (c) => !!c.rule;

/** The interfaces ticked to start with: the proposal's `chosen`. @param {any} proposal @returns {Set<string>} */
export const firstTicks = (proposal) => new Set(proposal.chosen);

/** The interfaces to ask a proposal for: the ticked ones, in the candidates' order. @param {any} proposal
 * @param {Set<string>} ticked @returns {string[]} */
export function askFor(proposal, ticked) {
  const out = [];
  for (const c of proposal.candidates) if (tickable(c) && ticked.has(c.interface) && !out.includes(c.interface)) out.push(c.interface);
  return out;
}

/** Whether the proposal shown is for exactly the interfaces ticked. @param {any} proposal @param {Set<string>} ticked */
export function matches(proposal, ticked) {
  if (!proposal) return false;
  const chosen = new Set(proposal.chosen);
  return chosen.size === ticked.size && [...ticked].every((t) => chosen.has(t));
}

/** Whether the proposal shown is for exactly what's ticked, and confirming it could go through: something chosen, no
 * refusal. @param {any} proposal @param {Set<string>} ticked */
export function confirmable(proposal, ticked) {
  return !!proposal && !proposal.refusal && proposal.chosen.length > 0 && matches(proposal, ticked);
}

/** The name each chosen candidate's rule gets, as shown in the dialog: the one typed (`edits`, by interface), else the
 * one the proposal suggested; and why each can't be, by interface, checked here before anything is sent (the daemon
 * checks again): it must be an id, no rule's yet, and not the name of a connection before it.
 * @param {any} proposal @param {Map<string, string>} edits @param {any} state
 * @returns {{ids: Record<string, string>, problems: Record<string, string>}} */
export function newRuleIDs(proposal, edits, state) {
  /** @type {Record<string, string>} */
  const ids = {};
  /** @type {Record<string, string>} */
  const problems = {};
  /** @type {Map<string, string>} the interface each name went to first */
  const seen = new Map();
  for (const c of (proposal && proposal.candidates) || []) {
    if (!tickable(c) || !proposal.chosen.includes(c.interface) || c.interface in ids) continue;
    const id = (edits.has(c.interface) ? /** @type {string} */ (edits.get(c.interface)) : c.rule.id).trim();
    ids[c.interface] = id;
    const why = !id ? "A rule needs a name: use " + RULE_ID_WORDS + "." : ruleIDProblem(id, "", state);
    const first = seen.get(id);
    if (why) problems[c.interface] = why;
    else if (first) problems[c.interface] = first + "'s rule is named " + id + " already: choose another name.";
    else seen.set(id, c.interface);
  }
  return { ids, problems };
}

/** The confirmation: the proposal's own interfaces and subnets, exactly as shown, and the name of each new rule as
 * the dialog shows it (newRuleIDs). @param {any} proposal @param {Record<string, string>} [ids] */
export const trustBody = (proposal, ids) => ({ interfaces: [...proposal.chosen], subnets: [...proposal.subnets],
  ids: Object.fromEntries(proposal.chosen.map((/** @type {string} */ i) => [i, ids && i in ids ? ids[i] : chosenRule(proposal, i)])) });

/** The id the proposal suggests for the rule of interface `i`. @param {any} proposal @param {string} i */
const chosenRule = (proposal, i) => {
  const c = proposal.candidates.find((/** @type {any} */ x) => x.interface === i && tickable(x));
  return c ? c.rule.id : "";
};

/** The subnets Replace the CAs can choose from, each once, with where it's from: the active CAs' ranges, the rules'
 * subnets, the Wi-Fi and Ethernet interfaces' subnets, and any given (a proposal's).
 * @param {any} state @param {string[]} [more] @returns {{subnet: string, from: string[]}[]} */
export function replaceOptions(state, more = []) {
  /** @type {Map<string, string[]>} */
  const out = new Map();
  /** @param {string | undefined} subnet @param {string} from */
  const add = (subnet, from) => {
    if (!subnet) return;
    const was = out.get(subnet);
    if (!was) out.set(subnet, [from]);
    else if (!was.includes(from)) was.push(from);
  };
  for (const c of (state && state.cas) || []) if (!c.retired) for (const r of c.ranges) add(r, "CA " + c.number);
  for (const r of (state && state.rules) || []) add(r.subnet, r.id);
  for (const i of (state && state.interfaces) || []) if (i.kind === "wifi" || i.kind === "ethernet") add(i.subnet, i.bsd);
  for (const s of more) add(s, "the networks to trust");
  return [...out].map(([subnet, from]) => ({ subnet, from }));
}
