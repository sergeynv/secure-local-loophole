// @ts-check
// Networks and CAs (docs/DESIGN.md 4): a rule in words, the interfaces on it now, what the trust dialog offers and
// sends, and the subnets Replace the CAs can choose from. The daemon reads every rule from the system and decides what
// confirming does (the proposal); this only words it and carries its subnets back. No DOM: the model tier tests this
// alone. Adapted from smgw's web/ui/model/networks.js: no rule is typed or staged here.

/** At most this many subnets in one CA (docs/DESIGN.md 16), so in one Replace. */
export const REPLACE_MAX = 8;

/** "10.20.40.1" for a /32, the block as it is otherwise. @param {string | undefined} cidr */
const host = (cidr) => (cidr || "").replace(/\/32$/, "");

/** What a Wi-Fi rule's security must hold, in words: `PSK|SAE` is WPA2 or WPA3 Personal, `8021X` is 802.1X.
 * @param {string | undefined} s */
export function securityWords(s) {
  if (!s) return "";
  if (s === "PSK|SAE" || s === "SAE|PSK") return "WPA2 or WPA3 Personal";
  return s.split("|").map((a) => (a === "8021X" ? "802.1X" : a === "PSK" ? "WPA2 Personal" : a === "SAE" ? "WPA3 Personal" : a)).join(" or ");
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

/** The interfaces a rule trusts now. @param {any} r @param {any} state @returns {any[]} */
export function interfacesOn(r, state) {
  return ((state && state.interfaces) || []).filter((/** @type {any} */ i) => i.trusted && i.network === r.id);
}

/** The CA a rule's subnet is in, as the state lists it, or undefined. @param {any} r @param {any} state */
export function caOf(r, state) {
  return r.ca ? ((state && state.cas) || []).find((/** @type {any} */ c) => c.number === r.ca) : undefined;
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

/** The confirmation: the proposal's own interfaces and subnets, exactly as shown. @param {any} proposal */
export const trustBody = (proposal) => ({ interfaces: [...proposal.chosen], subnets: [...proposal.subnets] });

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
