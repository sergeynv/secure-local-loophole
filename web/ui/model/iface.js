// @ts-check
// How the page names an interface wherever it names one: `<badge> <title> (<BSD name> · <name>)`, from the state's
// facts. The badge is an emoji for what the interface is, trusted or not. The title is the Wi-Fi's
// SSID, else a word for what it is, a trusted Ethernet's too (its rule's label names the rule); the name is what
// macOS's Network settings call it (a hardware port's name), left out when there's none or it repeats the title. These
// are the parts and the plain text (tooltips, aria-labels); lib/dom.js's labelNode draws them. No DOM: the model tier
// tests this alone. The daemon writes the same plain text by the same rule (SLLCore's InterfaceLabel), and
// web/fixtures/v1/labels.json holds the cases both sides check. Adapted from smgw's web/ui/model/iface.js: no VPNs, no
// network rules' labels, no grid selectors.

/** What an interface is: its badge, the word that titles it when no SSID does, and, where the word needs it, what it
 * means. labels.json's `words` are these words. @type {Record<string, {badge: string, word: string, hint?: string}>} */
export const KINDS = {
  wifi: { badge: "🛜", word: "Wi-Fi" },
  ethernet: { badge: "🔌", word: "Ethernet" },
  loopback: { badge: "🔄", word: "loopback" },
  device: { badge: "📲", word: "device link", hint: "A device's own network interface, such as an iPhone's or iPad's over USB" },
  tunnel: { badge: "🚇", word: "tunnel" },
  awdl: { badge: "📡", word: "AWDL", hint: "AWDL: AirDrop, Sidecar" },
  llw: { badge: "📡", word: "low-latency WLAN", hint: "AWDL's low-latency link" },
  bridge: { badge: "🌉", word: "bridge" },
  other: { badge: "⚪", word: "other" },
  absent: { badge: "⚪", word: "not present" },
};

/** One interface (or the lack of one) in a label's parentheses: its BSD name and its name, or why there's none.
 * @typedef {{bsd?: string, none?: string, name: string}} Place */
/** A label's parts, and its plain text: `text` ("Home Wi-Fi (en0 · Wi-Fi)") for tooltips, `spoken` (the text and what
 * the badge means) for aria-labels. `badge` is the emoji of what it is; `tip` is the whole label's tooltip, "" where
 * the place it's in has its own.
 * @typedef {{kind: string, badge: string, trusted: boolean, badgeName: string, badgeTip: string, title: string,
 *   places: Place[], tip: string, text: string, spoken: string}} Label */

/** `en` of en8, `utun` of utun4; "" for an interface known only by its index. @param {string} bsd */
const family = (bsd) => (/^([a-z]+)\d+$/.exec(bsd) || ["", ""])[1];
/** @param {string} s */
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

/** What macOS's Network settings call it: a hardware port's name ("USB 10/100/1000 LAN"). "" for the rest, whose
 * `name` is SLL's own word (Loopback, Tunnel, AWDL) or absent. @param {any} i */
export function macName(i) {
  return i.label && i.kind !== "loopback" ? i.name || "" : "";
}

/** Which of KINDS an interface is: the daemon's kind where it read one (wifi, ethernet, loopback); else by its BSD
 * name's family and its port: a tunnel, AWDL, a bridge, a device's link (an iPhone or iPad port, or an `en` that isn't
 * one of this Mac's hardware ports), or other. @param {any} i */
export function kindOf(i) {
  const f = family(i.bsd), port = macName(i);
  if (i.kind === "loopback" || f === "lo") return "loopback";
  if (i.kind === "wifi" || i.kind === "ethernet") return i.kind;
  if (f === "utun" || f === "ipsec" || f === "ppp") return "tunnel";
  if (f === "awdl" || f === "llw") return f;
  if (f === "bridge" || /^Thunderbolt (Bridge|\d+)$/.test(port)) return "bridge";
  if (f === "anpi" || /^(iPhone|iPad)\b/.test(port) || (f === "en" && !port)) return "device";
  return "other";
}

/** The title: the Wi-Fi's SSID, trusted or not; else what it is, trusted or not (the rule's label beside it names its
 * network), and for one of no known kind, that it has no IPv4 address when it has none. @param {any} i @param {string} kind */
export function titleOf(i, kind) {
  if (i.ssid) return i.ssid;
  if (kind === "other" && !i.address) return "no IPv4 address";
  return KINDS[kind].word;
}

/** The plain forms, from the parts. @param {Omit<Label, "text" | "spoken">} l @returns {Label} */
function finish(l) {
  const inside = l.places.map((p) => (p.bsd || p.none || "") + (p.name ? " · " + p.name : "")).join(", ");
  const text = l.title + " (" + inside + ")";
  return { ...l, text, spoken: text + ", " + l.badgeName };
}

/** A name worth showing beside `title`: not one that repeats it. @param {string} name @param {string} title */
const besides = (name, title) => (name && name.toLowerCase() !== title.toLowerCase() ? name : "");

/** Its verdict and why: "trusted, network office-ethernet: on Ethernet (router 10.20.40.1)", "not trusted: it isn't
 * one of this Mac's hardware ports". The daemon's `reason` is a clause about the interface that names neither it nor
 * its address, written to follow its label and its verdict, here as in `loophole status` and the log. @param {any} i */
export function verdictText(i) {
  return (i.trusted ? "trusted, network " + (i.network || "unknown") : "not trusted") + ": " + i.reason;
}

/** Its verdict and why, as a tooltip says it: "Not trusted: it has no IPv4 address". @param {any} i */
export const verdictTip = (i) => cap(verdictText(i));

/** An interface's label, from the state's `interfaces[]` or the sockets' groups: the badge of what it is, whose name
 * and tooltip say that and its verdict ("Wi-Fi, trusted, network home-wifi"). @param {any} i @returns {Label} */
export function interfaceLabel(i) {
  const kind = kindOf(i), k = KINDS[kind], title = titleOf(i, kind), trusted = !!i.trusted;
  const verdict = trusted ? "trusted, network " + (i.network || "unknown") : "not trusted";
  return finish({
    kind, badge: k.badge, trusted, title, tip: "",
    places: [{ bsd: i.bsd, name: besides(macName(i), title) }],
    badgeName: k.word + ", " + verdict,
    badgeTip: cap(k.word) + ", " + verdictText(i) + (!trusted && k.hint ? ". " + k.hint : ""),
  });
}

/** What an interface is, as a card's row says it: "Wi-Fi", "Ethernet", "iPhone or iPad link". @param {any} i */
export function kindName(i) {
  const kind = kindOf(i);
  return kind === "device" ? "iPhone or iPad link" : cap(KINDS[kind].word);
}

/** An interface's plain name, for the list of the untrusted ones: what macOS calls its port ("USB 10/100/1000 LAN"),
 * else what it is. @param {any} i */
export const portName = (i) => macName(i) || kindName(i);

/** An interface by its network's own name, as a card's row and the chips head it: a Wi-Fi's SSID ("Wi-Fi" while macOS
 * hides it), an Ethernet's port or adapter as macOS calls it ("USB 10/100/1000 LAN"). @param {any} i */
export const netName = (i) => (kindOf(i) === "wifi" ? i.ssid || "Wi-Fi" : portName(i));

/** An interface the state doesn't know now, named where it's referred to. @param {string} bsd @returns {Label} */
export function absentLabel(bsd) {
  return finish({ kind: "absent", badge: KINDS.absent.badge, trusted: false, title: KINDS.absent.word, tip: "",
    places: [{ bsd, name: "" }], badgeName: "not present", badgeTip: "Not present: " + bsd + " isn't on this Mac now" });
}

/** Every interface known, by BSD name: the state's `interfaces` first, then any others given (the sockets' groups:
 * loopback, the ones the watcher doesn't list). @param {any} state @param {any[]} [more] @returns {Map<string, any>} */
export function knownInterfaces(state, more = []) {
  /** @type {Map<string, any>} */
  const out = new Map();
  for (const i of (state && state.interfaces) || []) out.set(i.bsd, i);
  for (const i of more) if (i && !out.has(i.bsd)) out.set(i.bsd, i);
  return out;
}

/** The label of an interface by its BSD name, known or not. @param {string} bsd @param {any} state @param {any[]} [more] */
export function bsdLabel(bsd, state, more) {
  const i = knownInterfaces(state, more).get(bsd);
  return i ? interfaceLabel(i) : absentLabel(bsd);
}

/** The interface that has this IPv4 address now (a server certificate's, a service's, a setup's), or null.
 * @param {string} address @param {any} state @returns {any} */
export function addressInterface(address, state) {
  for (const i of knownInterfaces(state).values()) if (i.address === address) return i;
  return null;
}

/** The label of the interface that has this IPv4 address now, or null. @param {string} address @param {any} state
 * @returns {Label | null} */
export function addressLabel(address, state) {
  const i = addressInterface(address, state);
  return i ? interfaceLabel(i) : null;
}
