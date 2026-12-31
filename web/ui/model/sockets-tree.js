// @ts-check
// The sockets pop-up's words (docs/DESIGN.md 5, 8): every listening socket once, by where it's bound, from
// /api/v1/sockets' `groups`. The order of the groups, what each line says and its tooltips; the view draws them. And,
// from the same lines, the app listening on a service's port, for the Services table's Program column. No DOM: the
// model tier tests this alone. Adapted from smgw's web/ui/model/sockets-tree.js: SLL's own sockets are `own`, and
// the tree comes from its own route, not the state.

import { countWords, plural } from "../lib/format.js";
import { interfaceLabel, verdictText } from "./iface.js";

/** The groups on any address, and one on no interface: their label and, for the tooltip, what they mean.
 * @type {Record<string, [string, string]>} */
export const GROUP = {
  wildcard: ["Any address, not pinned",
    "Bound to every address (*) and not pinned: reachable at any address of its family, on every interface"],
  wildcard_pinned_unknown: ["Any address, pinned to an interface (not known)",
    "Bound to every address (*), but pinned to one interface (IP_BOUND_IF): which one can't be read for another process's socket"],
  no_interface: ["On no interface now",
    "Bound to an address no interface has now, such as a tunnel that went away while its listener stayed"],
};
/** A family of `*`: its name on the line, a short note, and in full for the tooltip.
 * @type {Record<string, [string, string, string]>} */
export const FAMILY = {
  any4: ["any IPv4", "INADDR_ANY", "INADDR_ANY: tcp4, udp4"],
  any46: ["any IPv4+v6", "dual-stack, V6ONLY off", "in6addr_any, IPV6_V6ONLY off: tcp46, udp46"],
  any6: ["any IPv6", "IPV6_V6ONLY", "in6addr_any with IPV6_V6ONLY: tcp6, udp6"],
};

/** The sockets on any address that reach an interface, short for its line ("+5 any · +1 any?"): only unpinned ones
 * count as reaching it, and "?" is maybe. @param {any} r */
export function reachText(r) {
  if (!r) return "";
  const parts = [];
  if (r.any) parts.push("+" + r.any + " any");
  if (r.pinned) parts.push("+" + r.pinned + " pinned?");
  if (r.unknown) parts.push("+" + r.unknown + " any?");
  return parts.join(" · ");
}

/** The same in full, for its tooltip; `name` is the interface's, as its label says it. @param {any} r @param {string} name */
export function reachSentence(r, name) {
  if (!r) return "";
  const families = r.families.map((/** @type {string} */ f) => "IPv" + f).join(" and an ");
  const parts = [];
  if (r.any) parts.push(plural(r.any, "socket", "sockets") + " on any address, not pinned, reach " + name + " too: it has an " + families + " address");
  if (r.pinned) parts.push(r.pinned + " more on any address " + (r.pinned === 1 ? "is" : "are") + " pinned to an interface that can't be read: maybe this one");
  if (r.unknown) parts.push(r.unknown + " on any address may reach it too: whether " + (r.unknown === 1 ? "it's" : "they're") + " pinned couldn't be read");
  return parts.length ? parts.join("; ") + "." : "";
}

/** How a socket is bound, as its line says it: the text, the marker drawn before it (star, pin, none), the tooltip,
 * which names the interface it's pinned to by `name` (its label's text; the BSD name without one).
 * @param {any} p @param {(bsd: string) => string} [name] @returns {{text: string, mark?: "star" | "pin", title: string}} */
export function binding(p, name = (bsd) => bsd) {
  switch (p.binding) {
    case "loopback":
      return { text: "loopback", title: "Bound to loopback: only this Mac reaches it" };
    case "wildcard":
      return { text: "any", mark: "star",
        title: "Bound to every " + (p.family === "4" ? "IPv4 " : p.family === "6" ? "IPv6 " : "") + "address, not pinned" +
          (p.pinned === undefined || p.pinned === null ? " as far as can be read" : "") };
    case "pinned":
      return { text: (p.pinned_to ? "pinned " + p.pinned_to : "pinned") + (p.address === "*" ? " · *" : ""), mark: "pin",
        title: "Pinned (IP_BOUND_IF) to " + (p.pinned_to ? name(p.pinned_to) : "one interface") +
          (p.pinned_to ? "" : "; which one can't be read for another process's socket") + (p.address === "*" ? ", on every address" : "") };
    default:
      return { text: "this address", title: "Bound to this address only" };
  }
}

/** "10.20.30.15/23": an address with its subnet's prefix length. @param {string} address @param {string} [subnet] */
export function withPrefix(address, subnet) {
  const m = subnet ? /\/(\d+)$/.exec(subnet) : null;
  return address + (m ? "/" + m[1] : "");
}

/** A long address cut at a colon, its scope kept: "fe80::1c2b:…%en0". Its tooltip has it whole.
 * @param {string} a @param {number} max */
export function shortAddress(a, max) {
  if (a.length <= max) return a;
  const pct = a.indexOf("%"), scope = pct >= 0 ? a.slice(pct) : "";
  let head = a.slice(0, Math.max(4, max - scope.length - 1));
  const colon = head.lastIndexOf(":");
  if (colon > 4) head = head.slice(0, colon + 1);
  return head + "…" + scope;
}

/** `en2` < `en16` < `utun4`: by the letters, then the number. @param {string} a @param {string} b */
export function bsdOrder(a, b) {
  const split = (/** @type {string} */ s) => { const m = /^(\D*)(\d*)$/.exec(s) || [s, s, ""]; return [m[1], m[2] === "" ? -1 : Number(m[2])]; };
  const [x, y] = [split(a), split(b)];
  return x[0] !== y[0] ? (x[0] < y[0] ? -1 : 1) : x[1] !== y[1] ? Number(x[1]) - Number(y[1]) : a < b ? -1 : a > b ? 1 : 0;
}

/** The first level's order, one node per place: any address (not pinned, then pinned to an interface that can't be
 * read); the interfaces trusted or with something bound, trusted first; Loopback; the interfaces the state doesn't
 * list (link-local, tunnels) and an address on none. And apart, the interfaces with nothing bound, by name and number,
 * for the dim "idle" node last. With the head's counts. @param {any[]} groups */
export function treeOrder(groups) {
  const ifaces = groups.filter((g) => g.kind === "interface" && g.interface);
  const listed = ifaces.filter((g) => g.listed && g.key !== "if:lo0");
  const busy = (/** @type {any} */ g) => g.count > 0 || g.interface.trusted;
  const rank = (/** @type {any} */ g) => (g.interface.trusted ? 0 : 2) + (g.count > 0 ? 0 : 1);
  const order = [
    ...groups.filter((g) => g.kind.startsWith("wildcard")),
    ...listed.filter(busy).sort((a, b) => rank(a) - rank(b)),
    ...ifaces.filter((g) => g.key === "if:lo0"),
    ...ifaces.filter((g) => !g.listed && g.key !== "if:lo0"),
    ...groups.filter((g) => !g.kind.startsWith("wildcard") && g.kind !== "interface"),
  ];
  const idle = listed.filter((g) => !busy(g)).sort((a, b) => bsdOrder(a.interface.bsd, b.interface.bsd));
  const total = groups.reduce((n, g) => n + g.count, 0), own = groups.reduce((n, g) => n + g.own, 0);
  return { order, idle, total, own };
}

/** An interface's address on its line, with its prefix length (the subnet in its tooltip); its label says the rest.
 * One the state doesn't list has no address of its own: what's bound there stands for it. @param {any} g */
export function ifaceFacts(g) {
  const i = g.interface;
  const addrs = (g.subgroups || []).filter((/** @type {any} */ s) => s.kind === "address").map((/** @type {any} */ s) => s.address);
  const address = i.address ? withPrefix(i.address, i.subnet)
    : addrs.length ? shortAddress(addrs[0], addrs.length > 1 ? 15 : 19) + (addrs.length > 1 ? " +" + (addrs.length - 1) : "") : "";
  const addressTitle = i.address ? i.address + (i.subnet ? " · subnet " + i.subnet : "") : addrs.join(", ");
  return { address, addressTitle };
}

/** An interface's line, for a screen reader: its label, spoken, then its address and counts. @param {any} g */
export function ifaceLabel(g) {
  const i = g.interface;
  return [interfaceLabel(i).spoken, i.address ? withPrefix(i.address, i.subnet) : "no address of its own",
    countWords(g.count, g.own), reachText(g.reach)].filter(Boolean).join(", ");
}

/** An idle interface's facts, for its name's tooltip on the idle line: its label, its address, why it isn't trusted.
 * @param {any} g */
export function idleFacts(g) {
  const i = g.interface;
  return interfaceLabel(i).text + " · " + (i.address ? withPrefix(i.address, i.subnet) : "no address") + " · " + verdictText(i);
}

/** An interface's line's tooltip: its verdict and why, "Not trusted: only this Mac reaches it". @param {any} i */
export function ifaceTitle(i) {
  const v = verdictText(i);
  return v.charAt(0).toUpperCase() + v.slice(1);
}

/** What SLL has to do with a socket: its own (and what it serves there), or what it forwards there. @param {any} p */
export function socketWhat(p) {
  return p.own ? "SLL: " + (p.service || "") : p.upstream_of ? "SLL forwards " + p.upstream_of + " here" : "";
}

/** A socket's line, for a screen reader. @param {any} p */
export function socketLabel(p) {
  return [p.port + " " + p.proto + p.family, binding(p).text, p.process + " " + p.pid, socketWhat(p),
    p.count > 1 ? "×" + p.count : ""].filter(Boolean).join(", ");
}

/** Each socket's node key under `parent`, its own: proto, address, port and pid, and "#2" on for a repeat.
 * @param {string} parent @param {any[]} sockets */
export function socketKeys(parent, sockets) {
  const used = new Set();
  return sockets.map((p) => {
    const base = parent + "|" + p.proto + p.family + " " + p.address + ":" + p.port + " " + p.pid;
    let k = base;
    for (let j = 2; used.has(k); j++) k = base + " #" + j;
    used.add(k);
    return k;
  });
}

/** Where a service's app may listen on this Mac, in the order the Services table's Program column takes them: 0 on
 * 127.0.0.1, where SLL forwards; 1 on every address, not pinned, IPv4 or dual-stack, which 127.0.0.1 reaches too; 2 on
 * ::1, and 3 on every IPv6 address, which a browser's localhost reaches and SLL doesn't; -1 anywhere else (another
 * loopback address, an interface's, pinned to one). By the line's `binding`, as the pop-up places and draws it.
 * @param {any} p a socket */
export function localRank(p) {
  if (p.binding === "loopback") return p.address === "127.0.0.1" ? 0 : p.address === "::1" ? 2 : -1;
  if (p.binding === "wildcard") return p.family === "6" ? 3 : 1;
  return -1;
}

/** The app listening on `port` on this Mac, from a scan (/api/v1/sockets' `groups`), for the Services table's Program
 * column: a TCP line at that port that isn't SLL's own, the first by localRank; null for none. `forwarded`: SLL
 * reaches it at 127.0.0.1. @param {any} scan @param {number} port
 * @returns {{pid: number, process: string, address: string, forwarded: boolean} | null} */
export function listenerAt(scan, port) {
  /** @type {any} */
  let best = null;
  let rank = Infinity;
  for (const g of (scan && scan.groups) || []) {
    for (const sub of g.subgroups || []) {
      for (const p of sub.sockets || []) {
        if (p.proto !== "tcp" || p.own || p.port !== port) continue;
        const r = localRank(p);
        if (r >= 0 && r < rank) { best = p; rank = r; }
      }
    }
  }
  return best && { pid: best.pid, process: best.process, address: best.address, forwarded: rank < 2 };
}

/** A command as the Program column shows it: without a versioned build's tail, "my-dev-server-1.17.1.darwin-arm64" as
 * "my-dev-server"; whole in the tooltip and in Edit. @param {string} process */
export const programName = (process) => process.replace(/-\d+(\.\d+)+.*$/, "") || process;

/** A Program cell's tooltip: who listens on `port`, and where; or that nothing does.
 * @param {ReturnType<typeof listenerAt>} l @param {number} port */
export function listenerTitle(l, port) {
  if (!l) return "Nothing listens on localhost:" + port;
  const at = l.address === "*" ? "every " + (l.forwarded ? "" : "IPv6 ") + "address at port " + port
    : (l.address.includes(":") ? "[" + l.address + "]" : l.address) + ":" + port;
  return l.process + ", pid " + l.pid + ", listening on " + at
    + (l.forwarded ? "" : " alone: Secure Localhost Loophole forwards to 127.0.0.1 only, so it can't reach it");
}
