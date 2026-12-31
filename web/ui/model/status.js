// @ts-check
// The status bar's words (docs/DESIGN.md 8), the first thing on the page, in three columns: the trusted networks, the
// enrolled devices, the services, each counted, with a chip for each. A chip's colour says how it is, the same way in
// every column and on the certificates' cards: `live`, green, it works; `warn`, amber, there's a problem; `off`, grey,
// it's switched off; `idle`, white, it's on or trusted, but not in use now. `says` says the same in words, for its
// tooltip and a screen reader. Away from every trusted network the first column says that instead, and one with no rule
// that none is trusted yet, both with Trust a network. No DOM: the model tier tests this alone. New in SLL.

import { list, plural, recent, seen } from "../lib/format.js";
import { kindOf, netName } from "./iface.js";
import { interfacesOn, liveAddresses } from "./networks.js";
import { serviceState } from "./service-state.js";

/** @typedef {"live" | "warn" | "off" | "idle"} Tone */
/** @typedef {{key: string, icon: string | null, lead: string, name: string, tone: Tone, says: string}} Chip */
/** @typedef {{title: string, sub: string, chips: Chip[], offerTrust: boolean}} Column */
/** @typedef {{networks: Column, devices: Column, services: Column}} Status */

/** @param {string} title @param {Chip[]} chips @returns {Column} */
const column = (title, chips) => ({ title, sub: "", chips, offerTrust: false });

/** An interface as a chip: its address, what it is, its network's name. Green only while a listener is open there.
 * @param {any} i @param {any} state @returns {Chip} */
export function interfaceChip(i, state) {
  const base = { key: i.bsd, icon: kindOf(i), lead: i.address || "", name: netName(i) };
  if (!i.trusted) return { ...base, tone: "idle", says: "not trusted, so nothing is served here" };
  if (i.switched_off) return { ...base, tone: "off", says: "switched off: nothing is served here" };
  if (liveAddresses(state).some((x) => x.address === i.address)) return { ...base, tone: "live", says: "live" };
  return { ...base, tone: "warn", says: i.unusable ? "nothing opens here: " + i.unusable : "nothing is open here: Services says why" };
}

/** The trusted networks: a chip for each interface on one, then one for each rule the Mac isn't on now.
 * @param {any} state @returns {Column} */
export function networksColumn(state) {
  const on = state.interfaces.filter((/** @type {any} */ i) => i.trusted);
  if (!state.rules.length) {
    return { title: "No network is trusted yet", sub: "Nothing is served. Trust a network to start.", chips: [], offerTrust: true };
  }
  if (!on.length) {
    return { title: "Not on a trusted network", sub: "Nothing is served right now. SLL starts again by itself on a trusted network.",
      chips: [], offerTrust: true };
  }
  const away = state.rules.filter((/** @type {any} */ r) => !interfacesOn(r, state).length);
  return column(plural(state.rules.length, "trusted network", "trusted networks"), [
    ...on.map((/** @type {any} */ i) => interfaceChip(i, state)),
    ...away.map((/** @type {any} */ r) => (/** @type {Chip} */ ({ key: "rule|" + r.id, icon: r.kind, lead: "", name: r.ssid || r.id, tone: "idle",
      says: "trusted, but this Mac isn't on this network right now" }))),
  ]);
}

/** The enrolled devices: green when it connected within the last hour. @param {any} state @param {number} now
 * @returns {Column} */
export function devicesColumn(state, now) {
  return column(state.devices.length ? plural(state.devices.length, "enrolled device", "enrolled devices") : "No enrolled devices",
    state.devices.map((/** @type {any} */ d) => {
      const at = d.last_seen ? seen(d.last_seen, now) : "";
      return { key: d.id, icon: d.model === "iPhone" ? "iPhone" : "iPad", lead: "", name: d.name, tone: recent(d.last_seen, now) ? "live" : "idle",
        says: at ? "last seen " + at.charAt(0).toLowerCase() + at.slice(1) : "never seen" };
    }));
}

/** @type {Record<string, Tone>} */
const SERVICE_TONE = { "state-live": "live", "state-nobackend": "warn", "state-waiting": "idle", "state-off": "off" };

/** The services, but not the home page, each as its State says; amber too when a port of a live one couldn't open
 * somewhere, which its row says under it. @param {any} state
 * @param {import("./service-state.js").Scan | null} scan @returns {Column} */
export function servicesColumn(state, scan) {
  return column(state.services.length ? plural(state.services.length, "service", "services") : "No services yet",
    state.services.map((/** @type {any} */ v) => {
      const b = serviceState(v, scan), word = b.word.charAt(0).toLowerCase() + b.word.slice(1);
      const base = { key: v.id, icon: null, lead: "", name: v.name };
      const shut = state.listeners.filter((/** @type {any} */ l) => l.kind === "service" && l.service === v.id && l.status !== "open");
      if (b.cls === "state-live" && shut.length) {
        return { ...base, tone: /** @type {Tone} */ ("warn"), says: "not open at " + list(shut.map((/** @type {any} */ l) => l.address)) + ": Services says why" };
      }
      return { ...base, tone: SERVICE_TONE[b.cls], says: b.cls === "state-off" ? "switched off" : word };
    }));
}

/** What the status bar says; null until the daemon is ready, when a banner says why instead. @param {any} state
 * @param {import("./service-state.js").Scan | null} scan @param {number} now @returns {Status | null} */
export function statusOf(state, scan, now) {
  if (state.health.state !== "ready") return null;
  return { networks: networksColumn(state), devices: devicesColumn(state, now), services: servicesColumn(state, scan) };
}
