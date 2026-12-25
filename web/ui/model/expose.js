// @ts-check
// Expose (docs/DESIGN.md 5, 8): what a socket's line in the sockets pop-up offers, a new service's suggested name, and
// what exposing a port would meet, from the scan's `exposure`: where it would answer, what holds the port there, and
// what the daemon would refuse. The daemon validates every request anyway. No DOM: the model tier tests this alone.
// Adapted from smgw's web/ui/model/expose.js: a service is on or off, everywhere trusted, on its own port; no cells,
// options or staging.

import { list } from "../lib/format.js";

/** A name's characters: none of C0 or C1's controls. */
export const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
/** A service's name: 1 to 64 characters (schema.json's AddServiceRequest). */
export const NAME_MAX = 64;

/** What a socket's line offers: nothing (null); a note, its reason as the tooltip (`none`); Expose (`add`); or, where a
 * service forwards there already, a button that shows that service (`edit`).
 * @param {any} p a socket @param {any} state @returns {null | {kind: "none", note: string, title: string}
 *   | {kind: "add" | "edit", key: string, text: string, title: string, service?: string, disabled: boolean}} */
export function exposeOffer(p, state) {
  const x = p.expose;
  if (!x) return null;
  if (x.action === "none") return { kind: "none", note: "can't expose", title: x.reason || "" };
  const ready = !!state && state.health && state.health.state === "ready";
  if (x.action === "edit") {
    const svc = ((state && state.services) || []).find((/** @type {any} */ v) => v.id === x.service);
    return { kind: "edit", key: "show|" + p.address + "|" + p.port, service: x.service, text: "Show service", disabled: false,
      title: (svc ? svc.name : x.service) + " forwards to this port: show it in Services" };
  }
  if (x.action !== "add") return null;
  return { kind: "add", key: "expose|" + p.address + "|" + p.port, text: "Expose", disabled: !ready,
    title: ready ? "Make it a service: it answers on port " + p.port + " at every address on a trusted network"
      : "Nothing can change until Secure Localhost Loophole is ready" };
}

/** A name from a process name: 1 to 64 characters, no control characters; the port added when another service has it.
 * @param {string} name @param {number} port @param {Set<string>} taken */
export function suggestName(name, port, taken) {
  let n = String(name || "").replace(/[\u0000-\u001f\u007f-\u009f]/g, "").trim().slice(0, NAME_MAX);
  if (!n) n = "Port " + port;
  if (taken.has(n)) n = n.slice(0, NAME_MAX - (" " + port).length).trim() + " " + port;
  return n;
}

/** Why a name can't be a service's, or null. @param {string} name */
export function nameProblem(name) {
  const n = name.trim();
  if (!n) return "Give it a name.";
  if ([...n].length > NAME_MAX) return "A name is at most " + NAME_MAX + " characters.";
  if (CONTROL.test(n)) return "A name can't hold control characters.";
  return null;
}

/** What exposing `port` would meet: `refusal`, what the daemon would refuse (out of range, reserved, another service's
 * or home's port); `warnings`, why it would be held everywhere (another app on every address); and for each trusted
 * address, what holds the port there, if anything (the service would be held at that address).
 * @param {number} port @param {any} exposure the scan's
 * @returns {{refusal: string | null, warnings: string[], targets: {target: any, held: string | null}[]}} */
export function exposeCheck(port, exposure) {
  const x = exposure;
  const [lo, hi] = x.port_range;
  /** @type {string | null} */
  let refusal = null;
  if (!Number.isInteger(port) || port < lo || port > hi || x.reserved.includes(port)) {
    refusal = "Port " + port + " can't be a service's: it must be " + lo + " to " + hi + ", and not " + list(x.reserved.map(String)).replace(" and ", " or ") + ".";
  } else {
    const claim = x.claimed.find((/** @type {any} */ c) => c.port === port);
    if (claim) refusal = "Port " + port + " is taken by " + claim.by + ".";
  }
  const warnings = [];
  const wild = x.wildcard_ports.find((/** @type {any} */ w) => w.port === port);
  if (wild) {
    warnings.push(wild.by + " listens on every address at port " + port + ": it's on the network already, with no certificate asked, "
      + "and the service would be held everywhere until that app stops.");
  }
  const targets = x.targets.map((/** @type {any} */ t) => {
    const held = t.taken.find((/** @type {any} */ h) => h.port === port);
    return { target: t, held: held ? held.by : null };
  });
  return { refusal, warnings, targets };
}
