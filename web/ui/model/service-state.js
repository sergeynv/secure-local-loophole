// @ts-check
// A service's state on the Services table (docs/DESIGN.md 5, 8), in a word or two, its colour and its tooltip: live;
// no backend; waiting and why; off. "no backend" is a service the daemon has live (on, and SLL listening for it) when
// nothing SLL can reach answers on 127.0.0.1:<port>: nobody listening there, or an app on ::1 alone. Two sources say
// so, and the newer decides: the page's own scan (store.processes, read at load, after a service change and on Scan
// again; model/sockets-tree.js's listenerAt), and the daemon's record of the service's last connect, a device's
// request's (the state's `backend`, by the daemon's clock, which is this Mac's). Neither saying nobody is there: live.
// The daemon never probes, and the page never scans on its poll. Off and waiting are as the daemon says; the home page,
// which the daemon serves itself, is as the daemon says too. No DOM: the model tier tests this alone. New in SLL.

import { clock } from "../lib/format.js";
import { listenerAt } from "./sockets-tree.js";

/** @typedef {{word: string, cls: string, title: string | null}} StateBadge */
/** The page's last scan, as store.processes holds it: the answer and when it was read (ms, the page's clock).
 * @typedef {{data: any, at: number | null}} Scan */
/** Whether anybody SLL can reach answers on a service's port, by one source, and when that source said so.
 * @typedef {{source: "scan" | "connect", at: number, answers: boolean, listener: ReturnType<typeof listenerAt>}} Verdict */

/** A state as the daemon gives it, for the home page and every service that isn't live: "live", "waiting: <why>",
 * "off". @param {any} st @returns {StateBadge} */
export function stateWords(st) {
  switch (st.state) {
    case "live": return { word: "live", cls: "state-live", title: null };
    case "waiting": return { word: "waiting: " + (st.reason || "why isn't known"), cls: "state-waiting", title: null };
    default: return { word: "off", cls: "state-off", title: null };
  }
}

/** Whether anybody SLL can reach answers on `v`'s port, by the newer of the page's scan and the daemon's last connect
 * (a tie goes to the scan); null when neither has anything to say. @param {any} v a service @param {Scan | null} scan
 * @returns {Verdict | null} */
export function backendVerdict(v, scan) {
  /** @type {Verdict | null} */
  let read = null;
  if (scan && scan.data && scan.at !== null) {
    const l = listenerAt(scan.data, v.port);
    read = { source: "scan", at: scan.at, answers: !!(l && l.forwarded), listener: l };
  }
  /** @type {Verdict | null} */
  let tried = null;
  const at = v.backend ? Date.parse(v.backend.at) : NaN;
  if (!isNaN(at)) tried = { source: "connect", at, answers: v.backend.connect === "ok", listener: null };
  if (read && tried) return tried.at > read.at ? tried : read;
  return read || tried;
}

/** A service's state on the table: the daemon's, but "no backend" in place of live when the newer source says nobody
 * SLL can reach answers there, with why and from what source in its tooltip. @param {any} v @param {Scan | null} scan
 * @returns {StateBadge} */
export function serviceState(v, scan) {
  if (v.state.state !== "live") return stateWords(v.state);
  const b = backendVerdict(v, scan);
  if (!b || b.answers) return stateWords(v.state);
  return { word: "no backend", cls: "state-nobackend", title: noBackendWhy(v.port, b) };
}

/** Why a live service has no backend, and from what source. @param {number} port @param {Verdict} b */
export function noBackendWhy(port, b) {
  const target = "127.0.0.1:" + port;
  if (b.source === "connect") {
    return "SLL is live for this service, but a device's request couldn't connect to " + target + " at " + clock(b.at);
  }
  const read = " (scan read " + clock(b.at) + ")", l = b.listener;
  if (!l) return "SLL is live for this service, but nothing listens on " + target + read;
  return l.process + " listens on " + (l.address === "*" ? "IPv6" : l.address) + " only; SLL forwards to 127.0.0.1" + read;
}
