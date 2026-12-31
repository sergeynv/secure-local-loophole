// @ts-check
// A service's state on the Services table (docs/DESIGN.md 5, 8), in a few words, its colour and its tooltip: Live; its app
// not there; waiting; Off. "App not running" and its kin are for a service the daemon has live (on, and SLL listening
// for it) when nothing SLL can reach answers on 127.0.0.1:<port>: nobody there, or an app on ::1 alone. Two sources say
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

/** The daemon's reasons to wait that have a shorter word; its own words are the tooltip. @type {Record<string, string>} */
const WAITING = {
  "no network is trusted yet": "Waiting for a trusted network",
  "the Mac isn't on a trusted network now": "Waiting for a trusted network",
  "SLL is switched off on every trusted interface": "Waiting for a trusted network",
};

/** A state as the daemon gives it, for the home page and every service that isn't live: "Live"; "Waiting for a trusted
 * network", or "Waiting: <why>" for a reason with no shorter word; "Off". @param {any} st @returns {StateBadge} */
export function stateWords(st) {
  switch (st.state) {
    case "live": return { word: "Live", cls: "state-live", title: null };
    case "waiting": {
      const why = st.reason || "why isn't known", short = WAITING[why];
      return { word: short || "Waiting: " + why, cls: "state-waiting", title: short ? "Waiting: " + why : null };
    }
    default: return { word: "Off", cls: "state-off", title: null };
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

/** A service's state on the table: the daemon's, but amber in place of live when the newer source says nobody SLL can
 * reach answers there: "App not running" (the scan found nothing on its port), "App not reachable" (it listens where
 * SLL doesn't connect: ::1 alone), "App not answering" (a device's request couldn't connect); why, and from what source,
 * in its tooltip. @param {any} v @param {Scan | null} scan @returns {StateBadge} */
export function serviceState(v, scan) {
  if (v.state.state !== "live") return stateWords(v.state);
  const b = backendVerdict(v, scan);
  if (!b || b.answers) return stateWords(v.state);
  const word = b.source === "connect" ? "App not answering" : b.listener ? "App not reachable" : "App not running";
  return { word, cls: "state-nobackend", title: noBackendWhy(v.port, b) };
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
