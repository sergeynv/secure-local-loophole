// @ts-check
// The Services table's Program column (docs/DESIGN.md 8): the app listening on each service's port on this Mac, its
// command alone, without a versioned build's tail; the whole command, its pid and where it listens in the tooltip and in
// Edit. Nothing listening: "Nothing on port 4290", and when that was read in its tooltip. Blank before the first scan.
// The home page's says that SLL serves it itself. The column's head holds Scan again.
// From GET /api/v1/sockets, which scans when asked: the daemon runs no regular scan, and neither does the page. It asks
// once as it loads, again after a service changed (added, removed, switched on or off, renamed), and when Scan again is
// clicked; never on the state's 3-second poll. A newer scan aborts the one out and drops its answer; a failed one keeps
// what was read, and the head says why. When it was read is the head's tooltip. A service's port is matched to the lines
// as the pop-up places them (model/sockets-tree.js's listenerAt); the same scan tells the State column whether anybody
// answers there (model/service-state.js). New in SLL.

import { againArrow, el } from "../lib/dom.js";
import { clock } from "../lib/format.js";
import { listenerAt, listenerTitle, programName } from "../model/sockets-tree.js";
import { control } from "./ask.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** Scan again's key: disabled while a scan is out, even when a render redraws it. */
export const SCAN_KEY = "scan-again";

/** A scan now, for the Program column: the one out, if any, is aborted and its answer dropped. The table is drawn
 * again with the answer, or the head says why there's none. @param {Page} page */
export async function scanProcesses(page) {
  const store = page.store, s = store.processes;
  if (s.inflight) s.inflight.abort();
  const seq = ++s.seq, ctl = new AbortController();
  s.inflight = ctl;
  store.busy.add(SCAN_KEY);
  const button = store.controls.get(SCAN_KEY);
  if (button) button.disabled = true;
  /** @type {import("../lib/api.js").Reply | null} */
  let r = null;
  /** @type {any} */
  let failure = null;
  try {
    r = await page.api.sockets(ctl.signal);
  } catch (e) {
    failure = e;
  }
  if (seq !== s.seq) return;
  s.inflight = null;
  store.busy.delete(SCAN_KEY);
  if (r && r.ok) {
    s.data = r.body;
    s.at = page.env.now();
    s.failed = null;
  } else {
    s.failed = r ? (r.body && r.body.message) || "HTTP " + r.status
      : failure && failure.name === "TimeoutError" ? "no answer in time" : (failure && failure.message) || String(failure);
  }
  if (!store.state) {
    if (button) button.disabled = false;
    return;
  }
  try {
    page.render();
  } catch (_) {
    // A state that doesn't render is load()'s to say: its banner, and the next poll tries again.
  }
}

/** The head's tooltip: when the last scan was read, and why the newest failed. @param {Page} page */
export function readWords(page) {
  const s = page.store.processes;
  const read = s.at === null ? "" : "read " + clock(s.at);
  if (s.failed) return (read ? read + "; " : "") + "the last scan failed: " + s.failed;
  return read || (s.inflight ? "scanning…" : "not read yet");
}

/** The column's head: "Program", when it was read as its tooltip, and Scan again beside it. @param {Page} page */
export function programHead(page) {
  const again = el("button", { type: "button", class: "again", title: "Scan again", "aria-label": "Scan again" }, againArrow());
  control(page, SCAN_KEY, again);
  again.addEventListener("click", () => { scanProcesses(page); });
  return el("th", { class: "program" + (page.store.processes.failed ? " warn" : ""), title: readWords(page) }, "Program ", again);
}

/** A service's Program cell. @param {Page} page @param {any} v */
export function programCell(page, v) {
  const s = page.store.processes;
  if (!s.data) return el("td", { class: "program" });
  const l = listenerAt(s.data, v.port);
  const title = listenerTitle(l, v.port) + (l || s.at === null ? "" : " (read " + clock(s.at) + ")");
  return el("td", { class: "program", title }, l ? el("span", { class: v.enabled ? "tag" : "dim" }, programName(l.process))
    : el("span", { class: "dim" }, "Nothing on port " + v.port));
}
