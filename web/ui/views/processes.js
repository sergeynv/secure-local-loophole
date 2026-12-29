// @ts-check
// The Services table's Process column (docs/DESIGN.md 8): the app listening on each service's port on this Mac, as
// "pid:<pid> • <command>" in three cells, the "•" in one place on every row: the pid's cell right-aligned, the "•"
// centred in a column of its own, the command's cell left-aligned (the same build as the ports' "→"). "pid:" upright as
// the rules' keys are, the pid (its digits one width) and the command italic; a long command, the one thing that gives
// way when the table doesn't fit, cut with an ellipsis, whole in the tooltip ("<command>, pid <pid>, listening on
// ..."). Nothing listening: "-" in the "•"'s place, nothing either side, who doesn't listen where and when it was read
// in the tooltip ("read 16:03"). The home page's row blank, and every row before the first scan is read. The head,
// "Process", centred on the "•", Scan again just to its right; each of the three cells names it as its header.
// From GET /api/v1/sockets, which scans when asked: the daemon runs no regular scan, and neither does the page. It asks
// once as it loads, again after a service changed (added, removed, switched on or off, renamed), and when Scan again,
// in the column's head, is clicked; never on the state's 3-second poll. A newer scan aborts the one out and drops its
// answer; a failed one keeps what was read, and the head says why. When it was read is the head's tooltip. A service's
// port is matched to the lines as the pop-up places them (model/sockets-tree.js's listenerAt); the same scan tells the
// State column whether anybody answers there (model/service-state.js). New in SLL.

import { againArrow, el } from "../lib/dom.js";
import { clock } from "../lib/format.js";
import { listenerAt, listenerTitle } from "../model/sockets-tree.js";
import { control } from "./ask.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** Scan again's key: disabled while a scan is out, even when a render redraws it. */
export const SCAN_KEY = "scan-again";

/** A scan now, for the Process column: the one out, if any, is aborted and its answer dropped. The table is drawn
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

/** The id of the column's head, which each of its three cells names as its header. */
export const PROC_HEAD = "services-process";

/** The column's head, three cells as its rows have: "Process" in the "•"'s, centred on it, when it was read as its
 * tooltip; Scan again just to the word's right, taking no part in the centring; the cells either side empty. The word
 * sits centred in a box of no width in the middle of its cell, overflowing it equally both ways (ui.css), so it neither
 * widens the "•"'s column nor moves the "•". Each of the three cells below names it as its header (`headers`).
 * @param {Page} page */
export function processHead(page) {
  const again = el("button", { type: "button", class: "again", title: "Scan again", "aria-label": "Scan again" }, againArrow());
  control(page, SCAN_KEY, again);
  again.addEventListener("click", () => { scanProcesses(page); });
  return [el("td", { class: "proc-l" }),
    el("th", { id: PROC_HEAD, scope: "col", class: "proc-sep proc-head" + (page.store.processes.failed ? " warn" : ""), title: readWords(page) },
      el("span", { class: "proc-anchor" }, el("span", { class: "proc-label" }, "Process", again))),
    el("td", { class: "proc-r" })];
}

/** A Process cell, its head named. @param {string} cls @param {string | null} title @param {...any} children */
const cell = (cls, title, ...children) => el("td", { class: cls, headers: PROC_HEAD, title }, ...children);

/** The Process column's three cells, blank: the home page's row, and every row before the first scan is read. */
export function blankProcessCells() {
  return [cell("proc-l", null), cell("proc-sep", null), cell("proc-r", null)];
}

/** A service's Process cells: "pid:" and its app's pid, right-aligned; "•"; its command. Or, with nothing listening,
 * "-" in the "•"'s place and nothing either side. Who listens where (or that nobody does, and when it was read) is
 * each cell's tooltip. @param {Page} page @param {any} v */
export function processCells(page, v) {
  const s = page.store.processes;
  if (!s.data) return blankProcessCells();
  const l = listenerAt(s.data, v.port);
  const title = listenerTitle(l, v.port) + (l || s.at === null ? "" : " (read " + clock(s.at) + ")");
  if (!l) {
    return [cell("proc-l", title),
      cell("proc-sep", title, el("span", { class: "proc-none", "aria-hidden": "true" }, "-"), el("span", { class: "sr-only" }, "nothing listening")),
      cell("proc-r", title)];
  }
  return [cell("proc-l", title, el("span", { class: "proc-key" }, "pid:"), el("span", { class: "proc-pid" }, String(l.pid))),
    cell("proc-sep", title, el("span", { "aria-hidden": "true" }, "•")),
    cell("proc-r", title, el("span", { class: "proc-cmd" }, l.process))];
}
