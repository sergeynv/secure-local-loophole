// @ts-check
// The sockets pop-up (docs/DESIGN.md 5, 8): Add a service opens it, and it scans only while it's open: GET
// /api/v1/sockets when it opens and every 3 s while it stays open (a tick is skipped while a scan is still out), and
// nothing once it closes: the timer stops, the scan in flight is aborted, and an answer that arrives after all is
// dropped. A failed scan is said inside it. The tree is redrawn only when a scan differs from the last. The Services'
// Program column asks for scans of its own (views/processes.js). New in SLL: smgw drew the same tree on its page, from
// a scan every 10 s whatever the page did.

import { $ } from "../lib/dom.js";
import { explain, noAnswer } from "../lib/format.js";
import { closeDialog, mountDialog, openDialog } from "./dialogs.js";
import { mountTree, renderTree } from "./sockets-tree.js";

/** @typedef {import("../lib/store.js").Page} Page */

export const SCAN_EVERY = 3000;

/** @param {Page} page */
export function mountSockets(page) {
  mountDialog(page, "sockets-dialog", () => stopScanning(page));
  mountTree(page);
  $("add-service").addEventListener("click", () => openSockets(page));
}

/** Opens the pop-up and starts scanning. @param {Page} page */
export function openSockets(page) {
  const s = page.store.sockets;
  openDialog(page, "sockets-dialog", { key: "add-service", el: $("add-service") });
  if (s.open) return;
  s.open = true;
  say(page, "Scanning the listening sockets…");
  $("sockets-close").focus();
  scan(page);
  s.stop = page.env.every(SCAN_EVERY, () => scan(page));
}

/** A scan now, unless one is out, or the pop-up is closed. @param {Page} page */
async function scan(page) {
  const s = page.store.sockets;
  if (!s.open || s.inflight) return;
  const seq = ++s.seq, ctl = new AbortController();
  s.inflight = ctl;
  /** @type {import("../lib/api.js").Reply | null} */
  let r = null;
  /** @type {any} */
  let failure = null;
  try {
    r = await page.api.sockets(ctl.signal);
  } catch (e) {
    failure = e;
  }
  if (s.inflight === ctl) s.inflight = null;
  // Closed meanwhile, or a newer scan started: this answer is dropped.
  if (!s.open || seq !== s.seq) return;
  if (failure || !r || !r.ok) {
    say(page, failure || !r ? noAnswer(failure) : explain(r).text, true);
    s.data = null;
    s.text = null;
    $("sockets-tree").replaceChildren();
    $("sockets-head").replaceChildren();
    $("sockets-note").hidden = true;
    return;
  }
  say(page, "");
  const text = JSON.stringify(r.body);
  if (text === s.text) return;
  s.text = text;
  s.data = r.body;
  renderTree(page);
}

/** A fresh scan, after a service was added: the one out, if any, is dropped. @param {Page} page */
export function scanNow(page) {
  const s = page.store.sockets;
  if (!s.open) return;
  if (s.inflight) { s.inflight.abort(); s.inflight = null; s.seq++; }
  scan(page);
}

/** @param {Page} page */
function stopScanning(page) {
  const s = page.store.sockets;
  s.open = false;
  if (s.stop) { s.stop(); s.stop = null; }
  s.seq++;
  if (s.inflight) { s.inflight.abort(); s.inflight = null; }
}

/** The pop-up's status line: scanning, or why the scan failed. @param {Page} page @param {string} text @param {boolean} [isError] */
function say(page, text, isError) {
  const st = $("sockets-status");
  st.textContent = text;
  st.hidden = !text;
  st.className = "dialog-message" + (isError ? " err" : "");
}

/** The service that forwards to a line's port, shown in Services: the pop-up closes, and its row takes the focus.
 * @param {Page} page @param {string} id */
export function showService(page, id) {
  closeDialog(page, "sockets-dialog");
  const row = [...document.querySelectorAll("#services [data-service]")].find((r) => r.getAttribute("data-service") === id);
  if (!row) return;
  for (const r of document.querySelectorAll("#services .flash")) r.classList.remove("flash");
  row.classList.add("flash");
  if (typeof row.scrollIntoView === "function") row.scrollIntoView({ block: "center" });
  const box = page.store.controls.get("service-enabled|" + id);
  if (box) box.focus();
}
