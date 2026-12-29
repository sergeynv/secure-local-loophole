// @ts-check
// The admin page on localhost:9171 (docs/DESIGN.md 8), wired: the store, the API client, the views, the poll. It reads
// /api/v1/state at load and every 3 s with its ETag, and renders only when the state changed (a 304 keeps what's
// drawn), or when the local calendar day has (its Today, Yesterday and days left go by it). Every action is one
// request, through ask(). Every certificate is a link that opens it, taken apart, in a dialog; Add a service opens the
// sockets pop-up, which scans only while it's open; Trust networks and Replace the CAs open their dialogs, and every
// Rename the Rename dialog. The Services' Process column asks for a scan of its own once at load, after a service
// changed and on Scan again, never on the poll (views/processes.js). boot() is main.js's, and the DOM tests'. Adapted from
// smgw's web/ui/app.js: no staging, grid, approver, dev mode or builds.

import { createAPI } from "./lib/api.js";
import { $, el } from "./lib/dom.js";
import { day, PRODUCT } from "./lib/format.js";
import { createStore } from "./lib/store.js";
import { mountCertDialog } from "./views/cert-dialog.js";
import { renderCAs } from "./views/cas.js";
import { mountDevices, renderDevices, renderSetup } from "./views/devices.js";
import { mountExposeDialog } from "./views/expose-dialog.js";
import { renderHeader, renderOffline } from "./views/header.js";
import { mountLog } from "./views/log.js";
import { renderNetworks } from "./views/networks.js";
import { scanProcesses } from "./views/processes.js";
import { mountRenameDialog } from "./views/rename-dialog.js";
import { mountReplaceDialog } from "./views/replace-dialog.js";
import { renderServices } from "./views/services.js";
import { mountSockets } from "./views/sockets-dialog.js";
import { mountTrustDialog } from "./views/trust-dialog.js";

/** @typedef {import("./lib/store.js").Page} Page */
/** @typedef {import("./lib/store.js").Env} Env */

export const POLL_EVERY = 3000;

/** Every view, from the last state; focus stays on the control it was on, redrawn. @param {Page} page */
function render(page) {
  const focused = /** @type {any} */ (document.activeElement);
  const key = focused && focused.getAttribute && $("page").contains(focused) ? focused.getAttribute("data-key") : null;
  renderHeader(page);
  renderServices(page);
  renderNetworks(page);
  renderCAs(page);
  renderSetup(page);
  renderDevices(page);
  const back = key ? page.store.controls.get(key) : null;
  if (back && back !== focused && back.isConnected) back.focus();
}

/** The message line: what an action is doing, or what it did, with the refusal's issues. @param {string} [text]
 * @param {boolean} [isError] @param {string[]} [issues] */
function say(text, isError, issues) {
  const m = $("message");
  m.hidden = !text;
  m.className = "message" + (isError ? " err" : "");
  m.replaceChildren(text || "", ...(issues && issues.length ? [el("ul", {}, ...issues.map((i) => el("li", {}, i)))] : []));
}

/** Starts the page on this document: the listeners, the first load and the Process column's first scan, the poll.
 * @param {Env} env @returns {Page} */
export function boot(env) {
  const store = createStore();
  const meta = /** @type {HTMLMetaElement | null} */ (document.querySelector('meta[name="sll-csrf"]'));
  const api = createAPI({ csrf: meta ? meta.content : "", transport: env.transport, after: env.after });
  /** @type {Page} */
  const page = { store, api, env, say, load, render: () => render(page) };

  // The state: rendered when it changed (a 304 skips it, unless the local calendar day changed since it was drawn).
  // Its ETag is kept only once it rendered, so a render that failed is tried again on the next poll. A daemon that
  // doesn't answer is a banner; the last state stays drawn. The poll skips its turn while a load is still out, so a
  // daemon that's slow to answer doesn't pile requests up; an answer older than one already drawn is dropped.
  let loading = 0, asked = 0, drawn = 0, drawnOn = "";
  async function load() {
    loading++;
    const mine = ++asked;
    try {
      const r = await api.state(store.etag);
      if (mine < drawn) return;
      renderOffline(null);
      const today = day(env.now());
      if (!r) {
        if (store.state && today !== drawnOn) { render(page); drawnOn = today; }
        return;
      }
      drawn = mine;
      store.state = r.state;
      render(page);
      drawnOn = today;
      store.etag = r.etag;
    } catch (e) {
      renderOffline(PRODUCT + " isn't answering: " + ((e && /** @type {any} */ (e).message) || e)
        + ". The page shows what it last read, and tries again every 3 s.");
    } finally {
      loading--;
    }
  }

  mountCertDialog(page);
  mountSockets(page);
  mountExposeDialog(page);
  mountTrustDialog(page);
  mountReplaceDialog(page);
  mountRenameDialog(page);
  mountDevices(page);
  mountLog(page);

  load();
  scanProcesses(page);
  env.every(POLL_EVERY, () => { if (!loading) load(); });
  return page;
}
