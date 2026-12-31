// @ts-check
// The page's head (docs/DESIGN.md 8): the host's label and the version; the daemon's health, refused with its reason,
// or starting, shown before everything; and the state's notices, each a banner. The status bar is views/status.js. Adapted from smgw's
// web/ui/views/header.js: no CA fingerprint, policy version, prompt alarm, dev mode or builds; ask() moved to ask.js.

import { $, el } from "../lib/dom.js";
import { PRODUCT, sentence } from "../lib/format.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** @param {Page} page */
export function renderHeader(page) {
  const s = page.store.state;
  $("host").textContent = s.host_label || "";
  $("version").textContent = "Version " + s.version;

  const banners = $("banners");
  banners.replaceChildren();
  if (s.health.state === "refused") {
    banners.append(el("div", { class: "banner refused", role: "alert" },
      el("strong", {}, "Nothing is open on the network."), " ", sentence(s.health.reason || "the daemon refused its state")));
  }
  if (s.health.state === "starting") banners.append(el("div", { class: "banner info" }, PRODUCT + " is starting…"));
  // On a fresh install the status bar says this already, with its button.
  const said = s.health.state === "ready" && !s.rules.length ? /^Trust a network to start\b/ : null;
  for (const n of s.notices || []) if (!said || !said.test(n)) banners.append(el("div", { class: "banner notice" }, n));
}

/** The daemon doesn't answer, or answers something else: a banner apart from the state's, which stays as drawn; none
 * once it answers again. @param {string | null} text */
export function renderOffline(text) {
  const o = $("offline");
  o.hidden = !text;
  o.textContent = text || "";
}
