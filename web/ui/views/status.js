// @ts-check
// The status bar (docs/DESIGN.md 8), above the sections, in three columns side by side: the trusted networks, the
// enrolled devices, the services, each with a chip for each of them, whose colour says how it is (model/status.js has
// the words); where nothing is trusted here, why nothing is served, with Trust a network. Hidden until the daemon is
// ready: a banner says why then. New in SLL.

import { $, chip, el } from "../lib/dom.js";
import { statusOf } from "../model/status.js";
import { control } from "./ask.js";
import { openTrust } from "./trust-dialog.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** @param {Page} page */
export function renderStatus(page) {
  const box = $("status"), s = statusOf(page.store.state, page.store.processes, page.env.now());
  box.hidden = !s;
  box.replaceChildren(...(s ? Object.entries(s).map(([name, c]) => column(page, name, c)) : []));
}

/** @param {Page} page @param {string} name @param {import("../model/status.js").Column} c */
function column(page, name, c) {
  const box = el("div", { class: "status-column", "data-column": name }, el("p", { class: "status-title" }, c.title),
    c.sub ? el("p", { class: "status-sub" }, c.sub) : null,
    c.chips.length ? el("ul", { class: "chips" }, ...c.chips.map((x) => el("li", {}, chip(x)))) : null);
  if (c.offerTrust) {
    const b = control(page, "status-trust", el("button", { type: "button" }, "Trust a network"));
    b.addEventListener("click", () => openTrust(page, { key: "status-trust", el: b }));
    box.append(b);
  }
  return box;
}
