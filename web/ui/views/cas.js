// @ts-check
// Certificate authorities (docs/DESIGN.md 3, 4): each CA's number, name, ranges and fingerprint, its server certificate
// (the addresses it names, until when), the rules using it, its problem, retired ones shown as such. Remove only a CA no
// rule uses, saying its profile then has to go from each device. Replace the CAs opens its dialog: nothing replaces a
// CA without that explicit step. New in SLL, from the certificate parts of smgw's web/ui/views/certificates.js and
// options.js.

import { $, el, labelNode } from "../lib/dom.js";
import { day, grouped, list } from "../lib/format.js";
import { addressLabel } from "../model/iface.js";
import { ask, control } from "./ask.js";
import { certLink } from "./certificates.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** @param {Page} page */
export function renderCAs(page) {
  const s = page.store.state, ready = s.health.state === "ready";
  const box = $("cas");
  box.replaceChildren();
  for (const c of s.cas) box.append(caCard(page, c, ready));
  if (!s.cas.length) box.append(el("p", { class: "dim" }, "No CA yet. Trusting a network makes one, naming its subnet."));
  const active = s.cas.filter((/** @type {any} */ c) => !c.retired).length;
  control(page, "replace", $("replace"), !ready || (!active && !s.rules.length));
}

/** @param {Page} page @param {any} c @param {boolean} ready */
function caCard(page, c, ready) {
  const label = "CA " + c.number;
  const rows = [
    el("dt", {}, "Names"), el("dd", { class: "mono" }, c.ranges.join(", ")),
    el("dt", {}, "SHA-256"), el("dd", { class: "fp" }, c.certificate
      ? certLink(page, c.certificate, grouped(c.sha256), "ca", label, "Show " + label + "'s certificate")
      : el("span", { class: "dim" }, "not loaded")),
  ];
  if (c.server) {
    const v = c.server;
    rows.push(el("dt", {}, "Server certificate"), el("dd", {},
      el("span", { class: "fp" }, certLink(page, v.certificate, grouped(v.sha256.slice(0, 16)) + " …", "server", label + "'s server certificate")),
      " until " + day(v.not_after) + (v.addresses.length ? ", naming" : ", naming no address yet"),
      v.addresses.length ? el("ul", { class: "plain addresses" }, ...v.addresses.map((/** @type {string} */ a) => {
        const on = addressLabel(a, page.store.state);
        return el("li", {}, el("span", { class: "mono" }, a), on ? " " : "", on ? labelNode(on) : "");
      })) : null));
  }
  rows.push(el("dt", {}, "Used by"), el("dd", {}, c.rules.length ? list(c.rules) : el("span", { class: "dim" }, "no rule")));
  return el("div", { class: "ca" + (c.retired ? " retired" : "") + (c.problem ? " troubled" : ""), "data-ca": String(c.number) },
    el("h3", {}, label, c.name ? el("span", { class: "dim ca-name" }, " · " + c.name) : null,
      c.retired ? el("span", { class: "retired-badge" }, "retired") : null),
    el("dl", { class: "kv" }, ...rows),
    c.problem ? el("p", { class: "no" }, "Can't be used: " + c.problem) : null,
    c.rules.length ? el("p", { class: "dim" }, "Remove " + (c.rules.length === 1 ? "its rule" : "its rules") + " first to remove it.")
      : el("p", {}, removeCA(page, c, ready)));
}

/** @param {Page} page @param {any} c @param {boolean} ready */
function removeCA(page, c, ready) {
  const b = el("button", { type: "button", class: "danger" }, "Remove CA " + c.number);
  control(page, "ca-remove|" + c.number, b, !ready);
  b.addEventListener("click", async () => {
    if (!window.confirm("Remove CA " + c.number + "? Its key and files are deleted. Then remove its profile from each device: "
      + "Settings › General › VPN & Device Management.")) return;
    await ask(page, { key: "ca-remove|" + c.number, control: b, waiting: "Removing CA " + c.number + "…",
      call: () => page.api.removeCA(c.number), done: (r) => r.body.message });
  });
  return b;
}
