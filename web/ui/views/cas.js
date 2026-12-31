// @ts-check
// Certificates (docs/DESIGN.md 3, 4, 8): a card for each certificate authority, headed by a seal: its subnets, each with
// the interfaces on it now as chips (the status bar's colours, model/status.js) or "Not in use"; until when; its
// fingerprint, a link to its certificate; in it, a row for each server certificate it signed: the addresses it names, each
// with the interface that has it now the same way; until when; its
// fingerprint. Green while it's in use; a retired one grey, one that can't be used outlined in red with why. The state
// holds one server certificate per CA; a card takes as many as it's given. Remove only for a CA no rule uses, saying its
// profile then has to go from each device. Replace the CA opens its dialog: nothing replaces a CA without that explicit
// step. New in SLL, from the certificate parts of smgw's web/ui/views/certificates.js and options.js.

import { $, cardHead, chip, el, field, notInUse, rowName, whereTable } from "../lib/dom.js";
import { shortSHA } from "../lib/format.js";
import { addressInterface } from "../model/iface.js";
import { inSubnet } from "../model/networks.js";
import { interfaceChip } from "../model/status.js";
import { ask, control } from "./ask.js";
import { certLink, validUntil } from "./certificates.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** A CA's server certificates, as its card draws them: the state's one, or none. @param {any} c @returns {any[]} */
export const serverCertificates = (c) => (c.server ? [c.server] : []);

/** What the page calls a CA, on its card and heading its certificate. @param {number} n */
export const caName = (n) => "Certificate authority (CA " + n + ")";

/** @param {Page} page */
export function renderCAs(page) {
  const s = page.store.state, ready = s.health.state === "ready";
  $("cas").replaceChildren(...s.cas.map((/** @type {any} */ c) => caCard(page, c, ready)),
    ...(s.cas.length ? [] : [el("p", { class: "dim" }, "None yet. Trusting a network makes one, for its subnet.")]));
  const active = s.cas.filter((/** @type {any} */ c) => !c.retired).length;
  $("replace").textContent = active > 1 ? "Replace the CAs" : "Replace the CA";
  control(page, "replace", $("replace"), !ready || (!active && !s.rules.length));
}

/** What a CA is for, under its name; a retired one says what became of it. @param {any} c */
function caLine(c) {
  if (c.retired) return "Retired: a newer one took its place";
  return "Installed on the enrolled devices" + (c.rules.length ? "" : ". No trust rule uses it");
}

/** A CA's subnets, each with the interfaces on it now; none for one that serves nothing. @param {any} c @param {any} s */
function subnetTable(c, s) {
  const serves = !c.retired && !c.problem;
  return whereTable("Subnets", c.ranges.map((/** @type {string} */ range) => {
    const on = !serves ? [] : s.interfaces.filter((/** @type {any} */ i) => i.trusted && i.address && inSubnet(i.address, range));
    return [range, on.length ? on.map((/** @type {any} */ i) => chip(interfaceChip(i, s)))
      : notInUse(serves ? "This Mac isn't on this subnet now" : "This CA serves nothing now")];
  }));
}

/** @param {Page} page @param {any} c @param {boolean} ready */
function caCard(page, c, ready) {
  const s = page.store.state, good = !c.retired && !c.problem, servers = serverCertificates(c), removable = !c.rules.length;
  return el("div", { class: "card" + (good ? " good" : "") + (c.retired ? " plain retired" : "") + (c.problem ? " troubled" : ""),
    "data-ca": String(c.number) },
  cardHead({ mark: "seal", idle: !good, title: caName(c.number), titleTip: c.name || null, line: [caLine(c)] },
    subnetTable(c, s), validUntil(page, c.not_after), field("Fingerprint", c.certificate ? certLink(page, c.certificate, shortSHA(c.sha256), "ca", caName(c.number))
      : el("span", { class: "dim" }, "Not loaded"), "fp")),
  c.problem ? el("p", { class: "card-row no" }, "Can't be used: " + c.problem) : null,
  ...(servers.length ? servers.map((v) => serverRow(page, c, v))
    : c.retired || c.problem ? [] : [el("div", { class: "card-row dim" }, "No server certificate now")]),
  removable ? el("div", { class: "card-row edit-remove" }, removeCA(page, c, ready),
    el("span", { class: "dim" }, "Then remove its profile from each device too.")) : null);
}

/** @param {Page} page @param {any} c @param {any} v */
function serverRow(page, c, v) {
  const s = page.store.state;
  return el("div", { class: "card-row server-row", "data-server": v.sha256 },
    rowName("certificate", "Server certificate"),
    v.addresses.length ? whereTable("Addresses", v.addresses.map((/** @type {string} */ a) => {
      const i = addressInterface(a, s);
      // The address stands beside it already, so the chip leaves it out.
      return [a, i ? chip({ ...interfaceChip(i, s), lead: "" }) : notInUse("No interface has this address now")];
    })) : field("Addresses", "None yet", "where"),
    validUntil(page, v.not_after),
    field("Fingerprint", certLink(page, v.certificate, shortSHA(v.sha256), "server", "Server certificate", "Show CA " + c.number + "'s server certificate"), "fp"));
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
