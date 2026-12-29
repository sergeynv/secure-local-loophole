// @ts-check
// Server certificates and CAs (docs/DESIGN.md 3, 4): each CA's number, name, ranges, fingerprint and the rules using
// it, then beneath it, as a tree, the server certificates it issued: each one's short fingerprint, until when, and
// the addresses it names, a line each with the interface that has it now and the label of that one's rule (an address
// no interface has now, bare). The state holds one server certificate per CA, naming the Mac's addresses in its
// ranges; the tree takes as many as it's given. Then its problem; retired ones shown as such. Remove only a CA no rule
// uses, saying its profile then has to go from each device. Replace the CAs opens its dialog: nothing replaces a CA
// without that explicit step. New in SLL, from the certificate parts of smgw's web/ui/views/certificates.js and
// options.js.

import { $, el } from "../lib/dom.js";
import { day, grouped, list, shortSHA } from "../lib/format.js";
import { addressInterface } from "../model/iface.js";
import { ask, control } from "./ask.js";
import { certLink } from "./certificates.js";
import { interfaceAndRule } from "./networks.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** A CA's server certificates, as the tree draws them: the state's one, or none. @param {any} c @returns {any[]} */
export const serverCertificates = (c) => (c.server ? [c.server] : []);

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
    el("dt", {}, "Names"), el("dd", { class: "value" }, c.ranges.join(", ")),
    el("dt", {}, "SHA-256"), el("dd", { class: "fp" }, c.certificate
      ? certLink(page, c.certificate, grouped(c.sha256), "ca", label, "Show " + label + "'s certificate")
      : el("span", { class: "dim" }, "not loaded")),
    el("dt", {}, "Used by"), el("dd", {}, c.rules.length ? list(c.rules) : el("span", { class: "dim" }, "no rule")),
  ];
  const servers = serverCertificates(c);
  return el("div", { class: "ca" + (c.retired ? " retired" : "") + (c.problem ? " troubled" : ""), "data-ca": String(c.number) },
    el("h3", {}, label, c.name ? el("span", { class: "dim ca-name" }, " · " + c.name) : null,
      c.retired ? el("span", { class: "retired-badge" }, "retired") : null),
    el("dl", { class: "kv" }, ...rows),
    servers.length ? el("ul", { class: "server-certs", "aria-label": label + "'s server certificates" },
      ...servers.map((v) => serverItem(page, label, v)))
      : c.retired ? null : el("ul", { class: "server-certs" }, el("li", { class: "server-cert dim" }, "no server certificate now")),
    c.problem ? el("p", { class: "no" }, "Can't be used: " + c.problem) : null,
    c.rules.length ? el("p", { class: "dim" }, "Remove " + (c.rules.length === 1 ? "its rule" : "its rules") + " first to remove it.")
      : el("p", {}, removeCA(page, c, ready)));
}

/** A server certificate in its CA's tree: "server certificate <short fingerprint> until <day>", the fingerprint a link
 * to its pop-up; beneath it, "naming:" and a line for each address it names. @param {Page} page @param {string} label
 * @param {any} v */
function serverItem(page, label, v) {
  const s = page.store.state;
  return el("li", { class: "server-cert", "data-server": v.sha256 },
    el("div", { class: "server-line" }, "server certificate ",
      el("span", { class: "fp" }, certLink(page, v.certificate, shortSHA(v.sha256), "server", label + "'s server certificate")),
      " until " + day(v.not_after)),
    el("div", { class: "server-naming" }, el("span", { class: "dim" }, "naming:"),
      v.addresses.length ? el("ul", { class: "plain addresses" }, ...v.addresses.map((/** @type {string} */ a) => {
        const i = addressInterface(a, s);
        return el("li", {}, el("span", { class: "value" }, a), ...(i ? [" ", ...interfaceAndRule(i, s)] : []));
      })) : el("span", { class: "dim" }, "no address yet")));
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
