// @ts-check
// Networks (docs/DESIGN.md 4): the interfaces, a table with each one's label (the badge of what it is), its address
// and prefix, and the rule that trusts it, its row green when one does, its verdict and why its tooltip, and why
// nothing opens on it when it's trusted but unusable; the rules, each with its CA (a link to its certificate) and the
// interfaces it trusts now, each removable (its CA stays); Trust networks, the one step that trusts everything the Mac
// is on now, which opens the trust dialog. A fresh install has no rule: the page says so, and offers it. Adapted from
// smgw's web/ui/views/options.js: rules are read from the system by the daemon, never typed or staged.

import { $, el, labelNode } from "../lib/dom.js";
import { kindLabel, verdictTip } from "../model/iface.js";
import { caOf, interfacesOn, ruleWhat } from "../model/networks.js";
import { withPrefix } from "../model/sockets-tree.js";
import { ask, control } from "./ask.js";
import { certLink } from "./certificates.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** @param {Page} page */
export function renderNetworks(page) {
  const s = page.store.state, ready = s.health.state === "ready";

  const ifaces = $("interfaces");
  ifaces.replaceChildren();
  if (s.interfaces.length) {
    ifaces.append(el("thead", {}, el("tr", {}, ...["Interface", "Addresses", "Trusted"].map((h) => el("th", {}, h)))),
      el("tbody", {}, ...s.interfaces.map(interfaceRow)));
  } else {
    ifaces.append(el("tbody", {}, el("tr", {},
      el("td", { class: "dim" }, ready ? "No interface reported." : "Nothing to show until it's ready."))));
  }

  const t = $("rules");
  t.replaceChildren();
  if (s.rules.length) {
    t.append(el("thead", {}, el("tr", {}, ...["Rule", "Network", "Subnet", "CA", "Now on (interface)", ""].map((h) => el("th", {}, h)))));
    const body = el("tbody", {});
    for (const r of s.rules) {
      const on = interfacesOn(r, s);
      body.append(el("tr", { "data-rule": r.id },
        el("td", { class: "rule-name nowrap" }, r.id),
        el("td", {}, ruleWhat(r)),
        el("td", { class: "nowrap" }, r.subnet),
        el("td", { class: "nowrap" }, caCell(page, r, s)),
        el("td", {}, ...(on.length ? on.flatMap((i, j) => (j ? [", ", labelNode(kindLabel(i))] : [labelNode(kindLabel(i))]))
          : [el("span", { class: "dim" }, "not connected")])),
        el("td", { class: "actions" }, removeRule(page, r, ready))));
    }
    t.append(body);
  }
  $("trust-offer").hidden = s.rules.length > 0 || !ready;
  control(page, "trust", $("trust"), !ready);
}

/** An interface's row: its label with the badge of what it is, its address and prefix or nothing, the rule that trusts
 * it or nothing (and why nothing opens on it, when that's so). Its verdict and why is the row's tooltip and the Trusted
 * cell's accessible name, so a blank cell still says why. @param {any} i */
function interfaceRow(i) {
  const verdict = verdictTip(i);
  return el("tr", { class: "iface-row" + (i.trusted ? " trusted" : ""), "data-interface": i.bsd, title: verdict },
    el("td", {}, labelNode(kindLabel(i))),
    el("td", { class: "nowrap" }, i.address ? withPrefix(i.address, i.subnet) : ""),
    el("td", { "aria-label": verdict + (i.unusable ? ". Nothing opens here: " + i.unusable : "") },
      i.trusted ? i.network || "a rule" : "",
      i.unusable ? el("div", { class: "warn unusable" }, "Nothing opens here: " + i.unusable) : null));
}

/** A rule's CA: a link that opens its certificate in the certificate dialog; its number alone while the certificate
 * isn't loaded; or that none names its subnet. @param {Page} page @param {any} r @param {any} s */
function caCell(page, r, s) {
  if (!r.ca) return el("span", { class: "warn" }, "none names it");
  const c = caOf(r, s), label = "CA " + r.ca;
  return c && c.certificate ? certLink(page, c.certificate, label, "rule|" + r.id, label, "Show " + label + "'s certificate") : label;
}

/** @param {Page} page @param {any} r @param {boolean} ready */
function removeRule(page, r, ready) {
  const b = el("button", { type: "button", class: "danger" }, "Remove");
  control(page, "rule-remove|" + r.id, b, !ready);
  b.addEventListener("click", async () => {
    const ca = r.ca ? "CA " + r.ca + " stays, so trusting this network again needs nothing on the devices." : "";
    if (!window.confirm("Stop trusting " + r.id + "? Its listeners close at once. " + ca)) return;
    await ask(page, { key: "rule-remove|" + r.id, control: b, waiting: "Removing " + r.id + "…",
      call: () => page.api.removeRule(r.id), done: (x) => x.body.message });
  });
  return b;
}
