// @ts-check
// Networks (docs/DESIGN.md 4): each interface with its label, its trust and why, and why nothing opens on it when it's
// trusted but unusable; the rules, each removable (its CA stays); Trust networks, the one step that trusts everything
// the Mac is on now, which opens the trust dialog. A fresh install has no rule: the page says so, and offers it.
// Adapted from smgw's web/ui/views/options.js: rules are read from the system by the daemon, never typed or staged.

import { $, el, labelNode } from "../lib/dom.js";
import { interfaceLabel } from "../model/iface.js";
import { interfacesOn, ruleWhat } from "../model/networks.js";
import { withPrefix } from "../model/sockets-tree.js";
import { ask, control } from "./ask.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** @param {Page} page */
export function renderNetworks(page) {
  const s = page.store.state, ready = s.health.state === "ready";

  const ifaces = $("interfaces");
  ifaces.replaceChildren();
  for (const i of s.interfaces) {
    ifaces.append(el("li", { class: "iface-row" + (i.trusted ? " trusted" : "") },
      labelNode(interfaceLabel(i)),
      i.address ? el("span", { class: "mono dim", title: i.subnet ? "subnet " + i.subnet : null }, withPrefix(i.address, i.subnet)) : null,
      el("span", { class: i.trusted ? "ok" : "dim" }, i.trusted ? "trusted by " + (i.network || "a rule") + ": " + i.reason : "not trusted: " + i.reason),
      i.unusable ? el("span", { class: "warn unusable" }, "Nothing opens here: " + i.unusable) : null));
  }
  if (!s.interfaces.length) ifaces.append(el("li", { class: "dim" }, ready ? "No interface reported." : "Nothing to show until it's ready."));

  const t = $("rules");
  t.replaceChildren();
  if (s.rules.length) {
    t.append(el("thead", {}, el("tr", {}, ...["Rule", "Network", "Subnet", "CA", "Now on", ""].map((h) => el("th", {}, h)))));
    const body = el("tbody", {});
    for (const r of s.rules) {
      const on = interfacesOn(r, s);
      body.append(el("tr", { "data-rule": r.id },
        el("td", { class: "mono" }, r.id),
        el("td", {}, ruleWhat(r)),
        el("td", { class: "mono" }, r.subnet),
        el("td", { class: "nowrap" }, r.ca ? "CA " + r.ca : el("span", { class: "warn" }, "none names it")),
        el("td", {}, ...(on.length ? on.flatMap((i, j) => (j ? [", ", labelNode(interfaceLabel(i))] : [labelNode(interfaceLabel(i))]))
          : [el("span", { class: "dim" }, "not connected")])),
        el("td", { class: "actions" }, removeRule(page, r, ready))));
    }
    t.append(body);
  }
  $("trust-offer").hidden = s.rules.length > 0 || !ready;
  control(page, "trust", $("trust"), !ready);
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
