// @ts-check
// Network (docs/DESIGN.md 4, 8): a card for each trust rule, green while an interface passes it, headed by a shield, its
// id, what a network must be to pass it, and Edit, which holds the rest (views/rule-dialog.js). In it, a row for each
// interface that passes it now, headed by its network's own name (a Wi-Fi's SSID, an Ethernet's adapter): what it is, its
// BSD name, its address (a link to SLL's home page there, only while that's open), its security or its router, and SLL's
// own switch for it. Switched off, nothing is
// served there and its row alone turns white: the rule still trusts it, so its card and shield stay as they are. Why
// nothing opens on a trusted interface shows in its row; its verdict and why is the row's tooltip.
// Then the interfaces no rule lets through, in one grey card: those with a network first, a row each (with, for a Wi-Fi
// whose name macOS hides, why in plain words and a way to ask for Location or where to turn it on), the rest a list, folded in one line.
// Trust a network, the one step that trusts what the Mac is on now, opens the trust dialog; a fresh install has no rule,
// and the page offers it. Adapted from smgw's web/ui/views/options.js: rules are read from the system by the daemon,
// never typed or staged.

import { $, cardHead, chevron, el, field, rowName, switchBox } from "../lib/dom.js";
import { kindName, kindOf, netName, portName, verdictTip } from "../model/iface.js";
import { hiddenName, idleWords, interfacesOn, reportedSecurity, ruleLine, untrusted } from "../model/networks.js";
import { ask, control } from "./ask.js";
import { openRule } from "./rule-dialog.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** @param {Page} page */
export function renderNetworks(page) {
  const s = page.store.state, ready = s.health.state === "ready";
  $("rules").replaceChildren(...s.rules.map((/** @type {any} */ r) => ruleCard(page, r, ready)));
  const u = untrusted(s), box = $("untrusted"), was = box.querySelector("details"), open = !!was && was.open;
  box.replaceChildren();
  if (u.connected.length || u.idle.length) box.append(untrustedCard(page, u, ready, open));
  else if (!s.interfaces.length) box.append(el("p", { class: "dim" }, ready ? "No interface reported." : "Nothing to show until it's ready."));
  $("trust-offer").hidden = s.rules.length > 0 || !ready;
  control(page, "trust", $("trust"), !ready);
}

/** @param {Page} page @param {any} r @param {boolean} ready */
function ruleCard(page, r, ready) {
  const on = interfacesOn(r, page.store.state), key = "rule-edit|" + r.id;
  const edit = control(page, key, el("button", { type: "button", "aria-label": "Edit " + r.id }, "Edit"), !ready);
  edit.addEventListener("click", () => openRule(page, r.id, { key, el: edit }));
  return el("div", { class: "card" + (on.length ? " good" : ""), id: "rule-" + r.id, "data-rule": r.id },
    cardHead({ mark: "shield", idle: !on.length, title: r.id, line: [ruleLine(r)] }, edit),
    ...(on.length ? on.map((i) => trustedRow(page, r, i, ready))
      : [el("div", { class: "card-row dim" }, "This Mac isn't on this network right now")]));
}

/** What an interface's row says of its network: a Wi-Fi's security, else its router. @param {any} i */
const networkField = (i) => (i.kind === "wifi" ? field("Security", reportedSecurity(i.security))
  : field("Router", i.router ? el("span", { class: "num-text" }, i.router) : null));

/** @param {Page} page @param {any} r @param {any} i @param {boolean} ready */
function trustedRow(page, r, i, ready) {
  const s = page.store.state, off = !!i.switched_off;
  const home = !off && s.listeners.some((/** @type {any} */ l) => l.kind === "home" && l.status === "open" && l.address === i.address);
  const address = !i.address ? null : home
    ? el("a", { class: "num-text", href: "https://" + i.address + ":" + s.home.port + "/", target: "_blank", rel: "noopener noreferrer",
      title: "Open SLL's home page at " + i.address + ", as an enrolled device sees it" }, i.address)
    : el("span", { class: "num-text" }, i.address);
  return el("div", { class: "card-row iface-row" + (off ? " off" : ""), "data-interface": i.bsd, title: verdictTip(i) },
    el("div", { class: "iface-fields" }, rowName(kindOf(i), netName(i)), field("Type", kindName(i)), field("Interface", i.bsd),
      field("Address", address), networkField(i)),
    el("div", { class: "field sll-field" }, el("div", { class: "field-label", "aria-hidden": "true" }, "On"), sllSwitch(page, r, i, ready)),
    i.unusable ? el("p", { class: "row-note warn" }, "Nothing opens here: " + i.unusable) : null);
}

/** SLL's switch for one interface: off closes every listener there and stays off, after the Mac left and came back too,
 * until it's switched on again. A refusal puts it back. @param {Page} page @param {any} r @param {any} i
 * @param {boolean} ready */
function sllSwitch(page, r, i, ready) {
  const key = "sll|" + r.id + "|" + i.bsd, name = netName(i);
  const box = switchBox("SLL on " + name + (i.address ? ", " + i.address : ""), !i.switched_off);
  control(page, key, box, !ready);
  box.addEventListener("change", async () => {
    const on = box.checked;
    const a = await ask(page, { key, control: box, waiting: (on ? "Switching SLL on" : "Switching SLL off") + " on " + name + "…",
      call: () => page.api.switchInterface(r.id, i.bsd, on), done: (x) => x.body.message });
    if (!a || !a.ok) box.checked = !on;
  });
  return box;
}

/** @param {Page} page @param {{connected: any[], idle: any[]}} u @param {boolean} ready
 * @param {boolean} open whether the fold of the rest was open, so a redraw leaves it as it is */
function untrustedCard(page, u, ready, open) {
  return el("div", { class: "card plain", id: "untrusted-card" },
    cardHead({ mark: "shield-x", idle: true, title: "Untrusted interfaces", line: ["No rule lets these through, so nothing is served on them"] }),
    ...u.connected.map((i) => untrustedRow(page, i, ready)),
    u.idle.length ? el("details", { class: "fold", open },
      control(page, "idle-interfaces", el("summary", {}, chevron(), idleWords(u.idle.length))),
      el("ul", { class: "idle-list" }, ...u.idle.map((i) =>
        el("li", { "data-interface": i.bsd, title: verdictTip(i) }, portName(i), " ", el("span", { class: "dim" }, i.bsd))))) : null);
}

/** @param {Page} page @param {any} i @param {boolean} ready */
function untrustedRow(page, i, ready) {
  const hidden = i.ssid_hidden ? hiddenName(page.store.state.location) : null;
  return el("div", { class: "card-row iface-row", "data-interface": i.bsd, title: verdictTip(i) },
    el("div", { class: "iface-fields" }, rowName(kindOf(i), netName(i)), field("Type", kindName(i)), field("Interface", i.bsd),
      field("Address", i.address ? el("span", { class: "num-text" }, i.address) : null), networkField(i)),
    hidden ? el("div", { class: "row-note warn hidden-name" }, hidden.text, hidden.ask ? " " : null,
      hidden.ask ? askLocation(page, ready) : null) : el("span", { class: "sr-only" }, verdictTip(i)));
}

/** Asks macOS for Location, which shows its prompt on the Mac's screen; the answer shows at the next poll. One per
 * hidden interface, one action. @param {Page} page @param {boolean} ready */
function askLocation(page, ready) {
  const b = el("button", { type: "button" }, "Ask for Location");
  control(page, "location", b, !ready);
  b.addEventListener("click", () => ask(page, { key: "location", control: b, waiting: "Asking macOS for Location…",
    call: () => page.api.requestLocation(), done: (x) => x.body.message }));
  return b;
}
