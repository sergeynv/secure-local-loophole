// @ts-check
// Networks (docs/DESIGN.md 4): the interfaces, a table with each one's label (the badge of what it is), its address and
// prefix, and the label of the rule that trusts it, its row green when one does, its verdict and why its tooltip, why
// nothing opens on it when it's trusted but unusable, and, for a Wi-Fi whose name macOS hides, why in plain words with a
// way to ask for Location (or where to turn it on); the rules, each by its label (the seal when an interface passes it
// now, a dim outline when none does), its network as YAML would write it, its subnet first, and the
// interfaces that pass it now, each renamable (its name, which is its id, and nothing else, in the Rename dialog) and
// removable (its CAs stay), by the two square icon buttons the services have, a pencil and a bin; each table under a
// title of its own, Interfaces and Trust rules; Live at and the CAs' section link the CAs; Trust networks, the
// one step that trusts everything the Mac is on now, which opens the trust dialog. A fresh install has no rule: the
// page says so, and offers it. Adapted from smgw's web/ui/views/options.js: rules are read from the system by the
// daemon, never typed or staged.

import { $, el, iconButton, labelNode, ruleLabel } from "../lib/dom.js";
import { interfaceLabel, kindLabel, verdictTip } from "../model/iface.js";
import { foldID, hiddenName, interfacesOn, passWords, passWordsOf, RULE_NAME_HINT, ruleFields, ruleIDProblem } from "../model/networks.js";
import { withPrefix } from "../model/sockets-tree.js";
import { ask, control } from "./ask.js";
import { openRename } from "./rename-dialog.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** An interface named with the rule it's on: its label, with the badge of what it is, then, when it's trusted, its
 * rule's label: "🛜 Office Wi-Fi (en0 · Wi-Fi) ✅ office-wifi". For the addresses a server certificate names.
 * @param {any} i @param {any} s @returns {any[]} */
export function interfaceAndRule(i, s) {
  const label = labelNode(interfaceLabel(i));
  return i.trusted && i.network ? [label, " ", ruleLabel(i.network, passWordsOf(i.network, s))] : [label];
}

/** @param {Page} page */
export function renderNetworks(page) {
  const s = page.store.state, ready = s.health.state === "ready";

  const ifaces = $("interfaces");
  ifaces.replaceChildren();
  if (s.interfaces.length) {
    ifaces.append(el("thead", {}, el("tr", {}, ...["Interface", "Addresses", "Trusted"].map((h) => el("th", {}, h)))),
      el("tbody", {}, ...s.interfaces.map((/** @type {any} */ i) => interfaceRow(page, i, s, ready))));
  } else {
    ifaces.append(el("tbody", {}, el("tr", {},
      el("td", { class: "dim" }, ready ? "No interface reported." : "Nothing to show until it's ready."))));
  }

  const t = $("rules");
  t.replaceChildren();
  if (s.rules.length) {
    t.append(el("thead", {}, el("tr", {}, ...["Rule", "Network", "Passes", ""].map((h) => el("th", {}, h)))));
    const body = el("tbody", {});
    for (const r of s.rules) {
      const on = interfacesOn(r, s);
      body.append(el("tr", { "data-rule": r.id },
        el("td", { class: "nowrap" }, ruleLabel(r.id, passWords(on))),
        el("td", {}, fieldList([ruleFields(r)], true)),
        el("td", {}, ...(on.length ? on.flatMap((i, j) => (j ? [", ", labelNode(kindLabel(i))] : [labelNode(kindLabel(i))]))
          : [el("span", { class: "dim" }, "none")])),
        el("td", { class: "actions" }, renameRule(page, r, ready), removeRule(page, r, ready))));
    }
    t.append(body);
  } else if (!ready) {
    // Once it's ready, no rule is said by the offer to trust a network, under the title, instead.
    t.append(el("tbody", {}, el("tr", {}, el("td", { class: "dim" }, "Nothing to show until it's ready."))));
  }
  $("trust-offer").hidden = s.rules.length > 0 || !ready;
  control(page, "trust", $("trust"), !ready);
}

/** An interface's row: its label with the badge of what it is, its address and prefix or nothing, the label of the
 * rule that trusts it or nothing (and why nothing opens on it, when that's so; why its Wi-Fi has no name, by the
 * state's `location`, when macOS hides it). Its verdict and why is the row's tooltip and the Trusted cell's accessible
 * name, so a blank cell still says why. @param {Page} page @param {any} i @param {any} s @param {boolean} ready */
function interfaceRow(page, i, s, ready) {
  const verdict = verdictTip(i);
  const hidden = i.ssid_hidden ? hiddenName(s.location) : null;
  return el("tr", { class: "iface-row" + (i.trusted ? " trusted" : ""), "data-interface": i.bsd, title: verdict },
    el("td", {}, labelNode(kindLabel(i))),
    el("td", { class: "nowrap value" }, i.address ? withPrefix(i.address, i.subnet) : ""),
    el("td", { "aria-label": verdict + (i.unusable ? ". Nothing opens here: " + i.unusable : "") + (hidden ? ". " + hidden.text : "") },
      i.trusted ? (i.network ? ruleLabel(i.network, passWordsOf(i.network, s)) : "a rule") : "",
      i.unusable ? el("div", { class: "warn unusable" }, "Nothing opens here: " + i.unusable) : null,
      hidden ? el("div", { class: "warn hidden-name" }, hidden.text, hidden.ask ? " " : null,
        hidden.ask ? askLocation(page, ready) : null) : null));
}

/** Asks macOS for Location, which shows its prompt on the Mac's screen; the answer shows at the next poll. A button
 * with its words, as every button but Rename and Remove keeps; one per hidden interface, one action.
 * @param {Page} page @param {boolean} ready */
function askLocation(page, ready) {
  const b = el("button", { type: "button" }, "Ask for Location");
  control(page, "location", b, !ready);
  b.addEventListener("click", () => ask(page, { key: "location", control: b, waiting: "Asking macOS for Location…",
    call: () => page.api.requestLocation(), done: (x) => x.body.message }));
  return b;
}

/** Fields as YAML writes them (model/networks.js's ruleFields), in nested definition lists: a field a line, its key and
 * its value (a line too long for the column goes on indented), or a group, its key with its own fields beneath,
 * indented. The top's key is the title, bold; the keys are regular, the values italic (ui.css).
 * @param {import("../model/networks.js").RuleField[]} fields @param {boolean} [top] */
function fieldList(fields, top = false) {
  return el("dl", { class: top ? "rule-net" : "rule-map" }, ...fields.map((f) => el("div", { class: f.fields ? "rule-group" : "rule-field" },
    el("dt", { class: top ? "rule-title" : "rule-key" }, f.key + ":"), " ",
    f.fields ? el("dd", { class: "rule-sub" }, fieldList(f.fields)) : el("dd", { class: "rule-value" }, f.value || ""))));
}

/** Rename, a square button with a pencil as the services' is, "Rename <id>" to a screen reader: the Rename dialog, for
 * the rule's name, which is its id, the one it has in the field. Checked as it's typed (model/networks.js's
 * ruleIDProblem, capitals and spaces folded by foldID), then by the daemon, whose refusal the dialog explains. Nothing
 * opens or closes. @param {Page} page @param {any} r @param {boolean} ready */
function renameRule(page, r, ready) {
  const b = iconButton("rename", "Rename " + r.id, "Rename");
  const key = "rule-rename|" + r.id;
  control(page, key, b, !ready);
  b.addEventListener("click", () => openRename(page, {
    key, title: "Rename the rule " + r.id, label: "Name",
    sub: "The page, the log and loophole status name the rule by this. Nothing else changes, and no listener closes.",
    value: r.id, hint: RULE_NAME_HINT, fold: foldID, problem: (v) => ruleIDProblem(v, r.id, page.store.state),
    waiting: (v) => "Renaming " + r.id + " to " + v + "…", call: (v) => page.api.renameRule(r.id, v),
    done: (x) => x.body.message, focusKey: (v) => "rule-rename|" + v,
  }));
  return b;
}

/** Remove, a square red button with a bin as the services' is, "Remove <id>" to a screen reader. @param {Page} page
 * @param {any} r @param {boolean} ready */
function removeRule(page, r, ready) {
  const b = iconButton("remove", "Remove " + r.id, "Remove");
  control(page, "rule-remove|" + r.id, b, !ready);
  b.addEventListener("click", async () => {
    const ca = r.ca ? "CA " + r.ca + " stays, so trusting this network again needs nothing on the devices." : "";
    if (!window.confirm("Stop trusting " + r.id + "? Its listeners close at once. " + ca)) return;
    await ask(page, { key: "rule-remove|" + r.id, control: b, waiting: "Removing " + r.id + "…",
      call: () => page.api.removeRule(r.id), done: (x) => x.body.message });
  });
  return b;
}
