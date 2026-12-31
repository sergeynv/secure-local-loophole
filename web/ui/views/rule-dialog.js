// @ts-check
// Edit a trust rule (docs/DESIGN.md 4, 8): its name, which is its id, saved with Save: capitals and spaces folded and why
// it can't be one said beneath it as it's typed (model/networks.js's foldID, ruleIDProblem), then checked by the daemon; everything it pins, read from the system when it was trusted and never edited (to
// change what it pins, trust the network again); its CA; and Remove, which stops trusting the network and leaves its CA.
// A modal dialog like the page's others: its messages show inside it, but one that ends it (Save, Remove) shows on the
// page. It closes if its rule goes. New in SLL.

import { $, el } from "../lib/dom.js";
import { foldID, RULE_NAME_HINT, ruleFields, ruleIDProblem } from "../model/networks.js";
import { ask, control } from "./ask.js";
import { closeDialog, dialogSay, isOpen, mountDialog, openDialog } from "./dialogs.js";
import { foldInput } from "./rename-dialog.js";

/** @typedef {import("../lib/store.js").Page} Page */

const ID = "rule-dialog";
const say = dialogSay("rule-message");

/** @param {Page} page */
export function mountRuleDialog(page) {
  mountDialog(page, ID, () => { page.store.editing.rule = null; });
}

/** @param {Page} page @param {string} id */
const find = (page, id) => page.store.state.rules.find((/** @type {any} */ r) => r.id === id);

/** A rule's network as rows: a field each, one beneath another ("Router") named with it, "Router IP address".
 * @param {import("../model/networks.js").RuleField} f @returns {[string, string][]} */
function rows(f) {
  /** @type {[string, string][]} */
  const out = [["Network", f.key]];
  for (const x of f.fields || []) {
    if (x.fields) for (const y of x.fields) out.push([x.key + (y.key === "IP address" ? "" : "'s " + y.key.toLowerCase()), y.value || ""]);
    else out.push([x.key, x.value || ""]);
  }
  return out;
}

/** @param {Page} page @param {string} id @param {import("../lib/store.js").Opener} opener */
export function openRule(page, id, opener) {
  const r = find(page, id);
  if (!r) return;
  page.store.editing.rule = id;
  say();
  $("rule-title").textContent = "Edit " + r.id;
  const input = el("input", { name: "id", required: true, maxlength: "32", size: "30", autocomplete: "off", autocapitalize: "off", spellcheck: "false",
    "aria-describedby": "rule-name-hint rule-name-problem" });
  input.value = r.id;
  const save = el("button", { type: "submit", class: "primary" }, "Save");
  const form = el("form", { class: "edit-form" }, el("label", { class: "edit-name" }, el("span", { class: "field-label" }, "Name"), input), save);
  const why = el("p", { id: "rule-name-problem", class: "no field-problem", hidden: true });
  /** The name as typed: why it can't be one, if it can't. Its own is no change, so no problem. */
  const check = () => {
    const given = input.value.trim(), problem = given ? ruleIDProblem(given, r.id, page.store.state) : "";
    why.textContent = problem;
    why.hidden = !problem;
    input.setAttribute("aria-invalid", problem ? "true" : "false");
    save.disabled = !given || !!problem;
  };
  const typed = () => { foldInput(input, foldID); check(); };
  input.addEventListener("input", (/** @type {InputEvent} */ e) => { if (!e.isComposing) typed(); });
  input.addEventListener("compositionend", typed);
  form.addEventListener("submit", async (/** @type {Event} */ e) => {
    e.preventDefault();
    const given = input.value.trim();
    if (given === r.id) { closeDialog(page, ID); return; }
    if (!given || ruleIDProblem(given, r.id, page.store.state)) { check(); input.focus(); return; }
    let words = "";
    const a = await ask(page, { key: "rule-rename|" + r.id, control: save, say, waiting: "Renaming " + r.id + " to " + given + "…",
      reload: false, call: () => page.api.renameRule(r.id, given), done: (x) => (words = x.body.message) });
    if (!a || !a.ok) return;
    // Its card is drawn again under the new name: the dialog stays on it, and focus goes back to its Edit button.
    const d = page.store.dialogs[ID];
    page.store.editing.rule = given;
    if (d.opener) d.opener.key = "rule-edit|" + given;
    try { await page.load(); } catch (_) { /* load() reports a daemon that doesn't answer itself */ }
    closeDialog(page, ID);
    page.say(words);
  });
  const remove = control(page, "rule-remove|" + r.id, el("button", { type: "button", class: "danger" }, "Remove"));
  remove.addEventListener("click", async () => {
    const ca = r.ca ? " CA " + r.ca + " stays, so trusting this network again needs nothing on the devices." : "";
    if (!window.confirm("Stop trusting " + r.id + "? Its listeners close at once." + ca)) return;
    let words = "";
    const a = await ask(page, { key: "rule-remove|" + r.id, control: remove, say, waiting: "Removing " + r.id + "…",
      call: () => page.api.removeRule(r.id), done: (x) => (words = x.body.message) });
    if (a && a.ok) { closeDialog(page, ID); page.say(words); }
  });
  $("rule-body").replaceChildren(form,
    el("p", { id: "rule-name-hint", class: "dim field-hint" }, RULE_NAME_HINT), why,
    el("dl", { class: "kv rule-facts" }, ...[...rows(ruleFields(r)), ["Certificate authority", r.ca ? "CA " + r.ca : "none"]]
      .flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
    el("p", { class: "dim" }, "Read from the network when you trusted it. To change what it checks, trust the network again."),
    el("p", { class: "edit-remove" }, remove, el("span", { class: "dim" }, "Stops trusting this network.")));
  openDialog(page, ID, opener);
  input.focus();
}

/** Closes when its rule has gone. @param {Page} page */
export function renderRuleDialog(page) {
  const id = page.store.editing.rule;
  if (id && !find(page, id) && !page.store.busy.has("rule-remove|" + id) && isOpen(page, ID)) closeDialog(page, ID);
}
