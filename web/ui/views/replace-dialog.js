// @ts-check
// Replace the CAs (docs/DESIGN.md 4): the explicit step, and the only one, that makes one CA for a chosen set of
// subnets and retires the CAs it covers. The subnets to choose from are the active CAs' ranges, the rules' subnets and
// the interfaces' (and, from the trust dialog, the subnets it would have trusted). POST /api/v1/cas/replace {subnets};
// its message says that every device must install the new profile. New in SLL: smgw had one CA, never replaced.

import { $, el } from "../lib/dom.js";
import { list } from "../lib/format.js";
import { REPLACE_MAX, replaceOptions } from "../model/networks.js";
import { ask } from "./ask.js";
import { closeDialog, mountDialog, openDialog } from "./dialogs.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** @param {Page} page */
export function mountReplaceDialog(page) {
  mountDialog(page, "replace-dialog");
  $("replace").addEventListener("click", () => openReplace(page));
}

/** The dialog's message line. @param {string} [text] @param {boolean} [isError] @param {string[]} [issues] */
function say(text, isError, issues) {
  const m = $("replace-message");
  m.hidden = !text;
  m.className = "dialog-message" + (isError ? " err" : "");
  m.replaceChildren(text || "", ...(issues && issues.length ? [el("ul", {}, ...issues.map((i) => el("li", {}, i)))] : []));
}

/** Opens the dialog, `preset` ticked. @param {Page} page @param {string[]} [preset] */
export function openReplace(page, preset = []) {
  const options = replaceOptions(page.store.state, preset);
  const ticked = new Set(preset.filter((s) => options.some((o) => o.subnet === s)));
  say();
  const count = el("p", { class: "dim", role: "status" });
  const submit = el("button", { type: "button", class: "primary danger-fill" }, $("replace").textContent);
  $("replace-title").textContent = $("replace").textContent;
  const update = () => {
    const n = ticked.size;
    count.textContent = n ? n + " of at most " + REPLACE_MAX + " subnets: the new CA will name " + list(options.filter((o) => ticked.has(o.subnet)).map((o) => o.subnet)) + "."
      : "Tick the subnets the new CA will name: at most " + REPLACE_MAX + ".";
    count.className = n > REPLACE_MAX ? "no" : "dim";
    submit.disabled = !n || n > REPLACE_MAX;
  };
  const rows = options.map((o) => {
    const box = el("input", { type: "checkbox", "data-subnet": o.subnet });
    box.checked = ticked.has(o.subnet);
    box.addEventListener("change", () => { if (box.checked) ticked.add(o.subnet); else ticked.delete(o.subnet); update(); });
    return el("label", { class: "replace-option" }, box, " ", el("span", { class: "value" }, o.subnet), " ",
      el("span", { class: "dim" }, "from " + list(o.from)));
  });
  const cancel = el("button", { type: "button" }, "Cancel");
  cancel.addEventListener("click", () => closeDialog(page, "replace-dialog"));
  submit.addEventListener("click", async () => {
    const subnets = options.filter((o) => ticked.has(o.subnet)).map((o) => o.subnet);
    let words = "";
    const r = await ask(page, { key: "replace-confirm", control: submit, say, waiting: "Replacing the CAs…",
      call: () => page.api.replaceCAs(subnets), done: (x) => (words = x.body.message) });
    if (r && r.ok) {
      closeDialog(page, "replace-dialog");
      page.say(words);
    } else update();
  });
  $("replace-body").replaceChildren(
    el("p", { class: "expose-warning" }, "Replacing makes one new CA naming the subnets ticked, and retires the CAs it covers. "
      + "Every device must then install the new CA's profile before those addresses work again: until then Safari shows a "
      + "certificate warning there. No address may be named by two CAs."),
    rows.length ? el("fieldset", { class: "replace-options" }, el("legend", {}, "Subnets"), ...rows)
      : el("p", { class: "dim" }, "No subnet to choose from: no CA, rule or connection has one."),
    count,
    el("p", { class: "expose-actions" }, cancel, submit));
  update();
  openDialog(page, "replace-dialog", { key: "replace", el: $("replace") });
  $("replace-close").focus();
}
