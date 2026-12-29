// @ts-check
// The Rename dialog in the DOM tier (views/rename-dialog.js): what it shows, and a rename driven as a person does one:
// the pencil clicked, a name typed (the field's value, then an `input` event, as a browser fires one), the form
// submitted (Enter, or its Rename button). New in SLL.

import { click } from "./dom-env.js";

/** The Rename dialog as it stands: open or not, its title, the line beneath it, the field's label and value, what a
 * name may be, why the one typed can't be ("" when it can), whether Rename can be clicked, its message line.
 * @param {any} p */
export function renameDialog(p) {
  const shown = (/** @type {string} */ id) => (p.$(id).hidden ? "" : p.text(id));
  return {
    open: !!p.$("rename-dialog").open, title: p.text("rename-title"), sub: shown("rename-sub"), label: p.text("rename-label"),
    value: p.$("rename-input").value, hint: p.text("rename-hint"), problem: shown("rename-problem"), save: !p.$("rename-save").disabled,
    message: shown("rename-message"), error: p.$("rename-message").className.includes("err"),
  };
}

/** Types `value` into the Rename dialog's field. @param {any} p @param {string} value */
export function typeName(p, value) {
  const input = p.$("rename-input");
  input.value = value;
  input.dispatchEvent(new p.window.Event("input", { bubbles: true }));
}

/** Submits the Rename dialog, as Enter in its field or its Rename button does. @param {any} p */
export function submitName(p) {
  p.$("rename-form").dispatchEvent(new p.window.Event("submit", { bubbles: true, cancelable: true }));
}

/** Opens Rename with `button`, types `value`, submits, and waits for the page to settle. @param {any} p @param {any} button
 * @param {string} value */
export async function rename(p, button, value) {
  click(p.window, button);
  typeName(p, value);
  submitName(p);
  await p.quiet();
}
