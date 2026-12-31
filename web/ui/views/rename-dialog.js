// @ts-check
// Rename (docs/DESIGN.md 8): the page's Rename dialog, a device's, opened by its pencil button (a service and a trust rule
// are renamed in their Edit dialogs). A text field holding the name as it is, selected; what the name may be beneath it;
// why the name typed can't be, as it's typed, checked on the page first (a rule's name is its id: lowercase letters,
// digits and -, capitals and spaces folded as they're typed); Rename only for a new name that can be. Enter renames, Esc
// and Cancel close. The request goes through ask(), its waiting words and any refusal in the dialog's own message line,
// where they're seen; once it goes through, the dialog closes and the page's message line says so. New in SLL: the
// page asked with window.prompt before, and said what came of it at the top of the page, out of sight of a rule's row.

import { $, el } from "../lib/dom.js";
import { ask } from "./ask.js";
import { closeDialog, isOpen, mountDialog, openDialog } from "./dialogs.js";

/** @typedef {import("../lib/store.js").Page} Page */
/** @typedef {import("../lib/api.js").Reply} Reply */

/** What a rename is: the key of the control that opened it (busy while the request runs, and focus goes back to it, or
 * to `focusKey(name)`'s once it went through); the dialog's title and the line beneath it; the field's label, the name
 * as it is, what a name may be (`hint`); how a name is folded as it's typed (`fold`), and why it can't be one, or ""
 * (`problem`, for a name trimmed and not empty); the waiting words, the request, the words for an answer that went
 * through, and what to do after it.
 * @typedef {{key: string, title: string, sub?: string, label: string, value: string, hint: string,
 *   fold?: (v: string) => string, problem: (v: string) => string, waiting: (v: string) => string,
 *   call: (v: string) => Promise<Reply>, done: (r: Reply) => string, after?: (r: Reply) => void,
 *   focusKey?: (v: string) => string}} Rename */

const ID = "rename-dialog";

/** Why a service's or a device's name can't be one, or "": at most 64 characters, as people count them (grapheme
 * clusters, as the daemon's DisplayName does), and no control character. The daemon checks again. @param {string} v */
export function nameProblem(v) {
  const n = typeof Intl !== "undefined" && Intl.Segmenter ? [...new Intl.Segmenter().segment(v)].length : [...v].length;
  if (n > 64) return "A name is at most 64 characters: this one has " + n + ".";
  if (/[\u0000-\u001f\u007f-\u009f]/.test(v)) return "A name can't hold a control character.";
  return "";
}

/** @param {Page} page */
export function mountRenameDialog(page) {
  mountDialog(page, ID, () => { page.store.rename = null; });
  const input = $("rename-input");
  input.addEventListener("input", (/** @type {InputEvent} */ e) => { if (!e.isComposing) fold(page); check(page); });
  input.addEventListener("compositionend", () => { fold(page); check(page); });
  $("rename-form").addEventListener("submit", (/** @type {Event} */ e) => { e.preventDefault(); submit(page); });
}

/** Opens the dialog for `r`, the name as it is in the field, selected. @param {Page} page @param {Rename} r */
export function openRename(page, r) {
  page.store.rename = r;
  $("rename-title").textContent = r.title;
  $("rename-sub").textContent = r.sub || "";
  $("rename-sub").hidden = !r.sub;
  $("rename-label").textContent = r.label;
  $("rename-hint").textContent = r.hint;
  const input = $("rename-input");
  input.value = r.value;
  say();
  check(page);
  openDialog(page, ID, { key: r.key, el: page.store.controls.get(r.key) || null });
  input.focus();
  input.select();
}

/** The dialog's message line. @param {string} [text] @param {boolean} [isError] @param {string[]} [issues] */
function say(text, isError, issues) {
  const m = $("rename-message");
  m.hidden = !text;
  m.className = "dialog-message" + (isError ? " err" : "");
  m.replaceChildren(text || "", ...(issues && issues.length ? [el("ul", {}, ...issues.map((i) => el("li", {}, i)))] : []));
}

/** The field folded as the rename folds a name. @param {Page} page */
function fold(page) {
  const r = page.store.rename;
  if (r && r.fold) foldInput($("rename-input"), r.fold);
}

/** A text field's value folded by `fold` (a rule's name: model/networks.js's foldID), the caret where it was when the
 * text kept its length. The trust dialog's names too. @param {any} input @param {(v: string) => string} fold */
export function foldInput(input, fold) {
  const was = input.value, now = fold(was);
  if (now === was) return;
  const start = input.selectionStart, end = input.selectionEnd;
  input.value = now;
  if (now.length === was.length) input.setSelectionRange(start, end);
}

/** The name typed, trimmed; why it can't be one, beneath the field; Rename only for a new name that can be.
 * @param {Page} page */
function check(page) {
  const r = page.store.rename, input = $("rename-input"), save = $("rename-save");
  if (!r) return;
  const v = input.value.trim(), problem = v ? r.problem(v) : "";
  const p = $("rename-problem");
  p.textContent = problem;
  p.hidden = !problem;
  input.setAttribute("aria-invalid", problem ? "true" : "false");
  save.disabled = !v || v === r.value || !!problem || page.store.busy.has(r.key);
}

/** Renames: one request, through ask(), its words in the dialog; closed once it went through. @param {Page} page */
async function submit(page) {
  const r = page.store.rename, save = $("rename-save");
  const v = $("rename-input").value.trim();
  if (!r || !v || v === r.value || r.problem(v) || page.store.busy.has(r.key)) return;
  // Its words in the dialog while it's open for this rename; on the page's message line once it's closed.
  const open = () => page.store.rename === r && isOpen(page, ID);
  /** @type {import("./ask.js").Say} */
  const where = (text, isError, issues) => (open() ? say : page.say)(text, isError, issues);
  /** @type {string} */
  let words = "";
  const x = await ask(page, { key: r.key, control: save, say: where, waiting: r.waiting(v), call: () => r.call(v),
    done: (y) => (words = r.done(y)) });
  if (x && x.ok) {
    if (open()) {
      if (r.focusKey) openDialog(page, ID, { key: r.focusKey(v), el: null });
      closeDialog(page, ID);
      page.say(words);
    }
    if (r.after) r.after(x);
  } else if (open()) {
    check(page);
  }
}
