// @ts-check
// Every action the page takes goes through ask() (docs/DESIGN.md 8): its control is disabled while it runs, even if a
// render redraws it; the waiting words show; then the answer's message (and its issues), or why there was no answer
// that counts: a rejected fetch, a timeout, a body that isn't JSON. The control is always enabled again, the waiting
// words never outlast the request, and the state loads again either way. Adapted from smgw's ask() in
// web/ui/views/header.js: no Touch ID sheet on the page, no prompt alarm; the setup app's Touch ID is on the Mac.

import { explain, noAnswer } from "../lib/format.js";

/** @typedef {import("../lib/store.js").Page} Page */
/** @typedef {import("../lib/api.js").Reply} Reply */
/** @typedef {(text?: string, isError?: boolean, issues?: string[]) => void} Say */

/** A control drawn under `key`: the newest one drawn is what focus, a dialog's opener and an action's busy state find.
 * `off`: disabled for a reason of the view's own (nothing to do, not ready), which ask() leaves as it is. Returns it.
 * @template T @param {Page} page @param {string} key @param {T} element @param {boolean} [off] @returns {T} */
export function control(page, key, element, off = false) {
  const e = /** @type {any} */ (element);
  e.setAttribute("data-key", key);
  if (off) e.setAttribute("data-off", ""); else e.removeAttribute("data-off");
  e.disabled = off || page.store.busy.has(key);
  page.store.controls.set(key, e);
  return element;
}

/** @param {any} e */
const restore = (e) => { if (e) e.disabled = e.hasAttribute("data-off"); };

/** Runs an action: `call` with its control (`key`'s, and `control` if given) disabled, `waiting` said meanwhile, then
 * `done(r)` said for an answer that went through, or the refusal or the failure in words, by `say` (the page's message
 * line unless given). Returns the answer, or null with none.
 * @param {Page} page
 * @param {{key: string, control?: any, waiting: string, call: () => Promise<Reply>, done: (r: Reply) => string,
 *   say?: Say, reload?: boolean}} o */
export async function ask(page, o) {
  const store = page.store, say = o.say || page.say;
  store.busy.add(o.key);
  for (const e of [o.control, store.controls.get(o.key)]) if (e) e.disabled = true;
  say(o.waiting);
  /** @type {Reply | null} */
  let r = null;
  try {
    r = await o.call();
  } catch (e) {
    say(noAnswer(e), true);
  } finally {
    store.busy.delete(o.key);
    restore(o.control);
    restore(store.controls.get(o.key));
  }
  if (r) {
    if (r.ok) say(o.done(r));
    else { const x = explain(r); say(x.text, true, x.issues); }
  }
  if (o.reload !== false) {
    try { await page.load(); } catch (_) { /* load() reports a daemon that doesn't answer itself */ }
  }
  return r;
}
