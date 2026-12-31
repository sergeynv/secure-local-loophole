// @ts-check
// The page's modal dialogs (docs/DESIGN.md 8): the certificate, the sockets pop-up, Expose, Edit for a service and for a
// trust rule, Trust a network, Replace the CAs. Each opens with showModal, the page inert behind it; Esc, its Close buttons and a click on its backdrop close it;
// its own "close" event tidies up, and focus goes back to the control in its opener's place, even after a render
// redrew it. A dialog may open over another (Expose over the sockets pop-up). Adapted from the open and close code of
// smgw's web/ui/views/cert-dialog.js and expose-dialog.js, shared here by every dialog.

import { $, el } from "../lib/dom.js";

/** @typedef {import("../lib/store.js").Page} Page */
/** @typedef {import("../lib/store.js").Opener} Opener */

/** Wires dialog `id`; `onClose` runs once each time it closes, however it closed.
 * @param {Page} page @param {string} id @param {() => void} [onClose] */
export function mountDialog(page, id, onClose) {
  const dialog = $(id);
  page.store.dialogs[id] = { open: false, opener: null, onClose };
  dialog.addEventListener("close", () => closed(page, id));
  dialog.addEventListener("keydown", (/** @type {KeyboardEvent} */ e) => {
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeDialog(page, id); }
  });
  dialog.addEventListener("click", (/** @type {Event} */ e) => { if (e.target === dialog) closeDialog(page, id); });
  for (const b of dialog.querySelectorAll("[data-close]")) b.addEventListener("click", () => closeDialog(page, id));
}

/** Opens dialog `id` (or keeps it open, with a new opener). @param {Page} page @param {string} id @param {Opener | null} opener */
export function openDialog(page, id, opener) {
  const d = page.store.dialogs[id], dialog = $(id);
  d.opener = opener;
  if (d.open) return;
  d.open = true;
  if (typeof dialog.showModal === "function") dialog.showModal(); else dialog.setAttribute("open", "");
  $("page").inert = true;
}

/** Closes dialog `id`, if it's open. @param {Page} page @param {string} id */
export function closeDialog(page, id) {
  const dialog = $(id);
  if (typeof dialog.close === "function" && dialog.open) dialog.close();
  else dialog.removeAttribute("open");
  closed(page, id);
}

/** Whether dialog `id` is open. @param {Page} page @param {string} id */
export const isOpen = (page, id) => !!(page.store.dialogs[id] && page.store.dialogs[id].open);

/** A dialog's own message line, `id`: what ask() says inside it, as the page's line says it; nothing hides it.
 * @param {string} id @returns {import("./ask.js").Say} */
export const dialogSay = (id) => (text, isError, issues) => {
  const m = $(id);
  m.hidden = !text;
  m.className = "dialog-message" + (isError ? " err" : "");
  m.replaceChildren(text || "", ...(issues && issues.length ? [el("ul", {}, ...issues.map((i) => el("li", {}, i)))] : []));
};

/** @param {Page} page @param {string} id */
function closed(page, id) {
  const store = page.store, d = store.dialogs[id];
  if (!d || !d.open) return;
  d.open = false;
  if (d.onClose) d.onClose();
  if (!Object.values(store.dialogs).some((x) => x.open)) $("page").inert = false;
  const back = d.opener && ((d.opener.key && store.controls.get(d.opener.key)) || d.opener.el);
  d.opener = null;
  if (back && back.isConnected && typeof back.focus === "function") back.focus();
}
