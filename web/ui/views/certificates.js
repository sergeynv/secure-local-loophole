// @ts-check
// The link every certificate on the page is (docs/DESIGN.md 8): each CA's fingerprint, its server certificate, the
// device signer, each device. A click opens the certificate, taken apart, in the certificate dialog; it's a real link
// to the JSON, so a modified click still opens that. Adapted from smgw's web/ui/views/certificates.js: SLL has no
// certificate list of its own, only these links where each certificate is named.

import { el } from "../lib/dom.js";
import { certificateURL } from "../lib/api.js";
import { openCertificate } from "./cert-dialog.js";
import { control } from "./ask.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** A certificate id's kind: `ca` of `ca-<sha256>`. @param {string} id */
export const kindOf = (id) => id.slice(0, id.indexOf("-"));

/** A link that opens certificate `id` in the dialog, kept by where it is (`where`) and which certificate it opens: a
 * render redraws it, and the dialog gives focus back to the one in its opener's place.
 * @param {Page} page @param {string} id @param {string} text @param {string} where @param {string} label what the dialog
 * calls it while it loads @param {string} [title] */
export function certLink(page, id, text, where, label, title) {
  const key = "cert|" + where + "|" + id;
  const a = el("a", { href: certificateURL(id), class: "cert-link", "data-cert": id, title: title || "Show " + label }, text);
  a.addEventListener("click", (/** @type {MouseEvent} */ e) => {
    if (e && (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)) return;
    if (e && e.preventDefault) e.preventDefault();
    openCertificate(page, { id, kind: kindOf(id), label }, key, a);
  });
  return control(page, key, a);
}
