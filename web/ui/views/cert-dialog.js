// @ts-check
// The certificate dialog (docs/DESIGN.md 8): modal; a click on a certificate's link opens it at once, with focus on
// Close and the page inert, then GET /api/v1/certificates/<id> arrives, taken apart and sectioned as a certificate
// viewer shows one, with Copy and a PEM download (/api/v1/certificates/<id>/pem). Esc, Close or a click on the backdrop
// closes it, and focus goes back to the link in its opener's place, even after the poll redrew it. Adapted from smgw's
// web/ui/views/cert-dialog.js: SLL's four kinds (CA, server, device signing, device); every certificate is held.

import { $, el } from "../lib/dom.js";
import { pemURL } from "../lib/api.js";
import { explain, noAnswer, pairs, plural, untilText, when } from "../lib/format.js";
import { mountDialog, openDialog } from "./dialogs.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** What each kind of certificate is called (schema.json's Certificate.kind). @type {Record<string, string>} */
export const KIND = { ca: "CA", server: "Server", signer: "Device signing", device: "Device" };

/** @param {Page} page */
export function mountCertDialog(page) {
  // A closed dialog drops the answer still in flight.
  mountDialog(page, "cert-dialog", () => { page.store.certRequest++; });
}

/** @param {Page} page @param {{id: string, kind: string, label: string}} entry @param {string} key @param {any} link */
export function openCertificate(page, entry, key, link) {
  const seq = ++page.store.certRequest;
  showCertificate({ ...entry, loading: true });
  openDialog(page, "cert-dialog", { key, el: link });
  $("cert-close").focus();
  page.api.certificate(entry.id)
    .then((r) => {
      if (seq !== page.store.certRequest) return;
      showCertificate(r.ok ? r.body : { ...entry, error: explain(r).text });
    })
    .catch((e) => {
      if (seq === page.store.certRequest) showCertificate({ ...entry, error: noAnswer(e) });
    });
}

/** @param {[string, any, string?][]} rows */
function kv(rows) {
  return el("dl", { class: "kv" }, ...rows.flatMap(([k, v, cls]) => [el("dt", {}, k), el("dd", { class: cls || null }, v)]));
}

/** @param {string} title @param {...any} content */
function block(title, ...content) {
  return el("div", { class: "cert-section" }, el("h3", {}, title), ...content);
}

/** @param {string} name @param {string} oid */
function withOID(name, oid) {
  return name === oid ? el("span", { class: "value" }, oid) : el("span", {}, name + " ", el("span", { class: "dim value oid" }, oid));
}

/** @param {any[][]} rdns */
function nameRows(rdns) {
  /** @type {[string, any][]} */
  const rows = [];
  for (const rdn of rdns) for (const a of rdn) rows.push([a.name, a.value]);
  return kv(rows);
}

/** @type {Record<string, string>} */
const NAME_TYPE = { dns: "DNS name", ip: "IP address", "ip-range": "IP range", email: "Email", uri: "URI",
  directory: "Directory name", "registered-id": "Registered ID", other: "Other" };

/** @param {any[]} names */
function nameList(names) {
  if (!names.length) return el("span", { class: "dim" }, "none");
  return el("ul", { class: "plain names" }, ...names.map((n) =>
    el("li", {}, el("span", { class: "dim" }, (NAME_TYPE[n.type] || n.type) + " "), el("span", { class: "value" }, n.value))));
}

/** An extension's value, as rows. @param {any} v @returns {[string, any, string?][]} */
function extensionRows(v) {
  switch (v.kind) {
    case "basic-constraints":
      return /** @type {[string, any, string?][]} */ ([["Certificate authority", v.ca ? "Yes" : "No"]]).concat(
        v.path_length === undefined || v.path_length === null ? [] : [["Path length", String(v.path_length)]]);
    case "key-usage":
      return [["Usage", v.usages.length ? v.usages.join(", ") : "none"]];
    case "extended-key-usage":
      return v.usages.map((/** @type {any} */ u, /** @type {number} */ i) => ["Purpose" + (v.usages.length > 1 ? " " + (i + 1) : ""), withOID(u.name, u.oid)]);
    case "subject-alternative-names":
      return v.names.map((/** @type {any} */ n) => [NAME_TYPE[n.type] || n.type, n.value, "value"]);
    case "name-constraints":
      return [["Permitted", nameList(v.permitted)], ["Excluded", nameList(v.excluded)]];
    case "key-identifier":
      return [["Key ID", pairs(v.key_identifier), "value"]];
    case "authority-key-identifier":
      return /** @type {[string, any, string?][]} */ (v.key_identifier ? [["Key ID", pairs(v.key_identifier), "value"]] : [])
        .concat(v.issuer ? [["Issuer", nameList(v.issuer)]] : [])
        .concat(v.serial ? [["Serial", pairs(v.serial), "value"]] : []);
    case "malformed":
      return [["Can't be read", v.reason], ["Data", pairs(v.hex), "value"]];
    default:
      return [["Data", pairs(v.hex), "value"]];
  }
}

/** @param {any} x */
function extensionBlock(x) {
  return el("div", { class: "cert-ext" },
    el("h4", {}, x.name, x.critical ? el("span", { class: "critical" }, "critical") : null, el("span", { class: "dim value oid" }, x.oid)),
    kv(extensionRows(x.value)));
}

/** @param {any} c */
function issuerName(c) {
  for (const rdn of c.issuer) for (const a of rdn) if (a.short === "CN") return a.value;
  return "an unnamed issuer";
}

/** A certificate's status badge: valid, expiring within 30 days, expired, not yet valid. @param {any} validity
 * @returns {[string, string]} its class and its words */
export function statusBadge(validity) {
  const n = validity.days_left;
  if (validity.state === "expired") return ["expired", "Expired"];
  if (validity.state === "not-yet-valid") return ["not-yet-valid", "Not yet valid"];
  if (n <= 30) return ["expiring", n <= 0 ? "Expires today" : "Expires in " + plural(n, "day", "days")];
  return ["valid", "Valid"];
}

/** @param {string} pem @param {any} status */
async function copyPEM(pem, status) {
  try {
    if (typeof navigator === "undefined" || !navigator.clipboard || !navigator.clipboard.writeText) throw new Error("no clipboard");
    await navigator.clipboard.writeText(pem);
    status.textContent = "Copied.";
  } catch (_) {
    status.textContent = "This browser won't copy it: select the PEM below instead.";
  }
}

// The dialog's contents: a header with the name, its kind and its status; then the subject, the issuer, the
// certificate's own fields, its validity, its key, every extension, the signature, the fingerprints, and the PEM,
// folded, to copy or download.
/** @param {any} d a Certificate, or what stands for one while it loads or when it failed */
function showCertificate(d) {
  const c = d.certificate;
  $("cert-title").textContent = (c && c.common_name) || d.label || "Certificate";
  const badges = $("cert-badges");
  badges.replaceChildren(el("span", { class: "kind-badge kind-" + d.kind }, KIND[d.kind] || d.kind));
  if (c) {
    const [cls, words] = statusBadge(c.validity);
    badges.append(el("span", { class: "status-badge status-" + cls }, words));
  }
  const body = $("cert-body");
  body.replaceChildren();
  if (d.loading) { body.append(el("p", { class: "dim" }, "Loading…")); return; }
  if (d.error) { body.append(el("p", { class: "no", role: "alert" }, d.error)); return; }
  if (!c) { body.append(el("p", { class: "no" }, "This answer holds no certificate.")); return; }
  body.append(el("p", { class: "dim cert-sub" }, d.label + " · issued by " + issuerName(c) + " · " +
    (c.validity.state === "expired" ? "expired " : "expires ") + when(c.validity.not_after)));
  const key = c.public_key;
  body.append(
    block("Subject", nameRows(c.subject)),
    block("Issuer", nameRows(c.issuer)),
    block("Certificate", kv([["Version", String(c.version)], ["Serial number", pairs(c.serial), "value"],
      ["Signature algorithm", withOID(c.signature_algorithm.name, c.signature_algorithm.oid)]])),
    block("Validity", kv([["Not valid before", when(c.validity.not_before)],
      ["Not valid after", when(c.validity.not_after) + " (" + untilText(c) + ")"]])),
    block("Public key", kv(/** @type {[string, any, string?][]} */ ([["Algorithm", withOID(key.algorithm.name, key.algorithm.oid)]])
      .concat(key.curve ? [["Curve", withOID(key.curve.name, key.curve.oid)]] : [])
      .concat(key.key_size ? [["Key size", key.key_size + " bits"]] : [])
      .concat([["SPKI SHA-256", pairs(key.spki_sha256), "value"], ["Public key", pairs(key.bytes), "value"]]))),
    block("Extensions", ...(c.extensions.length ? c.extensions.map(extensionBlock) : [el("p", { class: "dim" }, "none")])),
    block("Signature", kv([["Algorithm", withOID(c.signature_algorithm.name, c.signature_algorithm.oid)], ["Signature", pairs(c.signature), "value"]])),
    block("Fingerprints", kv([["SHA-256", pairs(c.fingerprints.sha256), "value"], ["SHA-1", pairs(c.fingerprints.sha1), "value"]])));
  const copied = el("span", { class: "dim", role: "status", "aria-live": "polite" });
  const copy = el("button", { type: "button", class: "cert-copy" }, "Copy");
  copy.addEventListener("click", () => copyPEM(c.pem + "\n", copied));
  // The daemon names the file (Content-Disposition): sll-ca-1.pem.
  const download = el("a", { class: "button cert-download", href: pemURL(d.id), download: true }, "Download (.pem)");
  body.append(el("div", { class: "cert-section" }, el("h3", {}, "PEM"), el("p", { class: "row" }, copy, download, copied),
    el("details", { class: "pem" }, el("summary", {}, "Show the PEM"), el("pre", { class: "pem-text" }, c.pem))));
}
