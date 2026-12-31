// @ts-check
// The certificate pop-up (docs/DESIGN.md 8): modal; a click on a certificate's link opens it at once, with focus on
// Close and the page inert, then GET /api/v1/certificates/<id> arrives. First what a person needs: what it is and its
// job, in a line; its whole SHA-256 in fours, on two lines, to compare and to copy; its state, its dates, what signed it
// (a link that opens that one here), and its subnets, its addresses or what it's for. Then All details, folded: the certificate
// taken apart as a certificate viewer shows one; and Download .pem (/api/v1/certificates/<id>/pem). Esc, Close or a click
// on the backdrop closes it, and focus goes back to the link in its opener's place, even after the poll redrew it, or
// after what signed it was opened from inside. Adapted from smgw's web/ui/views/cert-dialog.js: SLL's four kinds (CA,
// server, device signing, device); every certificate is held.

import { $, el, pill } from "../lib/dom.js";
import { certificateURL, pemURL } from "../lib/api.js";
import { day, explain, grouped, list, noAnswer, pairs, plural, shortSHA, untilText, when } from "../lib/format.js";
import { mountDialog, openDialog } from "./dialogs.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** Each kind of certificate's job, under its name (schema.json's Certificate.kind). @type {Record<string, string>} */
export const JOB = {
  ca: "Installed on the enrolled devices, so they recognize this Mac",
  server: "Shown to your enrolled devices when they connect",
  signer: "Created by SLL on this Mac. It never leaves it.",
  device: "Kept on this enrolled device, so this Mac recognizes it",
};

/** What a certificate is opened as: its id, its kind, and what the page calls it.
 * @typedef {{id: string, kind: string, label: string}} Entry */

/** @param {Page} page */
export function mountCertDialog(page) {
  // A closed dialog drops the answer still in flight.
  mountDialog(page, "cert-dialog", () => { page.store.certRequest++; });
}

/** Opens a certificate from the page. @param {Page} page @param {Entry} entry @param {string} key @param {any} link */
export function openCertificate(page, entry, key, link) {
  openDialog(page, "cert-dialog", { key, el: link });
  show(page, entry);
}

/** Fetches and shows a certificate in the dialog, open already: the one opened, or what signed it. @param {Page} page
 * @param {Entry} entry */
function show(page, entry) {
  const seq = ++page.store.certRequest;
  showCertificate(page, entry, { loading: true });
  $("cert-close").focus();
  page.api.certificate(entry.id)
    .then((r) => {
      if (seq !== page.store.certRequest) return;
      showCertificate(page, entry, r.ok ? { body: r.body } : { error: explain(r).text });
    })
    .catch((e) => {
      if (seq === page.store.certRequest) showCertificate(page, entry, { error: noAnswer(e) });
    });
}

/** The certificate that signed this one, as the state knows it: a server certificate's CA, a device's signing key; null
 * for one that signed itself (a CA, the signing key), or when the state no longer has it. @param {Page} page
 * @param {Entry} entry @returns {{name: string, sha256: string, entry: Entry} | null} */
export function signerOf(page, entry) {
  const s = page.store.state;
  if (entry.kind === "device" && s.device_signer) {
    return { name: "Signing key", sha256: s.device_signer.sha256,
      entry: { id: s.device_signer.certificate, kind: "signer", label: "Device certificate signing key" } };
  }
  if (entry.kind === "server") {
    const c = s.cas.find((/** @type {any} */ x) => x.server && x.server.certificate === entry.id);
    if (c && c.certificate) {
      return { name: "CA " + c.number, sha256: c.sha256, entry: { id: c.certificate, kind: "ca", label: "Certificate authority (CA " + c.number + ")" } };
    }
  }
  return null;
}

/** What it covers, names or is used for, from the certificate itself. @param {string} kind @param {any} c
 * @returns {[string, string]} */
function purpose(kind, c) {
  /** @param {string} k */
  const value = (k) => (c.extensions.find((/** @type {any} */ x) => x.value.kind === k) || { value: null }).value;
  if (kind === "ca") {
    const v = value("name-constraints"), ranges = v ? v.permitted.filter((/** @type {any} */ n) => n.type === "ip-range") : [];
    return ["Subnets", list(ranges.map((/** @type {any} */ n) => n.value)) || "nothing"];
  }
  if (kind === "server") {
    const v = value("subject-alternative-names");
    return ["Addresses", list(v ? v.names.map((/** @type {any} */ n) => n.value) : []) || "nothing"];
  }
  return ["Used for", kind === "signer" ? "Signing the certificate of each device you enroll" : "Connecting to this Mac"];
}

/** @param {[string, any, string?][]} rows @param {string} [cls] */
function kv(rows, cls) {
  return el("dl", { class: "kv" + (cls ? " " + cls : "") }, ...rows.flatMap(([k, v, cls]) => [el("dt", {}, k), el("dd", { class: cls || null }, v)]));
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

/** A certificate's state, for its pill: valid, expiring within 30 days, expired, not yet valid. @param {any} validity
 * @returns {["ok" | "wait" | "bad", string]} its colour and its words */
export function statusBadge(validity) {
  const n = validity.days_left;
  if (validity.state === "expired") return ["bad", "Expired"];
  if (validity.state === "not-yet-valid") return ["wait", "Not yet valid"];
  if (n <= 30) return ["wait", n <= 0 ? "Expires today" : "Expires in " + plural(n, "day", "days")];
  return ["ok", "Valid"];
}

/** Copies `text`, and says so in `status`, or what to do when the browser won't. @param {string} text @param {any} status */
async function copy(text, status) {
  try {
    if (typeof navigator === "undefined" || !navigator.clipboard || !navigator.clipboard.writeText) throw new Error("no clipboard");
    await navigator.clipboard.writeText(text);
    status.textContent = "Copied.";
  } catch (_) {
    status.textContent = "This browser won't copy it: select it instead.";
  }
}

/** A Copy button and what it says once clicked. @param {string} what @param {string} text @returns {[any, any]} */
function copier(what, text) {
  const said = el("span", { class: "dim", role: "status", "aria-live": "polite" });
  const b = el("button", { type: "button", "aria-label": "Copy " + what }, "Copy");
  b.addEventListener("click", () => copy(text, said));
  return [b, said];
}

/** The dialog's contents: the answer, or what stands for it while it loads or when it failed. @param {Page} page
 * @param {Entry} entry @param {{loading?: boolean, error?: string, body?: any}} got */
function showCertificate(page, entry, got) {
  $("cert-title").textContent = entry.label;
  $("cert-sub").textContent = JOB[entry.kind] || "";
  const body = $("cert-body"), c = got.body && got.body.certificate;
  body.replaceChildren();
  body.scrollTop = 0;
  if (got.loading) { body.append(el("p", { class: "dim" }, "Loading…")); return; }
  if (got.error) { body.append(el("p", { class: "no", role: "alert" }, got.error)); return; }
  if (!c) { body.append(el("p", { class: "no" }, "This answer holds no certificate.")); return; }

  const sha = c.fingerprints.sha256, [copyButton, copied] = copier("the fingerprint", grouped(sha));
  const [tone, words] = statusBadge(c.validity), by = signerOf(page, entry), [label, what] = purpose(entry.kind, c);
  body.append(
    el("div", { class: "fingerprint" },
      el("div", { class: "fingerprint-head" }, el("h3", {}, "Fingerprint"), copied, copyButton),
      el("p", { class: "fingerprint-whole", title: "SHA-256" }, el("span", {}, grouped(sha.slice(0, 32))), " ", el("span", {}, grouped(sha.slice(32)))),
      entry.kind === "ca" ? el("p", { class: "dim" }, "Compare this with the fingerprint your iPad or iPhone shows. If they differ, don't trust it.") : null),
    kv([["State", pill(tone, words)],
      ["Dates", el("span", { title: when(c.validity.not_before) + " to " + when(c.validity.not_after) }, day(c.validity.not_before) + " to " + day(c.validity.not_after))],
      ["Signed by", by ? el("span", {}, by.name + " ", signerLink(page, by)) : entry.kind === "ca" || entry.kind === "signer" ? "Itself" : issuerName(c)],
      [label, what]], "summary"),
    details(c),
    el("p", { class: "row cert-actions" },
      // The daemon names the file (Content-Disposition): sll-ca-1.pem.
      el("a", { class: "button cert-download", href: pemURL(entry.id), download: true }, "Download .pem")));
}

/** What signed it, a link by its short fingerprint that opens it in this dialog. @param {Page} page
 * @param {{sha256: string, entry: Entry}} by */
function signerLink(page, by) {
  const a = el("a", { class: "cert-link", href: certificateURL(by.entry.id), title: "Show " + by.entry.label }, shortSHA(by.sha256));
  a.addEventListener("click", (/** @type {MouseEvent} */ e) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    show(page, by.entry);
  });
  return a;
}

/** All details, folded: the subject, the issuer, the certificate's own fields, its validity, its key, every extension,
 * the signature, the fingerprints, and the PEM, to copy. @param {any} c */
function details(c) {
  const key = c.public_key, [copyButton, copied] = copier("the PEM", c.pem + "\n");
  return el("details", { class: "cert-details" }, el("summary", {}, "All details"),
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
    block("Fingerprints", kv([["SHA-256", pairs(c.fingerprints.sha256), "value"], ["SHA-1", pairs(c.fingerprints.sha1), "value"]])),
    block("PEM", el("p", { class: "row" }, copyButton, copied), el("pre", { class: "pem-text" }, c.pem)));
}
