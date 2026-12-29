// @ts-check
// The certificate links and their dialog in the DOM tier (docs/DESIGN.md 8): every certificate the page names is a link
// (each CA's fingerprint, its server certificate, Live at's server certificates and CAs, the device signer, each
// device); a click opens the dialog at once, focus on Close and the page inert, then GET /api/v1/certificates/<id>
// arrives, taken apart as a certificate viewer shows one, with Copy and a PEM download; Esc or Close closes it and
// gives focus back to the link, even after the poll redrew it; a refusal or no answer is said in it. Over the
// certificate fixtures. Adapted from smgw's web/test/cert-dialog.test.js: SLL's four kinds, every certificate held.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, press, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture } from "./fixtures.js";
import { statusBadge } from "../ui/views/cert-dialog.js";

/** Hex as the dialog shows it, in pairs. @param {string} hex */
const pairs = (hex) => (hex.match(/../g) || []).join(" ").toUpperCase();

/** The dialog as it stands. @param {any} p */
function snapshot(p) {
  const f = p.document.activeElement, body = p.$("cert-body");
  return {
    open: p.$("cert-dialog").open, inert: p.$("page").inert,
    focus: !f ? null : f === p.$("cert-close") ? "close" : (f.getAttribute("data-cert") || f.tagName),
    title: p.text("cert-title"),
    badges: [...p.$("cert-badges").children].map((b) => b.className + " | " + b.textContent),
    sections: [...body.querySelectorAll("h3")].map((h) => h.textContent),
    extensions: [...body.querySelectorAll("h4")].map((h) => [...h.childNodes].map((c) => c.textContent).join(" | ")),
    rows: [...body.querySelectorAll("dl")].map((dl) => [...dl.children].map((c) => c.textContent)),
    download: [...body.querySelectorAll("a.cert-download")].map((a) => [a.getAttribute("href"), a.getAttribute("download")]),
    pem: [...body.querySelectorAll("pre")].map((e) => e.textContent),
    body: body.textContent,
  };
}

/** The certificate links in an element. @param {any} p @param {string} id */
const linksIn = (p, id) => [...p.$(id).querySelectorAll("a.cert-link")].map((a) => [a.textContent, a.getAttribute("href"), a.getAttribute("data-cert")]);

test("every certificate the page names is a link to it", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  const p = await openPage({ state: s });
  const url = (/** @type {string} */ id) => "/api/v1/certificates/" + id;
  const ca = s.cas[0];
  assert.deepEqual(linksIn(p, "cas"), [
    ["B8D2 ".repeat(16).trim(), url(ca.certificate), ca.certificate],
    ["41F7 41F7 41F7 41F7 …", url(ca.server.certificate), ca.server.certificate],
  ]);
  assert.deepEqual(linksIn(p, "devices"), s.devices.map((/** @type {any} */ d) => [
    (d.sha256.slice(0, 16).toUpperCase().match(/..../g) || []).join(" "), url(d.certificate), d.certificate]));
  assert.deepEqual(linksIn(p, "signer"), [["9E63 9E63 9E63 9E63 …", url(s.device_signer.certificate), s.device_signer.certificate]]);
  assert.deepEqual(linksIn(p, "live-at"), s.interfaces.flatMap(() => [["41F7 41F7 41F7 41F7 …", url(ca.server.certificate),
    ca.server.certificate], ["CA 1", url(ca.certificate), ca.certificate]]), "each live address's server certificate and CA");
  assert.deepEqual(linksIn(p, "rules"), [], "no CA in the rules");
  await p.close();
});

test("a link opens the dialog, taken apart; Esc closes it and gives focus back, even after a redraw", { skip: SKIP }, async () => {
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s });
  const link = p.$("cas").querySelector("a.cert-link");
  const e = click(p.window, link);
  assert.ok(e.defaultPrevented, "the dialog, not the JSON");
  let snap = snapshot(p);
  assert.deepEqual([snap.open, snap.inert, snap.focus, snap.title, snap.body], [true, true, "close", "CA 1", "Loading…"],
    "open at once, Loading…, until the answer arrives");
  await p.quiet();
  assert.equal(p.requests.at(-1)?.url, "/api/v1/certificates/" + s.cas[0].certificate);
  const c = fixture("certificates/ca.json").certificate;
  snap = snapshot(p);
  assert.equal(snap.title, "Example MacBook Pro, SLL CA 1");
  assert.deepEqual(snap.badges, ["kind-badge kind-ca | CA", "status-badge status-valid | Valid"]);
  assert.deepEqual(snap.sections, ["Subject", "Issuer", "Certificate", "Validity", "Public key", "Extensions", "Signature", "Fingerprints", "PEM"]);
  assert.deepEqual(snap.extensions, [
    "Basic constraints | critical | 2.5.29.19", "Key usage | critical | 2.5.29.15", "Subject key identifier | 2.5.29.14",
    "Extended key usage | 2.5.29.37", "Name constraints | critical | 2.5.29.30",
  ]);
  const fingerprints = snap.rows.at(-1);
  assert.deepEqual(fingerprints, ["SHA-256", pairs(c.fingerprints.sha256), "SHA-1", pairs(c.fingerprints.sha1)]);
  assert.ok(snap.body.includes("Permitted") && snap.body.includes("IP range 10.20.30.0/23") && snap.body.includes("DNS name sll.invalid"));
  // The answer's own id (the certificate fixtures' fingerprints aren't the state fixtures' made-up ones).
  assert.deepEqual(snap.download, [["/api/v1/certificates/" + fixture("certificates/ca.json").id + "/pem", ""]], "the daemon names the file");
  assert.deepEqual(snap.pem, [c.pem]);
  const copy = [...p.$("cert-body").querySelectorAll("button")].find((b) => b.textContent === "Copy");
  click(p.window, copy);
  await p.quiet();
  assert.deepEqual(p.copied, [c.pem + "\n"]);

  // The poll redraws the link meanwhile; focus goes back to the new one, in the same place.
  s = { ...s, generation: 43 };
  await p.load();
  const redrawn = p.$("cas").querySelector("a.cert-link");
  assert.notEqual(redrawn, link);
  press(p.window, p.$("cert-dialog"), "Escape");
  await p.quiet();
  snap = snapshot(p);
  assert.deepEqual([snap.open, snap.inert, snap.focus], [false, false, s.cas[0].certificate]);
  assert.equal(p.document.activeElement, redrawn);
  await p.close();
});

test("each kind of certificate, as the dialog shows it", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  const p = await openPage({ state: s });
  /** @type {[string, string, string, string][]} */
  const cases = [
    ["cas", "server", "kind-badge kind-server | Server", "Subject alternative name"],
    ["signer", "signer", "kind-badge kind-signer | Device signing", "Name constraints"],
    ["devices", "device", "kind-badge kind-device | Device", "Extended key usage"],
  ];
  for (const [where, kind, badge, extension] of cases) {
    const link = [...p.$(where).querySelectorAll("a.cert-link")].find((a) => a.getAttribute("data-cert").startsWith(kind + "-"));
    click(p.window, link);
    await p.quiet();
    const snap = snapshot(p), c = fixture("certificates/" + kind + ".json");
    assert.equal(snap.title, c.certificate.common_name, kind);
    assert.equal(snap.badges[0], badge);
    assert.ok(snap.extensions.some((x) => x.startsWith(extension)), kind + ": " + snap.extensions.join("; "));
    assert.ok(snap.body.includes(c.label + " · issued by "), kind);
    click(p.window, p.$("cert-close"));
    await p.quiet();
    assert.equal(p.document.activeElement, link, kind + ": focus back");
  }
  await p.close();
});

test("a refusal or no answer is said in the dialog; an answer for a closed dialog is dropped", { skip: SKIP }, async () => {
  /** @type {string} */
  let mode = "404";
  /** @type {((a: any) => void) | null} */
  let release = null;
  const p = await openPage({ answer: (req) => {
    if (!req.url.startsWith("/api/v1/certificates/")) return undefined;
    if (mode === "404") return { status: 404, body: { error: "not-found", message: "no such certificate here" } };
    if (mode === "down") throw new TypeError("Load failed");
    return new Promise((done) => { release = done; });
  } });
  const link = p.$("devices").querySelector("a.cert-link");
  click(p.window, link);
  await p.quiet();
  assert.equal(p.text("cert-body"), "No such certificate here.");
  assert.equal(p.text("cert-title"), "My iPad's certificate");
  mode = "down";
  click(p.window, link);
  await p.quiet();
  assert.ok(p.text("cert-body").startsWith("Secure Localhost Loophole didn't answer (Load failed)"), p.text("cert-body"));
  mode = "hold";
  click(p.window, link);
  click(p.window, p.$("cert-close"));
  /** @type {any} */ (release)({ status: 200, body: fixture("certificates/device.json") });
  await p.quiet();
  assert.ok(!p.$("cert-dialog").open);
  assert.equal(p.text("cert-body"), "Loading…", "the late answer is dropped");
  await p.close();
});

test("a certificate's status badge", () => {
  assert.deepEqual(statusBadge({ state: "valid", days_left: 400 }), ["valid", "Valid"]);
  assert.deepEqual(statusBadge({ state: "valid", days_left: 12 }), ["expiring", "Expires in 12 days"]);
  assert.deepEqual(statusBadge({ state: "expired", days_left: -3 }), ["expired", "Expired"]);
  assert.deepEqual(statusBadge({ state: "not-yet-valid", days_left: 10 }), ["not-yet-valid", "Not yet valid"]);
});
