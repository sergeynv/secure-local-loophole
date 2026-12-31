// @ts-check
// The certificate links and their pop-up in the DOM tier (docs/DESIGN.md 8): every certificate a card names is a link by
// its short fingerprint (each CA, its server certificate, the device signing key, each device); a click opens the pop-up
// at once, focus on Close and the page inert, then GET /api/v1/certificates/<id> arrives: what it is and its job, its
// whole fingerprint to compare and copy, its state, dates, what signed it, what it's for; the certificate taken apart under
// All details; a PEM download. What signed it opens in the same pop-up. Esc or Close closes it and gives focus back to the
// link that opened it, even after the poll redrew it; a refusal or no answer is said in it. Over the certificate
// fixtures. Adapted from smgw's web/test/cert-dialog.test.js: SLL's four kinds, every certificate held.

import assert from "node:assert/strict";
import { test } from "node:test";
import { text } from "./lib/cards.js";
import { click, press, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture } from "./fixtures.js";
import { statusBadge } from "../ui/views/cert-dialog.js";

process.env.TZ = "UTC";

/** Hex as the dialog shows it, in pairs. @param {string} hex */
const pairs = (hex) => (hex.match(/../g) || []).join(" ").toUpperCase();

/** The dialog as it stands. @param {any} p */
function snapshot(p) {
  const f = p.document.activeElement, body = p.$("cert-body");
  return {
    open: p.$("cert-dialog").open, inert: p.$("page").inert,
    focus: !f ? null : f === p.$("cert-close") ? "close" : (f.getAttribute("data-cert") || f.tagName),
    title: p.text("cert-title"),
    job: p.text("cert-sub"),
    fingerprint: text(body.querySelector(".fingerprint-whole")),
    summary: [...body.querySelectorAll("dl.summary dt")].map((dt) => dt.textContent + ": " + text(dt.nextElementSibling)),
    folded: body.querySelector("details") ? !body.querySelector("details").open : null,
    sections: [...body.querySelectorAll("details h3")].map((h) => h.textContent),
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
  const short = (/** @type {string} */ sha) => sha.slice(0, 8).replace(/(....)$/, " $1").toUpperCase() + " … " + sha.slice(-8).replace(/(....)$/, " $1").toUpperCase();
  assert.equal(short(ca.sha256), "B8D2 B8D2 … B8D2 B8D2");
  assert.deepEqual(linksIn(p, "cas"), [ca, ca.server].map((c) => [short(c.sha256), url(c.certificate), c.certificate]));
  assert.deepEqual(linksIn(p, "devices"), [s.device_signer, ...s.devices].map((c) => [short(c.sha256), url(c.certificate), c.certificate]));
  assert.deepEqual([...linksIn(p, "services"), ...linksIn(p, "rules"), ...linksIn(p, "status")], [], "none elsewhere");
  await p.close();
});

test("a link opens the dialog, taken apart; Esc closes it and gives focus back, even after a redraw", { skip: SKIP }, async () => {
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s });
  const link = p.$("cas").querySelector("a.cert-link");
  const e = click(p.window, link);
  assert.ok(e.defaultPrevented, "the dialog, not the JSON");
  let snap = snapshot(p);
  assert.deepEqual([snap.open, snap.inert, snap.focus, snap.title, snap.body], [true, true, "close", "Certificate authority (CA 1)", "Loading…"],
    "open at once, Loading…, until the answer arrives");
  await p.quiet();
  assert.equal(p.requests.at(-1)?.url, "/api/v1/certificates/" + s.cas[0].certificate);
  const c = fixture("certificates/ca.json").certificate;
  snap = snapshot(p);
  assert.deepEqual([snap.title, snap.job, snap.folded], ["Certificate authority (CA 1)",
    "Installed on the enrolled devices, so they recognize this Mac", true]);
  assert.equal(snap.fingerprint, (c.fingerprints.sha256.match(/..../g) || []).join(" ").toUpperCase(), "whole, in fours");
  assert.deepEqual([...p.$("cert-body").querySelectorAll(".fingerprint-whole > span")].map((e) => e.textContent.length), [39, 39], "on two lines");
  assert.ok(snap.body.includes("Compare this with the fingerprint your iPad or iPhone shows. If they differ, don't trust it."));
  assert.deepEqual(snap.summary, ["State: Valid", "Dates: 24/12/2026 to 21/12/2036", "Signed by: Itself", "Subnets: 10.20.30.0/23 and 10.20.40.0/23"]);
  assert.deepEqual(snap.sections, ["Subject", "Issuer", "Certificate", "Validity", "Public key", "Extensions", "Signature", "Fingerprints", "PEM"]);
  assert.deepEqual(snap.extensions, [
    "Basic constraints | critical | 2.5.29.19", "Key usage | critical | 2.5.29.15", "Subject key identifier | 2.5.29.14",
    "Extended key usage | 2.5.29.37", "Name constraints | critical | 2.5.29.30",
  ]);
  const fingerprints = snap.rows.at(-1);
  assert.deepEqual(fingerprints, ["SHA-256", pairs(c.fingerprints.sha256), "SHA-1", pairs(c.fingerprints.sha1)]);
  assert.ok(snap.body.includes("Permitted") && snap.body.includes("IP range 10.20.30.0/23") && snap.body.includes("DNS name sll.invalid"));
  assert.deepEqual(snap.download, [["/api/v1/certificates/" + s.cas[0].certificate + "/pem", ""]], "the daemon names the file");
  assert.deepEqual(snap.pem, [c.pem]);
  for (const what of ["the fingerprint", "the PEM"]) {
    click(p.window, p.$("cert-body").querySelector("button[aria-label='Copy " + what + "']"));
    await p.quiet();
  }
  assert.deepEqual(p.copied, [snap.fingerprint, c.pem + "\n"]);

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

test("each kind: its name, its job, what signed it, what it's for; the compare hint a CA's alone", { skip: SKIP }, async () => {
  const p = await openPage();
  /** @type {[string, string, string, string, string[]][]} */
  const cases = [
    ["cas", "server", "Server certificate", "Shown to your enrolled devices when they connect",
      ["Signed by: CA 1 B8D2 B8D2 … B8D2 B8D2", "Addresses: 10.20.30.15 and 10.20.40.15"]],
    ["devices", "signer", "Device certificate signing key", "Created by SLL on this Mac. It never leaves it.",
      ["Signed by: Itself", "Used for: Signing the certificate of each device you enroll"]],
    ["devices", "device", "My iPad", "Kept on this enrolled device, so this Mac recognizes it",
      ["Signed by: Signing key 9E63 9E63 … 9E63 9E63", "Used for: Connecting to this Mac"]],
  ];
  for (const [where, kind, title, job, summary] of cases) {
    const link = [...p.$(where).querySelectorAll("a.cert-link")].find((a) => a.getAttribute("data-cert").startsWith(kind + "-"));
    click(p.window, link);
    await p.quiet();
    const snap = snapshot(p);
    assert.deepEqual([snap.title, snap.job, snap.summary.slice(2)], [title, job, summary], kind);
    assert.ok(!snap.body.includes("Compare this with"), kind);
    click(p.window, p.$("cert-close"));
    await p.quiet();
    assert.equal(p.document.activeElement, link, kind + ": focus back");
  }
  await p.close();
});

test("what signed it opens in the same pop-up; closing it goes back to the link that opened the first", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json"), p = await openPage({ state: s });
  const link = p.$("cas").querySelector(".server-row a.cert-link");
  click(p.window, link);
  await p.quiet();
  const signer = p.$("cert-body").querySelector("dl.summary a.cert-link");
  assert.equal(signer.getAttribute("href"), "/api/v1/certificates/" + s.cas[0].certificate, "a real link");
  assert.ok(click(p.window, signer).defaultPrevented);
  await p.quiet();
  const snap = snapshot(p);
  assert.deepEqual([snap.open, snap.title, snap.focus], [true, "Certificate authority (CA 1)", "close"]);
  assert.equal(p.requests.at(-1)?.url, "/api/v1/certificates/" + s.cas[0].certificate);
  press(p.window, p.$("cert-dialog"), "Escape");
  await p.quiet();
  assert.equal(p.document.activeElement, link);
  await p.close();
});

test("a certificate the state no longer names: signed by its issuer's name, no link", { skip: SKIP }, async () => {
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s });
  s = structuredClone(s);
  const link = p.$("cas").querySelector(".server-row a.cert-link");
  p.page.store.state = { ...s, cas: [] };
  click(p.window, link);
  await p.quiet();
  assert.equal(snapshot(p).summary[2], "Signed by: Example MacBook Pro, SLL CA 1");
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
  const link = p.$("devices").querySelector(".device-row a.cert-link");
  click(p.window, link);
  await p.quiet();
  assert.equal(p.text("cert-body"), "No such certificate here.");
  assert.equal(p.text("cert-title"), "My iPad");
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

test("a certificate's state, for its pill", () => {
  assert.deepEqual(statusBadge({ state: "valid", days_left: 400 }), ["ok", "Valid"]);
  assert.deepEqual(statusBadge({ state: "valid", days_left: 12 }), ["wait", "Expires in 12 days"]);
  assert.deepEqual(statusBadge({ state: "expired", days_left: -3 }), ["bad", "Expired"]);
  assert.deepEqual(statusBadge({ state: "not-yet-valid", days_left: 10 }), ["wait", "Not yet valid"]);
});
