// @ts-check
// Trust networks and Replace the CAs in the DOM tier (docs/DESIGN.md 4): the trust dialog over each proposal fixture
// (a new CA, reusing one, nothing to trust, refused with Replace offered); confirming sends exactly the interfaces and
// subnets shown; unticking asks again for what's still ticked; a 409 `changed` asks again and says why. Replace the
// CAs: the subnets to choose from, and exactly those ticked sent. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, settle, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture } from "./fixtures.js";
import { askFor, confirmable, replaceOptions, ruleWhat, securityWords, trustBody } from "../ui/model/networks.js";

/** The dialog as it stands. @param {any} p */
function dialog(p) {
  const body = p.$("trust-body");
  return {
    open: p.$("trust-dialog").open,
    candidates: [...body.querySelectorAll(".candidate")].map((c) => {
      const box = c.querySelector("input[type=checkbox]");
      return (box ? (box.checked ? "[x] " : "[ ] ") : "--- ")
        + [...c.children].map((/** @type {any} */ e) => e.textContent.replace(/\s+/g, " ").trim()).join(" | ");
    }),
    notes: [...body.querySelectorAll(".trust-notes p")].map((e) => e.textContent),
    stale: !!body.querySelector(".trust-notes.stale"),
    refusal: body.querySelector(".refusal") ? body.querySelector(".refusal").textContent : null,
    replace: [...body.querySelectorAll("button")].find((b) => b.textContent === "Replace the CAs…") || null,
    confirm: [...body.querySelectorAll("button")].find((b) => b.textContent === "Trust these networks"),
    message: p.text("trust-message"),
  };
}

/** The proposals asked for, by their query. @param {any} p */
const asked = (p) => p.urls().filter((/** @type {string} */ u) => u.startsWith("/api/v1/networks/proposal"));

test("a new CA for Wi-Fi and Ethernet: both ticked, what confirming does, confirm sends exactly what's shown", { skip: SKIP }, async () => {
  const proposal = fixture("proposal/new-ca.json");
  const p = await openPage({ state: fixture("state/first-install.json"), proposal });
  click(p.window, p.$("trust"));
  await p.quiet();
  const d = dialog(p);
  assert.ok(d.open && p.$("page").inert);
  assert.deepEqual(asked(p), ["/api/v1/networks/proposal"], "every interface that can be trusted, by default");
  assert.deepEqual(d.candidates, [
    "[x] Office Wi-Fi (en0 · Wi-Fi) 10.20.30.0/23 | Wi-Fi “Office Wi-Fi”, 802.1X, as office-wifi",
    "[x] Ethernet (en8 · USB 10/100/1000 LAN) 10.20.40.0/23 | Ethernet, router 10.20.40.1 (aa:bb:cc:dd:ee:ff), domain office.example, as office-ethernet | "
      + proposal.candidates[1].warning,
  ]);
  assert.deepEqual(d.notes, proposal.notes);
  assert.equal(d.refusal, null);
  assert.equal(d.confirm.disabled, false);
  click(p.window, d.confirm);
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/trust", body: { interfaces: ["en0", "en8"], subnets: ["10.20.30.0/23", "10.20.40.0/23"] } }]);
  assert.deepEqual(p.posts()[0].body, fixture("requests/trust.json"), "the request fixture's body");
  assert.ok(!p.$("trust-dialog").open, "closed");
  assert.equal(p.text("message"), fixture("actions/trusted.json").message);
  assert.equal(p.document.activeElement, p.$("trust"), "focus back on Trust networks");
  await p.close();
});

test("unticking asks for the proposal again, for what's still ticked; Confirm waits for it, then sends its subnets", { skip: SKIP }, async () => {
  const wifiOnly = fixture("proposal/new-ca.json");
  wifiOnly.chosen = ["en0"];
  wifiOnly.subnets = ["10.20.30.0/23"];
  wifiOnly.covers = [wifiOnly.covers[0]];
  wifiOnly.new_ca = { number: 1, ranges: ["10.20.30.0/23"] };
  wifiOnly.notes = ["A new CA will name 10.20.30.0/23. Each device installs its profile once."];
  /** @type {((a: any) => void) | null} */
  let release = null;
  const p = await openPage({ state: fixture("state/first-install.json"), answer: (req) => {
    if (!req.url.startsWith("/api/v1/networks/proposal?")) return undefined;
    return new Promise((done) => { release = done; });
  } });
  click(p.window, p.$("trust"));
  await p.quiet();
  const en8 = p.$("trust-body").querySelector("input[data-interface='en8']");
  en8.focus();
  en8.checked = false;
  en8.dispatchEvent(new p.window.Event("change", { bubbles: true }));
  await settle();
  assert.deepEqual(asked(p).at(-1), "/api/v1/networks/proposal?interfaces=en0");
  assert.ok(dialog(p).confirm.disabled, "no confirming while the proposal for what's ticked is out");
  assert.ok(dialog(p).stale, "the old notes shown as stale");
  const focused = p.document.activeElement;
  assert.equal(focused?.getAttribute("data-interface"), "en8", "the redrawn box keeps the focus");
  assert.notEqual(focused, en8);
  /** @type {any} */ (release)({ status: 200, body: wifiOnly });
  await p.quiet();
  const d = dialog(p);
  assert.deepEqual(d.candidates.map((c) => c.slice(0, 4)), ["[x] ", "[ ] "]);
  assert.deepEqual(d.notes, wifiOnly.notes);
  assert.equal(d.confirm.disabled, false);
  click(p.window, d.confirm);
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/trust", body: { interfaces: ["en0"], subnets: ["10.20.30.0/23"] } }]);
  await p.close();
});

test("nothing ticked: nothing asked, nothing to confirm", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/first-install.json") });
  click(p.window, p.$("trust"));
  await p.quiet();
  for (const box of p.$("trust-body").querySelectorAll("input[type=checkbox]")) {
    box.checked = false;
    box.dispatchEvent(new p.window.Event("change", { bubbles: true }));
    await p.quiet();
  }
  const d = dialog(p);
  assert.deepEqual(asked(p), ["/api/v1/networks/proposal", "/api/v1/networks/proposal?interfaces=en8"], "one ask, for en8 alone, then none");
  assert.deepEqual(d.notes, ["Tick a connection to trust it."]);
  assert.ok(d.confirm.disabled);
  await p.close();
});

test("reusing a CA, and nothing to trust", { skip: SKIP }, async () => {
  const reuse = fixture("proposal/reuse.json");
  const p = await openPage({ proposal: reuse });
  click(p.window, p.$("trust"));
  await p.quiet();
  assert.deepEqual(dialog(p).notes, reuse.notes);
  assert.deepEqual(dialog(p).candidates, ["[x] Office Guest (en0 · Wi-Fi) 10.20.30.0/23 | Wi-Fi “Office Guest”, WPA2 or WPA3 Personal, as office-guest"]);
  click(p.window, dialog(p).confirm);
  await p.quiet();
  assert.deepEqual(p.posts().map((x) => x.body), [{ interfaces: ["en0"], subnets: ["10.20.30.0/23"] }]);
  await p.close();

  const none = await openPage({ proposal: fixture("proposal/nothing.json") });
  click(none.window, none.$("trust"));
  await none.quiet();
  const d = dialog(none);
  assert.deepEqual(d.candidates, []);
  assert.deepEqual(d.notes, ["No Wi-Fi or Ethernet connection with an address is waiting to be trusted."]);
  assert.ok(d.confirm.disabled);
  await none.close();
});

test("refused, with Replace offered: a candidate's problem instead of a box, no Confirm; Replace opens its dialog", { skip: SKIP }, async () => {
  const proposal = fixture("proposal/replace-needed.json");
  const p = await openPage({ proposal });
  click(p.window, p.$("trust"));
  await p.quiet();
  const d = dialog(p);
  assert.deepEqual(d.candidates, [
    "[x] Office Wi-Fi (en0 · Wi-Fi) 10.20.28.0/22 | Wi-Fi “Office Wi-Fi”, 802.1X, as office-wifi-2",
    "--- Home Wi-Fi (en0 · Wi-Fi) 192.168.1.0/24 | “Home Wi-Fi” is trusted already",
  ]);
  assert.equal(d.refusal, "Confirming would be refused: " + proposal.refusal + ".");
  assert.deepEqual(d.notes, proposal.notes);
  assert.ok(!d.stale, "its notes are current, refused or not");
  assert.ok(d.confirm.disabled, "nothing to confirm");
  assert.ok(d.replace);
  click(p.window, d.replace);
  await p.quiet();
  assert.ok(!p.$("trust-dialog").open, "the trust dialog closes");
  assert.ok(p.$("replace-dialog").open, "Replace the CAs opens");
  const ticked = [...p.$("replace-body").querySelectorAll("input:checked")].map((b) => b.getAttribute("data-subnet"));
  assert.deepEqual(ticked, ["10.20.28.0/22"], "the subnet it would have trusted, ticked");
  assert.deepEqual(p.posts(), []);
  await p.close();
});

test("a 409 changed: the proposal asked for again, and why said; nothing else sent", { skip: SKIP }, async () => {
  let first = true;
  const p = await openPage({ answer: (req) => {
    if (req.method !== "POST") return undefined;
    if (first) { first = false; return { status: 409, body: fixture("errors/changed.json") }; }
    return undefined;
  } });
  click(p.window, p.$("trust"));
  await p.quiet();
  click(p.window, dialog(p).confirm);
  await p.quiet();
  const d = dialog(p);
  assert.ok(d.open, "still open");
  assert.equal(asked(p).length, 2, "asked again");
  assert.equal(asked(p)[1], "/api/v1/networks/proposal?interfaces=en0,en8", "for what's ticked");
  assert.equal(d.message, "The Mac now reports 10.20.30.0/23, not the subnets shown: look again. What confirming does now is shown again.");
  assert.ok(p.$("trust-message").className.includes("err"));
  assert.equal(d.confirm.disabled, false, "and it can be confirmed again");
  click(p.window, d.confirm);
  await p.quiet();
  assert.equal(p.posts().length, 2);
  assert.ok(!p.$("trust-dialog").open);
  await p.close();
});

test("Replace the CAs: the subnets of the CAs, the rules and the interfaces; exactly those ticked sent", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/troubles.json") });
  click(p.window, p.$("replace"));
  await p.quiet();
  const options = [...p.$("replace-body").querySelectorAll(".replace-option")].map((o) => o.textContent.replace(/\s+/g, " ").trim());
  assert.deepEqual(options, [
    "10.20.30.0/23 from CA 1, office-wifi and en0",
    "10.20.40.0/23 from CA 1 and office-ethernet",
    "10.20.60.0/23 from CA 2 and lab-wifi",
    "10.20.80.0/23 from annex-ethernet and en8",
  ], "a retired CA's ranges aren't offered");
  const submit = [...p.$("replace-body").querySelectorAll("button")].find((b) => b.textContent === "Replace the CAs");
  assert.ok(submit.disabled, "nothing ticked");
  const boxes = [...p.$("replace-body").querySelectorAll("input[type=checkbox]")];
  for (const b of boxes.slice(0, 3)) { b.checked = true; b.dispatchEvent(new p.window.Event("change", { bubbles: true })); }
  assert.equal(submit.disabled, false);
  click(p.window, submit);
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/cas/replace", body: fixture("requests/replace.json") }]);
  assert.ok(!p.$("replace-dialog").open);
  assert.equal(p.text("message"), fixture("actions/replaced.json").message);
  await p.close();
});

test("the networks' words", () => {
  assert.equal(securityWords("PSK|SAE"), "WPA2 or WPA3 Personal");
  assert.equal(securityWords("8021X"), "802.1X");
  assert.equal(ruleWhat({ kind: "ethernet", router_in: "10.20.40.0/24" }), "Ethernet, router in 10.20.40.0/24");
  assert.equal(ruleWhat({ kind: "ethernet", router_in: "10.20.40.1/32", router_mac: "aa:bb:cc:dd:ee:ff", dhcp_domain: "office.example" }),
    "Ethernet, router 10.20.40.1 (aa:bb:cc:dd:ee:ff), domain office.example", "what trusting pins now");
  assert.equal(ruleWhat({ kind: "ethernet", router_in: "10.20.40.1/32", server_in: "10.20.40.2/32", dhcp_domain: "office.example" }),
    "Ethernet, router 10.20.40.1, DHCP server 10.20.40.2, domain office.example", "an older rule");
  assert.equal(ruleWhat({ kind: "ethernet", router_mac: "aa:bb:cc:dd:ee:ff" }), "Ethernet, router (aa:bb:cc:dd:ee:ff)",
    "a hardware address without the router's block, which config.json refuses, still said");
  const p = fixture("proposal/new-ca.json");
  assert.deepEqual(trustBody(p), fixture("requests/trust.json"));
  assert.ok(confirmable(p, new Set(["en0", "en8"])));
  assert.ok(!confirmable(p, new Set(["en0"])), "not for a set it wasn't asked for");
  assert.ok(!confirmable(fixture("proposal/replace-needed.json"), new Set(["en0"])), "not when refused");
  assert.deepEqual(askFor(p, new Set(["en8", "en0"])), ["en0", "en8"], "in the candidates' order");
  assert.deepEqual(replaceOptions(fixture("state/first-install.json")), [{ subnet: "192.168.1.0/24", from: ["en0"] }]);
});
