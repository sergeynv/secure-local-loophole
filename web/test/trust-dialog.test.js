// @ts-check
// Trust a network and Replace the CAs in the DOM tier (docs/DESIGN.md 4): the trust dialog over each proposal fixture
// (a new CA, reusing one, nothing to trust, refused with Replace offered); confirming sends exactly the interfaces and
// subnets shown; unticking asks again for what's still ticked; a 409 `changed` asks again and says why. Replace the
// CAs: the subnets to choose from, and exactly those ticked sent. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, settle, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture } from "./fixtures.js";
import { askFor, confirmable, newRuleIDs, replaceOptions, ruleWhat, securityWords, trustBody } from "../ui/model/networks.js";

/** The dialog as it stands. @param {any} p */
function dialog(p) {
  const body = p.$("trust-body");
  return {
    open: p.$("trust-dialog").open,
    // Each candidate's lines that show: its box, its words, its rule's name field as [name] ("off" when it is), why
    // that name can't be.
    candidates: [...body.querySelectorAll(".candidate")].map((c) => {
      const box = c.querySelector("input[type=checkbox]");
      return (box ? (box.checked ? "[x] " : "[ ] ") : "--- ")
        + [...c.children].filter((/** @type {any} */ e) => !e.hidden).map((/** @type {any} */ e) => {
          const name = e.querySelector("input[type=text]");
          return (e.textContent.replace(/\s+/g, " ").trim() + (name ? " [" + name.value + "]" + (name.disabled ? " off" : "") : "")).trim();
        }).join(" | ");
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
    "[x] Office Wi-Fi (en0 · Wi-Fi) 10.20.30.0/23 | Wi-Fi “Office Wi-Fi”, 802.1X | Rule name [office-wifi]",
    "[x] Ethernet (en8 · USB 10/100/1000 LAN) 10.20.40.0/23 | Ethernet, router 10.20.40.1 (aa:bb:cc:dd:ee:ff), domain office.example | "
      + "Rule name [office-ethernet] | " + proposal.candidates[1].warning,
  ]);
  assert.deepEqual(d.notes, proposal.notes);
  assert.equal(d.refusal, null);
  assert.equal(d.confirm.disabled, false);
  click(p.window, d.confirm);
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/trust", body: { interfaces: ["en0", "en8"], subnets: ["10.20.30.0/23", "10.20.40.0/23"],
    ids: { en0: "office-wifi", en8: "office-ethernet" } } }], "the names as shown, the suggested ones");
  assert.deepEqual(p.posts()[0].body, fixture("requests/trust.json"), "the request fixture's body");
  assert.ok(!p.$("trust-dialog").open, "closed");
  assert.equal(p.text("message"), fixture("actions/trusted.json").message);
  assert.equal(p.document.activeElement, p.$("trust"), "focus back on Trust a network");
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
  assert.match(d.candidates[1], /Rule name \[office-ethernet\] off/, "an unticked one's name off");
  assert.deepEqual(d.notes, wifiOnly.notes);
  assert.equal(d.confirm.disabled, false);
  click(p.window, d.confirm);
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/trust", body: { interfaces: ["en0"], subnets: ["10.20.30.0/23"], ids: { en0: "office-wifi" } } }]);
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
  assert.deepEqual(dialog(p).candidates, ["[x] Office Guest (en0 · Wi-Fi) 10.20.30.0/23 | Wi-Fi “Office Guest”, WPA2 or WPA3 Personal | Rule name [office-guest]"]);
  click(p.window, dialog(p).confirm);
  await p.quiet();
  assert.deepEqual(p.posts().map((x) => x.body), [{ interfaces: ["en0"], subnets: ["10.20.30.0/23"], ids: { en0: "office-guest" } }]);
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
    "[x] Office Wi-Fi (en0 · Wi-Fi) 10.20.28.0/22 | Wi-Fi “Office Wi-Fi”, 802.1X | Rule name [office-wifi-2]",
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
  const p = await openPage({ state: fixture("state/first-install.json"), answer: (req) => {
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

test("each rule's name: typed over the one suggested, folded, checked as it's typed; Confirm only when every one can be", { skip: SKIP }, async () => {
  const wifiOnly = fixture("proposal/new-ca.json");
  wifiOnly.chosen = ["en0"];
  wifiOnly.subnets = ["10.20.30.0/23"];
  const p = await openPage({ state: fixture("state/troubles.json"), answer: (req) =>
    (req.url === "/api/v1/networks/proposal?interfaces=en0" ? { status: 200, body: wifiOnly } : undefined) });
  click(p.window, p.$("trust"));
  await p.quiet();
  /** @param {string} i */
  const field = (i) => p.$("trust-body").querySelector("input[data-name='" + i + "']");
  /** @param {string} i @param {string} value */
  const type = (i, value) => { field(i).value = value; field(i).dispatchEvent(new p.window.Event("input", { bubbles: true })); };
  assert.equal(field("en0").getAttribute("aria-describedby"), p.$("trust-body").querySelector("[data-name-problem='en0']").id);
  assert.equal(p.$("trust-body").querySelector("label[for='" + field("en0").id + "']").textContent, "Rule name");

  // Another rule's name (troubles.json has office-wifi), a name that can't be one, two the same: why, beneath each;
  // Confirm off.
  assert.deepEqual(dialog(p).candidates.map((c) => c.split(" | ").slice(2).join(" | ")), [
    "Rule name [office-wifi] | There's a rule office-wifi already: choose another name.",
    "Rule name [office-ethernet] | There's a rule office-ethernet already: choose another name. | " + wifiOnly.candidates[1].warning,
  ], "the suggestions, already taken here");
  assert.ok(dialog(p).confirm.disabled);
  assert.equal(field("en0").getAttribute("aria-invalid"), "true");
  type("en0", "Desk Wi-Fi");
  assert.equal(field("en0").value, "desk-wi-fi", "folded as it's typed");
  type("en8", "desk.wired");
  type("en8", "desk-wi-fi");
  assert.deepEqual(dialog(p).candidates.map((c) => c.split(" | ").slice(2, 4).join(" | ")), [
    "Rule name [desk-wi-fi]",
    "Rule name [desk-wi-fi] | en0's rule is named desk-wi-fi already: choose another name.",
  ]);
  assert.ok(dialog(p).confirm.disabled);
  type("en8", "");
  assert.match(dialog(p).candidates[1], /A rule needs a name: use lowercase letters/);
  type("en8", "desk-wired");
  assert.equal(field("en8").getAttribute("aria-invalid"), "false");
  assert.equal(dialog(p).confirm.disabled, false, "every name can be");

  // Unticking en8: its name off, its problem gone; what's typed kept through the new proposal.
  const en8 = p.$("trust-body").querySelector("input[data-interface='en8']");
  en8.checked = false;
  en8.dispatchEvent(new p.window.Event("change", { bubbles: true }));
  await p.quiet();
  assert.deepEqual(dialog(p).candidates.map((c) => c.split(" | ").slice(2, 3).join()), ["Rule name [desk-wi-fi]", "Rule name [desk-wired] off"]);
  click(p.window, dialog(p).confirm);
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/trust", body: { interfaces: ["en0"], subnets: ["10.20.30.0/23"], ids: { en0: "desk-wi-fi" } } }]);
  await p.close();
});

test("a name the daemon refuses (another rule's, taken meanwhile): said in the dialog, which stays open", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/first-install.json"), answer: (req) =>
    (req.method === "POST" ? { status: 409, body: { error: "exists", message: "there's a network rule office-wifi already" } } : undefined) });
  click(p.window, p.$("trust"));
  await p.quiet();
  click(p.window, dialog(p).confirm);
  await p.quiet();
  const d = dialog(p);
  assert.ok(d.open);
  assert.equal(d.message, "There's a network rule office-wifi already.");
  assert.equal(asked(p).length, 1, "not a change of the Mac's: nothing asked again");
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
  assert.deepEqual(trustBody(p), fixture("requests/trust.json"), "the names suggested");
  assert.deepEqual(trustBody(p, { en0: "desk" }).ids, { en0: "desk", en8: "office-ethernet" }, "a name typed");
  const desk = fixture("state/desk.json");
  assert.deepEqual(newRuleIDs(p, new Map([["en8", " lab "]]), fixture("state/first-install.json")),
    { ids: { en0: "office-wifi", en8: "lab" }, problems: {} }, "trimmed");
  assert.deepEqual(Object.keys(newRuleIDs(p, new Map(), desk).problems), ["en0", "en8"], "the rules' own names, taken");
  assert.ok(confirmable(p, new Set(["en0", "en8"])));
  assert.ok(!confirmable(p, new Set(["en0"])), "not for a set it wasn't asked for");
  assert.ok(!confirmable(fixture("proposal/replace-needed.json"), new Set(["en0"])), "not when refused");
  assert.deepEqual(askFor(p, new Set(["en8", "en0"])), ["en0", "en8"], "in the candidates' order");
  assert.deepEqual(replaceOptions(fixture("state/first-install.json")), [{ subnet: "192.168.1.0/24", from: ["en0"] }]);
});
