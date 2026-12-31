// @ts-check
// Edit a trust rule, in the DOM tier (docs/DESIGN.md 4, 8): its name, which is its id, checked as it's typed, capitals
// and spaces folded (lowercase letters, digits and -, at most 32, starting with a letter or a digit; not another rule's),
// then one request, POST
// /api/v1/networks/<id>/rename {id}, its answer's message or the daemon's refusal in the dialog; everything it pins, to
// read; its CA; Remove, after a confirm. Focus goes back to its card's Edit, under its new name too. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { save, text } from "./lib/cards.js";
import { click, SKIP } from "./lib/dom-env.js";
import { openPage, SCHEMA } from "./lib/page.js";
import { fixture, readJSON } from "./fixtures.js";
import { foldID, RULE_ID, RULE_NAME_HINT, ruleIDProblem } from "../ui/model/networks.js";

const WORDS = "use lowercase letters, digits and -, at most 32, starting with a letter or a digit.";

/** @param {any} p @param {string} id */
const edit = (p, id) => click(p.window, p.page.store.controls.get("rule-edit|" + id));
/** The rule's facts, "Subnet: 10.20.30.0/23". @param {any} p */
const facts = (p) => { const c = [...p.$("rule-body").querySelectorAll("dl.rule-facts > *")].map(text);
  return c.flatMap((x, i) => (i % 2 ? [] : [x + ": " + c[i + 1]])); };
/** The dialog's message. @param {any} p */
const message = (p) => ({ text: p.text("rule-message"), error: p.$("rule-message").className.includes("err"), hidden: p.$("rule-message").hidden });

test("everything a rule pins: Wi-Fi and Ethernet, with and without the optional parts, an older rule's DHCP server", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.rules.push(
    { id: "lab-wifi", kind: "wifi", subnet: "10.20.60.0/23", ssid: "Lab Wi-Fi", security: "PSK|SAE" },
    { id: "bare-ethernet", kind: "ethernet", subnet: "10.20.90.0/24", router_in: "10.20.90.1/32" },
    { id: "older-ethernet", kind: "ethernet", subnet: "10.20.94.0/24", router_in: "10.20.94.0/29", server_in: "10.20.94.2/32", dhcp_domain: "annex.example" });
  assert.deepEqual(SCHEMA.check(s, "State"), [], "rules as the state has them");
  const p = await openPage({ state: s });
  /** @type {Record<string, string[]>} */
  const want = {
    "office-wifi": ["Network: Wi-Fi", "Subnet: 10.20.30.0/23", "SSID: Office Wi-Fi", "Security: 802.1X", "Certificate authority: CA 1"],
    "office-ethernet": ["Network: Ethernet (IPv4)", "Subnet: 10.20.40.0/23", "Router: 10.20.40.1", "Router's hardware address: aa:bb:cc:dd:ee:ff",
      "DHCP domain: office.example", "Certificate authority: CA 1"],
    "lab-wifi": ["Network: Wi-Fi", "Subnet: 10.20.60.0/23", "SSID: Lab Wi-Fi", "Security: WPA2/WPA3 Personal", "Certificate authority: none"],
    "bare-ethernet": ["Network: Ethernet (IPv4)", "Subnet: 10.20.90.0/24", "Router: 10.20.90.1", "Certificate authority: none"],
    "older-ethernet": ["Network: Ethernet (IPv4)", "Subnet: 10.20.94.0/24", "Router: 10.20.94.0/29", "DHCP server: 10.20.94.2",
      "DHCP domain: annex.example", "Certificate authority: none"],
  };
  for (const [id, lines] of Object.entries(want)) {
    edit(p, id);
    assert.equal(p.text("rule-title"), "Edit " + id);
    assert.equal(p.$("rule-dialog").querySelector("input").value, id);
    assert.deepEqual(facts(p), lines, id);
    click(p.window, p.$("rule-close"));
    assert.equal(p.document.activeElement, p.page.store.controls.get("rule-edit|" + id));
  }
  await p.close();
});

test("a new name is one request, its answer said on the page; focus goes to the renamed card's Edit", { skip: SKIP }, async () => {
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s, answer: (req) => {
    if (req.method === "POST") { s = structuredClone(s); s.rules[0].id = "floor-3-wifi"; s.interfaces[0].network = "floor-3-wifi"; s.cas[0].rules[0] = "floor-3-wifi"; }
    return undefined;
  } });
  edit(p, "office-wifi");
  save(p, "rule-dialog", "  floor-3-wifi ");
  assert.equal(message(p).text, "Renaming office-wifi to floor-3-wifi…");
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/office-wifi/rename", body: fixture("requests/rename.json") }], "trimmed");
  assert.equal(p.$("rule-dialog").open, false);
  assert.equal(p.text("message"), "office-wifi is floor-3-wifi now: nothing else changes, and no listener closes.");
  assert.ok(p.$("rule-floor-3-wifi") && !p.$("rule-office-wifi"));
  assert.equal(p.document.activeElement, p.page.store.controls.get("rule-edit|floor-3-wifi"));
  // Its own name again: closed, nothing sent.
  edit(p, "office-ethernet");
  save(p, "rule-dialog", " office-ethernet ");
  await p.quiet();
  assert.deepEqual([p.$("rule-dialog").open, p.posts().length], [false, 1]);
  await p.close();
});

test("its name checked as it's typed: capitals and spaces folded, why one can't be said beneath it; nothing sent", { skip: SKIP }, async () => {
  const p = await openPage();
  edit(p, "office-wifi");
  const input = p.$("rule-dialog").querySelector("input"), button = p.$("rule-body").querySelector("button[type=submit]");
  /** What's typed, as a browser says it. @param {string} given @param {boolean} [composing] */
  const type = (given, composing) => {
    input.value = given;
    const e = new p.window.Event("input", { bubbles: true });
    if (composing) Object.defineProperty(e, "isComposing", { value: true });
    input.dispatchEvent(e);
  };
  const problem = () => (p.$("rule-name-problem").hidden ? "" : p.text("rule-name-problem"));
  assert.equal(p.text("rule-name-hint"), RULE_NAME_HINT);

  type("Floor 3 WiFi");
  assert.deepEqual([input.value, problem(), button.disabled], ["floor-3-wifi", "", false]);
  // While an input method composes, nothing is folded until it's done.
  type("Desk", true);
  assert.equal(input.value, "Desk");
  input.dispatchEvent(new p.window.Event("compositionend", { bubbles: true }));
  assert.equal(input.value, "desk");
  assert.deepEqual([foldID("Office Wi-Fi"), foldID("a_b\tc"), foldID("  Desk "), foldID("Café"), foldID("x.y")],
    ["office-wi-fi", "a-b-c", "desk-", "café", "x.y"], "spaces before it dropped; anything else left for the check to explain");

  for (const [given, why] of [["-wifi", "“-wifi” can't be a rule's name: " + WORDS], ["floor.3", "“floor.3” can't be a rule's name: " + WORDS],
    ["a".repeat(33), "“" + "a".repeat(33) + "” can't be a rule's name: " + WORDS],
    ["office-ethernet", "There's a rule office-ethernet already: choose another name."]]) {
    type(given);
    assert.deepEqual([problem(), button.disabled, input.getAttribute("aria-invalid")], [why, true, "true"], given);
    save(p, "rule-dialog", given);
    await p.quiet();
  }
  type("");
  assert.deepEqual([problem(), button.disabled, input.getAttribute("aria-invalid")], ["", true, "false"], "empty: nothing to save, nothing said");
  type("office-wifi");
  assert.deepEqual([problem(), button.disabled], ["", false], "its own: Save just closes");
  assert.deepEqual(p.posts(), []);
  assert.ok(p.$("rule-dialog").open);
  await p.close();
});

test("the daemon's refusal, explained in the dialog, which stays: taken meanwhile (409), refused with its issues (422)", { skip: SKIP }, async () => {
  /** @type {any} */
  let reply;
  const p = await openPage({ answer: (req) => (req.method === "POST" ? reply : undefined) });
  edit(p, "office-wifi");
  reply = { status: 409, body: { error: "exists", message: "there's a network rule floor-3-wifi already" } };
  save(p, "rule-dialog", "floor-3-wifi");
  await p.quiet();
  assert.deepEqual(message(p), { text: "There's a network rule floor-3-wifi already.", error: true, hidden: false });
  reply = { status: 422, body: { error: "invalid", message: "that would make config.json invalid", issues: ["rules[floor-3-wifi].id: no"] } };
  save(p, "rule-dialog", "floor-3-wifi");
  await p.quiet();
  assert.equal(message(p).text, "That would make config.json invalid.rules[floor-3-wifi].id: no");
  assert.ok(p.$("rule-dialog").open && !p.$("rule-body").querySelector("button[type=submit]").disabled);
  await p.close();
});

test("Remove: asks first, says its CA stays; then one request, and the dialog closes", { skip: SKIP }, async () => {
  /** @type {string[]} */
  const asked = [];
  const p = await openPage();
  edit(p, "office-ethernet");
  p.window.confirm = (/** @type {string} */ q) => { asked.push(q); return asked.length > 1; };
  click(p.window, p.page.store.controls.get("rule-remove|office-ethernet"));
  await p.quiet();
  assert.deepEqual([asked, p.posts()], [["Stop trusting office-ethernet? Its listeners close at once. CA 1 stays, so trusting this network again "
    + "needs nothing on the devices."], []]);
  click(p.window, p.page.store.controls.get("rule-remove|office-ethernet"));
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/office-ethernet/remove", body: {} }]);
  assert.equal(p.$("rule-dialog").open, false);
  assert.equal(p.text("message"), fixture("actions/rule-removed.json").message);
  await p.close();
});

test("a rule that goes while its dialog is open closes it", { skip: SKIP }, async () => {
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s });
  edit(p, "office-ethernet");
  s = structuredClone(s);
  s.rules.pop();
  await p.load();
  assert.deepEqual([p.$("rule-dialog").open, p.$("page").inert], [false, false]);
  await p.close();
});

test("the id rule, as the daemon's: the schema's Identifier, its own id no change", () => {
  assert.equal(RULE_ID.source, readJSON("api/v1/schema.json").$defs.Identifier.pattern, "the schema's Identifier, which the daemon's matches");
  const s = fixture("state/desk.json");
  for (const ok of ["a", "9", "floor-3-wifi", "a-", "x".repeat(32)]) assert.equal(ruleIDProblem(ok, "office-wifi", s), "", ok);
  for (const bad of ["", "-a", "A", "a b", "a_b", "é", "x".repeat(33)]) assert.match(ruleIDProblem(bad, "office-wifi", s), /can't be a rule's name/, bad);
  assert.equal(ruleIDProblem("office-wifi", "office-wifi", s), "", "its own: no change, no problem");
  assert.match(ruleIDProblem("office-ethernet", "office-wifi", s), /^There's a rule office-ethernet already/);
  assert.match(ruleIDProblem("office-wifi", "", s), /^There's a rule office-wifi already/, "a new rule has no name of its own yet");
});
