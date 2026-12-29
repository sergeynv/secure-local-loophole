// @ts-check
// Renaming a trust rule, in the DOM tier (docs/DESIGN.md 4, 8): a Rename button on each rule's row, beside Remove, as
// the services and the devices have (the rules' and the services' square icon buttons, "Rename <id>" to a screen reader;
// test/icon-buttons.test.js has the rest); a prompt that suggests the rule's id; the new id checked on the page first (an
// id: lowercase letters, digits and -, at most 32, starting with a letter or a digit; not another rule's), so nothing
// is sent for one that can't be; then one request, POST /api/v1/networks/<id>/rename {id}, its answer's message, or
// the daemon's refusal explained in the message line. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture, readJSON } from "./fixtures.js";
import { RULE_ID, ruleIDProblem } from "../ui/model/networks.js";

/** @param {any} p */
const message = (p) => ({ text: p.text("message"), error: p.$("message").className.includes("err"), hidden: p.$("message").hidden,
  issues: [...p.$("message").querySelectorAll("li")].map((li) => li.textContent) });

/** A rule's Rename button. @param {any} p @param {string} id */
const renameOf = (p, id) => p.page.store.controls.get("rule-rename|" + id);

test("each rule's row: Rename beside Remove, as the services and devices have; off until the daemon is ready", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/troubles.json") });
  const rows = [...p.$("rules").querySelectorAll("tbody tr")];
  assert.deepEqual(rows.map((r) => [...r.lastElementChild.querySelectorAll("button")].map((b) => b.getAttribute("aria-label") + "|" + b.className)),
    rows.map((r) => ["Rename " + r.dataset.rule + "|icon rename", "Remove " + r.dataset.rule + "|icon remove"]), "Rename, then Remove");
  assert.deepEqual(rows.map((r) => r.lastElementChild.className), rows.map(() => "actions"));
  assert.equal(renameOf(p, "office-wifi").title, "Rename");
  assert.equal(renameOf(p, "office-wifi").getAttribute("data-key"), "rule-rename|office-wifi");
  assert.ok(rows.every((r) => !r.querySelector("button").disabled));
  // The services' and the devices' rows have theirs in the same place: the services' the same icon buttons, the
  // devices' words as before.
  const named = [...p.$("services").querySelectorAll("tbody td.actions")].filter((td) => td.children.length);
  assert.ok(named.length > 0 && named.every((td) => [...td.querySelectorAll("button")].map((b) => b.className).join(" ") === "icon rename icon remove"));
  const devices = [...p.$("devices").querySelectorAll("tbody td.actions")];
  assert.ok(devices.length > 0 && devices.every((td) => [...td.querySelectorAll("button")].map((b) => b.textContent).join(" ") === "Rename Remove"));
  await p.close();

  const starting = fixture("state/desk.json");
  starting.health = { state: "starting" };
  const q = await openPage({ state: starting });
  assert.ok(renameOf(q, "office-wifi").disabled, "nothing can change until it's ready");
  await q.close();
});

test("the prompt suggests the rule's id; a new valid one is one request, its answer said; the state loaded again", { skip: SKIP }, async () => {
  const p = await openPage();
  /** @type {[string, string][]} */
  const asked = [];
  p.window.prompt = (/** @type {string} */ q, /** @type {string} */ value) => { asked.push([q, value]); return "  floor-3-wifi "; };
  const loads = p.urls().length;
  click(p.window, renameOf(p, "office-wifi"));
  assert.deepEqual(asked, [["A new id for the rule office-wifi (lowercase letters, digits and -, at most 32):", "office-wifi"]]);
  assert.equal(message(p).text, "Renaming office-wifi to floor-3-wifi…");
  assert.ok(renameOf(p, "office-wifi").disabled, "disabled while it runs");
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/office-wifi/rename", body: { id: "floor-3-wifi" } }], "trimmed");
  assert.deepEqual(p.posts()[0].body, fixture("requests/rename.json"));
  assert.deepEqual(message(p), { text: fixture("actions/rule-renamed.json").message, error: false, hidden: false, issues: [] });
  assert.equal(renameOf(p, "office-wifi").disabled, false);
  assert.ok(p.urls().slice(loads).includes("/api/v1/state"), "the state loaded again");
  await p.close();
});

test("checked on the page first: an id that can't be one, another rule's; nothing sent, the message says why", { skip: SKIP }, async () => {
  const p = await openPage();
  const cases = [
    ["Floor 3", "“Floor 3” can't be a rule's id: use lowercase letters, digits and -, at most 32, starting with a letter or a digit."],
    ["Office-WiFi", "“Office-WiFi” can't be a rule's id: use lowercase letters, digits and -, at most 32, starting with a letter or a digit."],
    ["-wifi", "“-wifi” can't be a rule's id: use lowercase letters, digits and -, at most 32, starting with a letter or a digit."],
    ["floor_3", "“floor_3” can't be a rule's id: use lowercase letters, digits and -, at most 32, starting with a letter or a digit."],
    ["a".repeat(33), "“" + "a".repeat(33) + "” can't be a rule's id: use lowercase letters, digits and -, at most 32, starting with a letter "
      + "or a digit."],
    ["office-ethernet", "There's a rule office-ethernet already: choose another id."],
  ];
  for (const [given, why] of cases) {
    p.window.prompt = () => given;
    click(p.window, renameOf(p, "office-wifi"));
    await p.quiet();
    assert.deepEqual(message(p), { text: why, error: true, hidden: false, issues: [] }, given);
  }
  // Cancelled, left empty, or its own id: nothing to do, nothing said.
  p.page.say();
  for (const given of [null, "", "   ", "office-wifi", " office-wifi "]) {
    p.window.prompt = () => given;
    click(p.window, renameOf(p, "office-wifi"));
    await p.quiet();
    assert.equal(p.$("message").hidden, true, String(given));
  }
  assert.deepEqual(p.posts(), [], "nothing sent");
  await p.close();
});

test("the daemon's refusal, explained: taken meanwhile (409), refused (422) with its issues, a rule that's gone (404)", { skip: SKIP }, async () => {
  /** @type {any} */
  let reply;
  const p = await openPage({ answer: (req) => (req.method === "POST" ? reply : undefined) });
  p.window.prompt = () => "floor-3-wifi";
  reply = { status: 409, body: { error: "exists", message: "there's a network rule floor-3-wifi already" } };
  click(p.window, renameOf(p, "office-wifi"));
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/networks/office-wifi/rename", body: { id: "floor-3-wifi" } });
  assert.deepEqual(message(p), { text: "There's a network rule floor-3-wifi already.", error: true, hidden: false, issues: [] });
  assert.equal(renameOf(p, "office-wifi").disabled, false, "enabled again");

  reply = { status: 422, body: { error: "invalid", message: "that would make config.json invalid", issues: ["rules[floor-3-wifi].id: no"] } };
  click(p.window, renameOf(p, "office-wifi"));
  await p.quiet();
  assert.deepEqual(message(p), { text: "That would make config.json invalid.rules[floor-3-wifi].id: no", error: true, hidden: false,
    issues: ["rules[floor-3-wifi].id: no"] }, "its words, then its issues, a line each");

  reply = { status: 404, body: { error: "no-rule", message: "there's no network rule office-wifi" } };
  click(p.window, renameOf(p, "office-wifi"));
  await p.quiet();
  assert.deepEqual(message(p).text, "There's no network rule office-wifi.");
  assert.equal(p.posts().length, 3);
  await p.close();
});

test("the id rule, as the daemon's: the schema's Identifier, its own id no change", () => {
  assert.equal(RULE_ID.source, readJSON("api/v1/schema.json").$defs.Identifier.pattern, "the schema's Identifier, which the daemon's matches");
  const s = fixture("state/desk.json");
  for (const ok of ["a", "9", "floor-3-wifi", "a-", "x".repeat(32)]) assert.equal(ruleIDProblem(ok, "office-wifi", s), "", ok);
  for (const bad of ["", "-a", "A", "a b", "a_b", "é", "x".repeat(33)]) assert.match(ruleIDProblem(bad, "office-wifi", s), /can't be a rule's id/, bad);
  assert.equal(ruleIDProblem("office-wifi", "office-wifi", s), "", "its own: no change, no problem");
  assert.match(ruleIDProblem("office-ethernet", "office-wifi", s), /^There's a rule office-ethernet already/);
});
