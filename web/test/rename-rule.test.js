// @ts-check
// Renaming a trust rule, in the DOM tier (docs/DESIGN.md 4, 8): a Rename button on each rule's row, beside Remove, as
// the services and the devices have (square icon buttons, "Rename <id>" to a screen reader; test/icon-buttons.test.js
// has the rest); the Rename dialog, its field holding the rule's name (its id), selected; the name checked as it's
// typed, beneath the field (lowercase letters, digits and -, at most 32, starting with a letter or a digit; not another
// rule's), capitals and spaces folded to lowercase and - as they're typed, Rename off until there's a new name that can
// be, so nothing is sent for one that can't; then one request, POST /api/v1/networks/<id>/rename {id}, the dialog
// closed and its answer's message on the page; the daemon's refusal explained in the dialog, where it's seen, which
// stays open. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { renameDialog, submitName, typeName } from "./lib/rename.js";
import { fixture, readJSON } from "./fixtures.js";
import { foldID, RULE_ID, ruleIDProblem } from "../ui/model/networks.js";

/** @param {any} p */
const message = (p) => ({ text: p.text("message"), error: p.$("message").className.includes("err"), hidden: p.$("message").hidden,
  issues: [...p.$("message").querySelectorAll("li")].map((li) => li.textContent) });

/** A rule's Rename button. @param {any} p @param {string} id */
const renameOf = (p, id) => p.page.store.controls.get("rule-rename|" + id);

const WORDS = "use lowercase letters, digits and -, at most 32, starting with a letter or a digit.";

test("each rule's row: Rename beside Remove, as the services and devices have; off until the daemon is ready", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/troubles.json") });
  const rows = [...p.$("rules").querySelectorAll("tbody tr")];
  assert.deepEqual(rows.map((r) => [...r.lastElementChild.querySelectorAll("button")].map((b) => b.getAttribute("aria-label") + "|" + b.className)),
    rows.map((r) => ["Rename " + r.dataset.rule + "|icon rename", "Remove " + r.dataset.rule + "|icon remove"]), "Rename, then Remove");
  assert.deepEqual(rows.map((r) => r.lastElementChild.className), rows.map(() => "actions"));
  assert.equal(renameOf(p, "office-wifi").title, "Rename");
  assert.equal(renameOf(p, "office-wifi").getAttribute("data-key"), "rule-rename|office-wifi");
  assert.ok(rows.every((r) => !r.querySelector("button").disabled));
  // The services' and the devices' rows have theirs in the same place: the same icon buttons.
  for (const table of ["services", "devices"]) {
    const named = [...p.$(table).querySelectorAll("tbody td.actions")].filter((td) => td.children.length);
    assert.ok(named.length > 0 && named.every((td) => [...td.querySelectorAll("button")].map((b) => b.className).join(" ") === "icon rename icon remove"), table);
  }
  await p.close();

  const starting = fixture("state/desk.json");
  starting.health = { state: "starting" };
  const q = await openPage({ state: starting });
  assert.ok(renameOf(q, "office-wifi").disabled, "nothing can change until it's ready");
  await q.close();
});

test("the Rename dialog: the rule's name in the field, selected; a new valid one is one request; closed, its answer said", { skip: SKIP }, async () => {
  const p = await openPage();
  const loads = p.urls().length;
  click(p.window, renameOf(p, "office-wifi"));
  assert.deepEqual(renameDialog(p), {
    open: true, title: "Rename the rule office-wifi",
    sub: "The page, the log and loophole status name the rule by this. Nothing else changes, and no listener closes.",
    label: "Name", value: "office-wifi",
    hint: "Lowercase letters, digits and -, at most 32, starting with a letter or a digit. Capitals and spaces become lowercase and - as you type.",
    problem: "", save: false, message: "", error: false,
  });
  const input = p.$("rename-input");
  assert.equal(p.document.activeElement, input, "the field has the focus");
  assert.deepEqual([input.selectionStart, input.selectionEnd], [0, "office-wifi".length], "its name selected, to type over");
  assert.ok(p.$("page").inert, "the page behind it inert");
  typeName(p, "floor-3-wifi");
  assert.equal(renameDialog(p).save, true);
  submitName(p);
  assert.equal(renameDialog(p).message, "Renaming office-wifi to floor-3-wifi…", "the waiting words in the dialog");
  assert.ok(renameOf(p, "office-wifi").disabled && p.$("rename-save").disabled, "the pencil and Rename disabled while it runs");
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/office-wifi/rename", body: { id: "floor-3-wifi" } }]);
  assert.deepEqual(p.posts()[0].body, fixture("requests/rename.json"));
  assert.equal(renameDialog(p).open, false, "closed");
  assert.equal(p.$("page").inert, false);
  assert.deepEqual(message(p), { text: fixture("actions/rule-renamed.json").message, error: false, hidden: false, issues: [] });
  assert.equal(renameOf(p, "office-wifi").disabled, false);
  assert.ok(p.urls().slice(loads).includes("/api/v1/state"), "the state loaded again");
  await p.close();
});

test("capitals and spaces folded as they're typed; the caret kept", { skip: SKIP }, async () => {
  const p = await openPage();
  click(p.window, renameOf(p, "office-wifi"));
  const input = p.$("rename-input");
  input.value = "Floor 3 WiFi";
  input.setSelectionRange(5, 5);
  input.dispatchEvent(new p.window.Event("input", { bubbles: true }));
  assert.equal(input.value, "floor-3-wifi");
  assert.deepEqual([input.selectionStart, input.selectionEnd], [5, 5], "the caret where it was");
  assert.deepEqual([renameDialog(p).problem, renameDialog(p).save], ["", true]);
  // While an input method composes, nothing is folded until it's done.
  input.value = "Desk";
  const composing = new p.window.Event("input", { bubbles: true });
  Object.defineProperty(composing, "isComposing", { value: true });
  input.dispatchEvent(composing);
  assert.equal(input.value, "Desk");
  input.dispatchEvent(new p.window.Event("compositionend", { bubbles: true }));
  assert.equal(input.value, "desk");
  assert.deepEqual([foldID("Office Wi-Fi"), foldID("a_b\tc"), foldID("  Desk "), foldID("Café"), foldID("x.y")],
    ["office-wi-fi", "a-b-c", "desk-", "café", "x.y"], "spaces before it dropped; anything else left for the check to explain");
  await p.close();
});

test("checked as it's typed: a name that can't be one, another rule's; Rename off, nothing sent, the field says why", { skip: SKIP }, async () => {
  const p = await openPage();
  click(p.window, renameOf(p, "office-wifi"));
  const cases = [
    ["-wifi", "“-wifi” can't be a rule's name: " + WORDS],
    ["floor.3", "“floor.3” can't be a rule's name: " + WORDS],
    ["café", "“café” can't be a rule's name: " + WORDS],
    ["a".repeat(33), "“" + "a".repeat(33) + "” can't be a rule's name: " + WORDS],
    ["office-ethernet", "There's a rule office-ethernet already: choose another name."],
  ];
  for (const [given, why] of cases) {
    typeName(p, given);
    const d = renameDialog(p);
    assert.deepEqual([d.problem, d.save], [why, false], given);
    assert.equal(p.$("rename-input").getAttribute("aria-invalid"), "true");
    submitName(p);
    await p.quiet();
  }
  // Left empty, or its own name: nothing to do, nothing said.
  for (const given of ["", "   ", "office-wifi", " Office-WiFi"]) {
    typeName(p, given);
    assert.deepEqual([renameDialog(p).problem, renameDialog(p).save], ["", false], JSON.stringify(given));
    assert.equal(p.$("rename-input").getAttribute("aria-invalid"), "false");
    submitName(p);
    await p.quiet();
  }
  assert.deepEqual(p.posts(), [], "nothing sent");
  assert.ok(renameDialog(p).open, "still open");
  click(p.window, p.$("rename-close"));
  assert.equal(renameDialog(p).open, false);
  assert.equal(p.document.activeElement, renameOf(p, "office-wifi"), "focus back on the pencil");
  await p.close();
});

test("the daemon's refusal, explained in the dialog, which stays open: taken meanwhile (409), refused (422), gone (404)", { skip: SKIP }, async () => {
  /** @type {any} */
  let reply;
  const p = await openPage({ answer: (req) => (req.method === "POST" ? reply : undefined) });
  click(p.window, renameOf(p, "office-wifi"));
  typeName(p, "floor-3-wifi");
  reply = { status: 409, body: { error: "exists", message: "there's a network rule floor-3-wifi already" } };
  submitName(p);
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/networks/office-wifi/rename", body: { id: "floor-3-wifi" } });
  let d = renameDialog(p);
  assert.deepEqual([d.open, d.message, d.error, d.save], [true, "There's a network rule floor-3-wifi already.", true, true]);
  assert.equal(renameOf(p, "office-wifi").disabled, false, "enabled again");

  reply = { status: 422, body: { error: "invalid", message: "that would make config.json invalid", issues: ["rules[floor-3-wifi].id: no"] } };
  submitName(p);
  await p.quiet();
  d = renameDialog(p);
  assert.deepEqual([d.message, d.error], ["That would make config.json invalid.rules[floor-3-wifi].id: no", true], "its words, then its issues");
  assert.deepEqual([...p.$("rename-message").querySelectorAll("li")].map((li) => li.textContent), ["rules[floor-3-wifi].id: no"]);

  reply = { status: 404, body: { error: "no-rule", message: "there's no network rule office-wifi" } };
  submitName(p);
  await p.quiet();
  assert.equal(renameDialog(p).message, "There's no network rule office-wifi.");
  assert.equal(p.posts().length, 3);
  assert.equal(p.$("message").hidden, true, "nothing said out of sight, at the top of the page");

  // Closed while it's out: what came of it is said on the page instead.
  reply = { status: 409, body: { error: "exists", message: "there's a network rule floor-3-wifi already" } };
  submitName(p);
  click(p.window, p.$("rename-cancel"));
  await p.quiet();
  assert.deepEqual(message(p), { text: "There's a network rule floor-3-wifi already.", error: true, hidden: false, issues: [] });
  await p.close();
});

test("the name rule, as the daemon's id rule: the schema's Identifier, its own no change", () => {
  assert.equal(RULE_ID.source, readJSON("api/v1/schema.json").$defs.Identifier.pattern, "the schema's Identifier, which the daemon's matches");
  const s = fixture("state/desk.json");
  for (const ok of ["a", "9", "floor-3-wifi", "a-", "x".repeat(32)]) assert.equal(ruleIDProblem(ok, "office-wifi", s), "", ok);
  for (const bad of ["", "-a", "A", "a b", "a_b", "é", "x".repeat(33)]) assert.match(ruleIDProblem(bad, "office-wifi", s), /can't be a rule's name/, bad);
  assert.equal(ruleIDProblem("office-wifi", "office-wifi", s), "", "its own: no change, no problem");
  assert.match(ruleIDProblem("office-ethernet", "office-wifi", s), /^There's a rule office-ethernet already/);
  assert.match(ruleIDProblem("office-wifi", "", s), /^There's a rule office-wifi already/, "a new rule has no name of its own yet");
});
