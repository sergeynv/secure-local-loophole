// @ts-check
// The Rename dialog, in the DOM tier (docs/DESIGN.md 8): a device's name, for this page only, opened by its pencil: the
// name in the field, selected; what a name may be beneath it; why the one typed can't be, as it's typed, Rename off until
// there's a new name that can be; then one request, the dialog closed and its answer on the page. A refusal shows in the
// dialog, which stays open, where it's seen; closed while the request is out, on the page instead. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { renameDialog, submitName, typeName } from "./lib/rename.js";
import { fixture } from "./fixtures.js";

const IPAD = fixture("state/desk.json").devices[0].id;
/** The iPad's pencil. @param {any} p */
const pencil = (p) => p.page.store.controls.get("device-rename|" + IPAD);
/** @param {any} p */
const message = (p) => ({ text: p.text("message"), error: p.$("message").className.includes("err"), hidden: p.$("message").hidden });

test("the name in the field, selected; a new one is one request; closed, its answer said on the page", { skip: SKIP }, async () => {
  const p = await openPage();
  assert.deepEqual([pencil(p).getAttribute("aria-label"), pencil(p).textContent, pencil(p).className], ["Rename My iPad", "", "icon rename"]);
  click(p.window, pencil(p));
  assert.deepEqual(renameDialog(p), { open: true, title: "Rename My iPad", sub: "", label: "Name", value: "My iPad",
    hint: "On this page only: the device keeps its own name. At most 64 characters.", problem: "", save: false, message: "", error: false });
  const input = p.$("rename-input");
  assert.equal(p.document.activeElement, input, "the field has the focus");
  assert.deepEqual([input.selectionStart, input.selectionEnd], [0, "My iPad".length], "the name selected, to type over");
  assert.ok(p.$("page").inert, "the page behind it inert");
  typeName(p, "  Kitchen iPad ");
  submitName(p);
  assert.equal(renameDialog(p).message, "Renaming My iPad…", "the waiting words in the dialog");
  assert.ok(pencil(p).disabled && p.$("rename-save").disabled, "the pencil and Rename disabled while it runs");
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/devices/" + IPAD + "/name", body: fixture("requests/name.json") }], "trimmed");
  assert.deepEqual([renameDialog(p).open, p.$("page").inert], [false, false]);
  assert.deepEqual(message(p), { text: "Renamed to Kitchen iPad.", error: false, hidden: false });
  assert.equal(pencil(p).disabled, false);
  await p.close();
});

test("checked as it's typed; empty or its own name: nothing to do, nothing sent; Cancel gives focus back to the pencil", { skip: SKIP }, async () => {
  const p = await openPage();
  click(p.window, pencil(p));
  for (const [given, why] of [["x".repeat(65), "A name is at most 64 characters: this one has 65."], ["a\u0007b", "A name can't hold a control character."],
    ["", ""], ["   ", ""], [" My iPad ", ""]]) {
    typeName(p, given);
    assert.deepEqual([renameDialog(p).problem, renameDialog(p).save, p.$("rename-input").getAttribute("aria-invalid")],
      [why, false, why ? "true" : "false"], JSON.stringify(given));
    submitName(p);
    await p.quiet();
  }
  typeName(p, "👩‍👩‍👧".repeat(64));
  assert.deepEqual([renameDialog(p).problem, renameDialog(p).save], ["", true], "64 characters as people count them");
  assert.deepEqual(p.posts(), []);
  click(p.window, p.$("rename-cancel"));
  assert.equal(renameDialog(p).open, false);
  assert.equal(p.document.activeElement, pencil(p));
  await p.close();
});

test("a refusal shows in the dialog, which stays open, with its issues; closed while it's out, on the page", { skip: SKIP }, async () => {
  /** @type {any} */
  let reply = { status: 404, body: { error: "no-device", message: "there's no such device" } };
  const p = await openPage({ answer: (req) => (req.method === "POST" ? reply : undefined) });
  click(p.window, pencil(p));
  typeName(p, "Kitchen iPad");
  submitName(p);
  await p.quiet();
  const d = renameDialog(p);
  assert.deepEqual([d.open, d.message, d.error, d.save], [true, "There's no such device.", true, true]);
  assert.equal(p.$("message").hidden, true, "nothing said out of sight, at the top of the page");
  reply = { status: 422, body: { error: "invalid", message: "that can't be saved", issues: ["name: no"] } };
  submitName(p);
  await p.quiet();
  assert.deepEqual([...p.$("rename-message").querySelectorAll("li")].map((li) => li.textContent), ["name: no"]);
  submitName(p);
  click(p.window, p.$("rename-cancel"));
  await p.quiet();
  assert.deepEqual([message(p).error, message(p).hidden, message(p).text.startsWith("That can't be saved")], [true, false, true]);
  await p.close();
});
