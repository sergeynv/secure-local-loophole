// @ts-check
// Every action through one helper, in the DOM tier (docs/DESIGN.md 8): its control disabled while it runs (and any
// redraw of it), the waiting words, then the answer's message or the refusal's, with its issues; a rejected fetch, a
// timeout and a body that isn't JSON said as no answer; the control always enabled again, the waiting words never left
// up, the state loaded again either way. Every POST carries the CSRF token and JSON. Adding a device says "Confirm on
// the Mac" for as long as it takes. Adapted from smgw's web/test/asks.test.js: no Touch ID sheet on the page, no
// collisions; SLL's actions.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, settle, SKIP } from "./lib/dom-env.js";
import { CSRF, openPage } from "./lib/page.js";
import { rename, renameDialog } from "./lib/rename.js";
import { fixture } from "./fixtures.js";

/** @param {any} p */
const message = (p) => ({ text: p.text("message"), error: p.$("message").className.includes("err"), hidden: p.$("message").hidden,
  issues: [...p.$("message").querySelectorAll("li")].map((li) => li.textContent) });
/** The Remove button of a device's row. @param {any} p @param {string} id */
const removeButton = (p, id) => p.page.store.controls.get("device-remove|" + id);
const IPAD = "4f1c2a9be07d43a18c5e6b2d90a7f3c1";

test("Remove a device: one click, one request, no Touch ID and no confirm; its words; the control enabled again; every POST with the token and JSON", { skip: SKIP }, async () => {
  const p = await openPage();
  /** @type {string[]} */
  const asked = [];
  p.window.confirm = (/** @type {string} */ q) => { asked.push(q); return false; };
  const loads = p.urls().length;
  assert.equal(removeButton(p, IPAD).title, "Revoke My iPad now: it's refused at once, and its connections close");
  click(p.window, removeButton(p, IPAD));
  assert.equal(message(p).text, "Removing My iPad…");
  assert.ok(removeButton(p, IPAD).disabled, "disabled while it runs");
  await p.quiet();
  assert.deepEqual(asked, [], "revoking asks nothing: a confirm that says no would hold it back");
  assert.deepEqual(p.posts(), [{ path: "/api/v1/devices/" + IPAD + "/remove", body: {} }]);
  const post = p.requests.find((r) => r.method === "POST");
  assert.equal(post?.headers["x-sll-csrf"], CSRF);
  assert.equal(post?.headers["content-type"], "application/json");
  assert.deepEqual(message(p), { text: "My iPad is removed: it's refused from now on. Remove its profile on the device too: "
    + "Settings › General › VPN & Device Management.", error: false, hidden: false, issues: [] });
  assert.equal(removeButton(p, IPAD).disabled, false, "enabled again");
  assert.ok(p.urls().slice(loads).includes("/api/v1/state"), "the state loaded again");
  await p.close();
});

test("no answer that counts: a rejected fetch, a body that isn't JSON, a timeout; the control enabled again each time", { skip: SKIP }, async () => {
  /** @type {string} */
  let mode = "down";
  const p = await openPage({ answer: (req) => {
    if (req.method !== "POST") return undefined;
    if (mode === "down") throw new TypeError("Load failed");
    if (mode === "html") return { status: 200, raw: "<html><body>Hello</body></html>", headers: { "Content-Type": "text/html" } };
    if (mode === "hang") return new Promise(() => {});
    return undefined;
  } });
  p.window.confirm = () => true;
  click(p.window, removeButton(p, IPAD));
  await p.quiet();
  assert.deepEqual(message(p), { text: "Secure Localhost Loophole didn't answer (Load failed). Whether anything changed, the page shows once it loads again.",
    error: true, hidden: false, issues: [] });
  assert.equal(removeButton(p, IPAD).disabled, false);

  mode = "html";
  click(p.window, removeButton(p, IPAD));
  await p.quiet();
  assert.ok(message(p).text.startsWith("Secure Localhost Loophole didn't answer (the answer isn't JSON (HTTP 200))"), message(p).text);
  assert.ok(message(p).error);
  assert.equal(removeButton(p, IPAD).disabled, false);

  mode = "hang";
  click(p.window, removeButton(p, IPAD));
  await settle();
  assert.equal(message(p).text, "Removing My iPad…");
  assert.ok(removeButton(p, IPAD).disabled);
  assert.ok(p.timeouts.some((t) => t.live && t.ms === 160000), "a POST's deadline: the daemon's 150 s, and some");
  p.expire();
  await settle();
  assert.ok(message(p).text.startsWith("Secure Localhost Loophole didn't answer (no answer in time)"), message(p).text);
  assert.equal(removeButton(p, IPAD).disabled, false, "enabled again: nothing stays stuck");
  assert.ok(p.requests.filter((r) => r.method === "POST").at(-1)?.signal?.aborted, "the request aborted");
  p.requests.length = 0;
  await p.window.happyDOM.close();
});

test("refusals in words: 409, 422 with its issues, 503; the control enabled again", { skip: SKIP }, async () => {
  /** @type {any} */
  let reply = null;
  const p = await openPage({ state: fixture("state/troubles.json"), answer: (req) => (req.method === "POST" ? reply : undefined) });
  p.window.confirm = () => true;
  const ca3 = () => p.page.store.controls.get("ca-remove|3");
  /** @type {[any, string, string[]][]} */
  const cases = [
    [{ status: 409, body: fixture("errors/in-use.json") }, "CA 1 names the subnet of office-wifi, office-ethernet: remove those rules first.", []],
    [{ status: 422, body: fixture("errors/invalid.json") }, "That would make config.json invalid.", fixture("errors/invalid.json").issues],
    [{ status: 503, body: fixture("errors/not-ready.json") }, "Nothing is open: config.json can't be read.", []],
    [{ status: 403, body: fixture("errors/csrf.json") }, "The page's token is missing or wrong: reload the page.", []],
    [{ status: 500, body: { error: "internal", message: "" } }, "Refused (HTTP 500).", []],
  ];
  for (const [r, text, issues] of cases) {
    reply = r;
    click(p.window, ca3());
    assert.equal(message(p).text, "Removing CA 3…");
    await p.quiet();
    const m = message(p);
    assert.equal(m.text.slice(0, text.length), text);
    assert.deepEqual(m.issues, issues);
    assert.ok(m.error);
    assert.equal(ca3().disabled, false, "enabled again");
  }
  reply = undefined;
  click(p.window, ca3());
  await p.quiet();
  assert.equal(message(p).text, fixture("actions/ca-removed.json").message);
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/cas/3/remove", body: {} });
  await p.close();
});

test("a control redrawn while its action runs stays disabled until it ends", { skip: SKIP }, async () => {
  /** @type {((a: any) => void) | null} */
  let release = null;
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s, answer: (req) => (req.method === "POST" ? new Promise((done) => { release = done; }) : undefined) });
  p.window.confirm = () => true;
  const before = removeButton(p, IPAD);
  click(p.window, before);
  await settle();
  s = { ...s, generation: 43 };
  await p.load(1);
  const redrawn = removeButton(p, IPAD);
  assert.notEqual(redrawn, before, "redrawn by the poll");
  assert.ok(redrawn.disabled, "and still disabled");
  assert.equal(p.$("devices").querySelector("[data-key='device-rename|" + IPAD + "']").disabled, false, "its neighbour isn't");
  /** @type {any} */ (release)({ status: 200, body: s.devices[0] });
  await p.quiet();
  assert.equal(removeButton(p, IPAD).disabled, false);
  await p.close();
});

test("a service's switches: one request each; a refusal puts the box back", { skip: SKIP }, async () => {
  /** @type {any} */
  let reply;
  const p = await openPage({ answer: (req) => (req.method === "POST" ? reply : undefined) });
  /** @param {string} key */
  const box = (key) => p.page.store.controls.get(key);
  const notesOn = box("service-enabled|notes");
  notesOn.checked = false;
  notesOn.dispatchEvent(new p.window.Event("change", { bubbles: true }));
  assert.equal(message(p).text, "Switching off Notes…");
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/services/notes", body: { enabled: false } });
  assert.equal(message(p).text, "Notes is off: its listeners close.");
  assert.deepEqual(p.posts().at(-1)?.body, fixture("requests/change-service.json"));

  reply = { status: 422, body: { error: "invalid", message: "that would make config.json invalid", issues: ["services[build-logs]: no"] } };
  const ws = box("service-websocket|build-logs");
  ws.checked = false;
  ws.dispatchEvent(new p.window.Event("change", { bubbles: true }));
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/services/build-logs", body: { websocket: false } });
  assert.ok(message(p).error);
  assert.equal(box("service-websocket|build-logs").checked, true, "put back as it was");

  reply = undefined;
  await rename(p, box("service-rename|build-logs"), "  Build Logs ");
  assert.equal(p.posts().length, 2, "the same name: nothing sent");
  assert.ok(renameDialog(p).open && !renameDialog(p).save, "still open, Rename off");
  await rename(p, box("service-rename|build-logs"), " Logs ");
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/services/build-logs", body: { name: "Logs" } }, "trimmed");
  assert.equal(renameDialog(p).open, false, "closed once it went through");
  assert.equal(message(p).text, "Renamed to Logs.");
  p.window.confirm = () => true;
  click(p.window, box("service-remove|dashboard"));
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/services/dashboard/remove", body: {} });
  assert.equal(message(p).text, "Dashboard is removed: its listeners close.");
  await p.close();
});

test("rules, devices: remove and rename, each one request", { skip: SKIP }, async () => {
  const p = await openPage();
  p.window.confirm = () => true;
  click(p.window, p.page.store.controls.get("rule-remove|office-ethernet"));
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/networks/office-ethernet/remove", body: {} });
  assert.equal(message(p).text, fixture("actions/rule-removed.json").message);
  await rename(p, p.page.store.controls.get("device-rename|" + IPAD), "Kitchen iPad");
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/devices/" + IPAD + "/name", body: fixture("requests/name.json") });
  assert.equal(message(p).text, "Renamed to Kitchen iPad.");
  await p.close();
});

test("Add a device: Confirm on the Mac while its setup window asks for Touch ID; then where the setup is open; Cancel", { skip: SKIP }, async () => {
  /** @type {((a: any) => void) | null} */
  let release = null;
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s, answer: (req) => (req.url === "/api/v1/setup" ? new Promise((done) => { release = done; }) : undefined) });
  click(p.window, p.$("setup"));
  await settle();
  assert.equal(message(p).text,
    "Confirm on the Mac: Secure Localhost Loophole asks for Touch ID, then shows the QR code in its window there.");
  assert.ok(p.$("setup").disabled);
  assert.deepEqual(p.posts(), [{ path: "/api/v1/setup", body: {} }]);
  assert.deepEqual(p.posts()[0].body, fixture("requests/setup-default.json"));
  // Two minutes may pass: the poll goes on, and the words stay.
  await p.tick(3000, 1);
  await p.tick(3000, 1);
  assert.ok(message(p).text.startsWith("Confirm on the Mac"));
  assert.ok(p.$("setup").disabled, "still disabled through the redraws");
  s = fixture("state/setup-open.json");
  /** @type {any} */ (release)({ status: 200, body: fixture("setup/started.json") });
  await p.quiet();
  assert.ok(message(p).text.startsWith("A setup is open on 10.20.30.15 (Office Wi-Fi (en0 · Wi-Fi)) until "), message(p).text);
  assert.ok(message(p).text.endsWith(": scan the QR code in the window on the Mac with the device's camera."));
  assert.ok(p.$("setup").disabled, "the setup open now keeps it disabled");
  assert.equal(p.document.querySelectorAll("#page input:not([type=checkbox])").length, 0, "nothing on the page asks for a code");
  click(p.window, p.page.store.controls.get("setup-cancel"));
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/setup/cancel", body: {} });
  assert.equal(message(p).text, "The setup is cancelled: its window on the Mac closes.");
  await p.close();
});

test("Add a device refused: Touch ID cancelled on the Mac, said, the button back", { skip: SKIP }, async () => {
  const p = await openPage({ answer: (req) => (req.url === "/api/v1/setup" ? { status: 403, body: fixture("errors/not-confirmed.json") } : undefined) });
  click(p.window, p.$("setup"));
  await p.quiet();
  assert.deepEqual(message(p), { text: "Not confirmed: Touch ID was cancelled.", error: true, hidden: false, issues: [] });
  assert.equal(p.$("setup").disabled, false);
  await p.close();
});

test("the log: fetched when its fold opens, each time", { skip: SKIP }, async () => {
  const p = await openPage();
  assert.ok(!p.urls().some((u) => u.startsWith("/api/v1/log")), "nothing until it's opened");
  const fold = p.$("log-fold");
  fold.open = true;
  await p.quiet();
  assert.deepEqual(p.urls().filter((u) => u.startsWith("/api/v1/log")), ["/api/v1/log?n=200"]);
  assert.equal(p.$("log").textContent, fixture("log.json").lines.join("\n"));
  fold.open = false;
  await p.quiet();
  fold.open = true;
  await p.quiet();
  assert.equal(p.urls().filter((u) => u.startsWith("/api/v1/log")).length, 2);
  await p.close();
});
