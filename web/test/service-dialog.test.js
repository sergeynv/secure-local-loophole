// @ts-check
// Edit a service, in the DOM tier (docs/DESIGN.md 5, 8): what its row leaves out. Its name, saved with Save or Enter, one
// request, or nothing for the same name; its WebSocket switch, at once; the app on its port, whole; its id; Remove, after
// a confirm. What's said while it's open is said inside it; what ends it, on the page. A poll updates it without touching
// the name being typed, and it closes if its service goes. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { flip, save, text } from "./lib/cards.js";
import { click, press, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture } from "./fixtures.js";

/** Its rows of facts. @param {any} p */
const facts = (p) => { const c = [...p.$("service-facts").children].map(text), out = /** @type {Record<string, any>} */ ({});
  for (let i = 0; i < c.length; i += 2) out[/** @type {string} */ (c[i])] = c[i + 1]; return out; };
/** @param {any} p @param {string} id */
const edit = (p, id) => click(p.window, p.page.store.controls.get("service-edit|" + id));

test("what it holds: the name, WebSockets, the whole command, its pid, where it listens; focus in the name", { skip: SKIP }, async () => {
  const p = await openPage();
  edit(p, "dashboard");
  assert.ok(p.$("service-dialog").open && p.$("page").inert);
  assert.equal(p.text("service-title"), "Edit Dashboard");
  const input = p.$("service-dialog").querySelector("input[name=name]");
  assert.deepEqual([input.value, input.maxLength > 0, p.document.activeElement === input], ["Dashboard", true, true]);
  const ws = p.page.store.controls.get("service-websocket|dashboard");
  assert.deepEqual([ws.getAttribute("role"), ws.getAttribute("aria-label"), ws.checked], ["switch", "WebSockets: Dashboard", false]);
  assert.deepEqual(facts(p), { Port: ":5173 on this Mac, and the same on SLL", Program: "my-dev-server-1.17.1.darwin-arm64", "Process ID": "12588",
    Listening: "On 127.0.0.1:5173", Read: facts(p).Read, ID: "dashboard" });
  press(p.window, p.$("service-dialog"), "Escape");
  assert.equal(p.$("service-dialog").open, false);
  assert.equal(p.document.activeElement, p.page.store.controls.get("service-edit|dashboard"), "focus back on its Edit");

  edit(p, "build-logs");
  assert.equal(p.page.store.controls.get("service-websocket|build-logs").checked, true);
  assert.equal(facts(p).Program, "Nothing listens on localhost:4290");
  assert.ok(!("Process ID" in facts(p)));
  await p.close();
});

test("Save: one request, said on the page, focus back; the same name: closed, nothing sent; a name that can't be: said inside", { skip: SKIP }, async () => {
  const p = await openPage();
  edit(p, "build-logs");
  save(p, "service-dialog", "  Logs ");
  assert.equal(p.text("service-message"), "Renaming Build Logs…");
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/services/build-logs", body: { name: "Logs" } }]);
  assert.equal(p.$("service-dialog").open, false);
  assert.equal(p.text("message"), "Renamed to Logs.");
  assert.equal(p.document.activeElement, p.page.store.controls.get("service-edit|build-logs"));
  edit(p, "notes");
  save(p, "service-dialog", " Notes ");
  await p.quiet();
  assert.equal(p.$("service-dialog").open, false);
  edit(p, "notes");
  save(p, "service-dialog", "  ");
  await p.quiet();
  assert.ok(p.$("service-dialog").open && p.$("service-message").className.includes("err") && p.text("service-message"));
  assert.equal(p.posts().length, 1);
  await p.close();
});

test("WebSockets: one request at once, said inside; a refusal, with its issues, puts the switch back", { skip: SKIP }, async () => {
  /** @type {any} */
  let reply;
  const p = await openPage({ answer: (req) => (req.method === "POST" ? reply : undefined) });
  edit(p, "notes");
  flip(p, "service-websocket|notes");
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/services/notes", body: { websocket: true } }]);
  assert.equal(p.text("service-message"), "Notes accepts WebSocket upgrades now, from its own pages only.");
  assert.ok(p.$("message").hidden, "not on the page behind it");
  reply = { status: 422, body: { error: "invalid", message: "that would make config.json invalid", issues: ["services[notes]: no"] } };
  flip(p, "service-websocket|notes");
  const asked = p.page.store.controls.get("service-websocket|notes").checked;
  await p.quiet();
  assert.equal(p.text("service-message"), "That would make config.json invalid.services[notes]: no");
  assert.equal(p.posts().at(-1)?.body.websocket, asked);
  assert.equal(p.page.store.controls.get("service-websocket|notes").checked, fixture("state/desk.json").services[0].websocket, "as the daemon has it");
  assert.ok(p.$("service-dialog").open);
  await p.close();
});

test("Remove: asks first; then one request, and it closes; refused, it stays and says why", { skip: SKIP }, async () => {
  /** @type {any} */
  let reply;
  /** @type {string[]} */
  const asked = [];
  const p = await openPage({ answer: (req) => (req.method === "POST" ? reply : undefined) });
  edit(p, "dashboard");
  const remove = p.page.store.controls.get("service-remove|dashboard");
  p.window.confirm = (/** @type {string} */ q) => { asked.push(q); return false; };
  click(p.window, remove);
  await p.quiet();
  assert.deepEqual(asked, ["Remove Dashboard? Its listeners close at once. The app on 127.0.0.1:5173 keeps running."]);
  assert.deepEqual(p.posts(), []);
  p.window.confirm = () => true;
  reply = { status: 503, body: fixture("errors/not-ready.json") };
  click(p.window, remove);
  await p.quiet();
  assert.ok(p.$("service-dialog").open && !remove.disabled);
  assert.equal(p.text("service-message"), "Nothing is open: config.json can't be read.");
  reply = undefined;
  click(p.window, remove);
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/services/dashboard/remove", body: {} });
  assert.equal(p.$("service-dialog").open, false);
  assert.equal(p.text("message"), "Dashboard is removed: its listeners close.");
  await p.close();
});

test("while it's open: a poll updates its switch and leaves the name being typed; it closes when its service goes", { skip: SKIP }, async () => {
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s });
  edit(p, "notes");
  const input = p.$("service-dialog").querySelector("input[name=name]");
  input.value = "Half a na";
  s = structuredClone(s);
  s.services[0].websocket = true;
  await p.load();
  assert.equal(p.page.store.controls.get("service-websocket|notes").checked, true);
  assert.deepEqual([p.$("service-dialog").querySelector("input[name=name]") === input, input.value], [true, "Half a na"]);
  s = structuredClone(s);
  s.services.shift();
  await p.load();
  assert.deepEqual([p.$("service-dialog").open, p.$("page").inert], [false, false]);
  await p.close();
});

test("every Edit is off until the daemon is ready", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.health = { state: "starting" };
  const p = await openPage({ state: s });
  const edits = [...p.document.querySelectorAll("#page button")].filter((b) => b.textContent === "Edit");
  assert.ok(edits.length === 6 && edits.every((b) => b.disabled), "the services' and the rules'");
  assert.ok([...p.document.querySelectorAll("#page input")].every((b) => b.disabled), "and every switch");
  await p.close();
});
