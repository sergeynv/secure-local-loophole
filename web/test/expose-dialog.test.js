// @ts-check
// Expose in the DOM tier (docs/DESIGN.md 5, 8): an app on 127.0.0.1, from its line in the sockets pop-up, made a
// service with one request, POST /api/v1/services {name, port, websocket?}: the name from the process's, the port the
// app's own, the WebSocket switch, where it will answer and what holds the port there, what the daemon would refuse;
// a refusal said in the dialog, its control enabled again. sockets/desk.json offers one `add` line (vite on 5180); these
// tests add two more to a copy, one of them on a port another app holds on every address. Adapted from smgw's
// web/test/expose-dialog.test.js: no id, listen port, cells, options or staging.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, press, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture } from "./fixtures.js";
import { exposeCheck, exposeOffer, nameProblem, suggestName } from "../ui/model/expose.js";

/** sockets/desk.json, with apps on 127.0.0.1 no service forwards to: `vite` on 5174, and `devd` on 3000, which another
 * app also holds on every address. @param {(s: any) => void} [change] */
function socketsWithApps(change) {
  const s = fixture("sockets/desk.json");
  const lo = s.groups.find((/** @type {any} */ g) => g.key === "if:lo0").subgroups[0];
  const line = { address: "127.0.0.1", binding: "loopback", count: 1, family: "4", own: false, pinned: false, proto: "tcp",
    expose: { action: "add" } };
  lo.sockets.push({ ...line, port: 5174, pid: 3101, process: "vite" }, { ...line, port: 3000, pid: 3102, process: "devd" });
  lo.count += 2;
  if (change) change(s);
  return s;
}

/** Opens the pop-up and Expose on a port's line. @param {any} p @param {number} port */
async function openExpose(p, port) {
  click(p.window, p.$("add-service"));
  await p.quiet();
  const b = p.page.store.controls.get("expose|127.0.0.1|" + port);
  assert.ok(b, "an Expose button on 127.0.0.1:" + port);
  assert.equal(b.textContent, "Expose");
  click(p.window, b);
  await p.quiet();
  return b;
}

/** The dialog as it stands. @param {any} p */
function dialog(p) {
  const body = p.$("expose-body");
  return {
    open: p.$("expose-dialog").open, title: p.text("expose-title"), sub: p.text("expose-sub"),
    name: body.querySelector("input[name=name]").value, websocket: body.querySelector("input[name=websocket]").checked,
    targets: [...body.querySelectorAll(".expose-target")].map((li) => li.textContent.replace(/\s+/g, " ").trim()),
    refusals: [...body.querySelectorAll("p.no")].map((e) => e.textContent),
    warnings: [...body.querySelectorAll("p.warn")].map((e) => e.textContent),
    submit: [...body.querySelectorAll("button")].find((b) => b.textContent === "Expose"),
    message: p.text("expose-message"), messageHidden: p.$("expose-message").hidden,
  };
}

test("Expose: the name from the process, the port fixed, where it answers; one request, on at once", { skip: SKIP }, async () => {
  const p = await openPage({ sockets: socketsWithApps() });
  const button = await openExpose(p, 5174);
  const d = dialog(p);
  assert.ok(d.open);
  assert.ok(p.$("sockets-dialog").open, "over the pop-up, still open");
  assert.equal(d.title, "Expose 127.0.0.1:5174");
  assert.equal(d.sub, "vite · pid 3101");
  assert.equal(d.name, "vite");
  assert.equal(d.websocket, false, "WebSocket off by default");
  assert.deepEqual(d.targets, ["Office Wi-Fi (en0 · Wi-Fi) 10.20.30.15:5174 free", "office-ethernet (en8 · USB 10/100/1000 LAN) 10.20.40.15:5174 free"]);
  assert.deepEqual([d.refusals, d.warnings], [[], []]);
  assert.equal(p.document.activeElement, p.$("expose-body").querySelector("input[name=name]"), "the name takes the focus");
  const scansBefore = p.urls().filter((u) => u === "/api/v1/sockets").length;

  click(p.window, d.submit);
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/services", body: { name: "vite", port: 5174 } }], "exactly name and port: the id is the daemon's");
  assert.ok(!p.$("expose-dialog").open, "closed");
  assert.ok(p.$("sockets-dialog").open, "the pop-up stays");
  assert.equal(p.text("message"), "vite is on: it answers on port 5174 at every address on a trusted network.");
  assert.ok(p.urls().filter((u) => u === "/api/v1/sockets").length > scansBefore, "a fresh scan");
  assert.equal(p.document.activeElement, p.page.store.controls.get("expose|127.0.0.1|5174"), "focus back on its line's button");
  assert.notEqual(button, null);
  await p.close();
});

test("Expose with WebSocket, another name; the name checked first", { skip: SKIP }, async () => {
  const p = await openPage({ sockets: socketsWithApps() });
  await openExpose(p, 5174);
  const body = p.$("expose-body");
  const name = body.querySelector("input[name=name]");
  name.value = "   ";
  click(p.window, dialog(p).submit);
  await p.quiet();
  assert.equal(dialog(p).message, "Give it a name.");
  assert.deepEqual(p.posts(), [], "nothing sent");
  name.value = "  Dev Server ";
  body.querySelector("input[name=websocket]").checked = true;
  click(p.window, dialog(p).submit);
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/services", body: { name: "Dev Server", port: 5174, websocket: true } }]);
  await p.close();
});

test("what's in the way: held at an address, held everywhere, a port the daemon refuses", { skip: SKIP }, async () => {
  const sockets = socketsWithApps((s) => {
    s.exposure.targets[1].taken.push({ by: "python3 (pid 77)", port: 5174 });
    const lo = s.groups.find((/** @type {any} */ g) => g.key === "if:lo0").subgroups[0];
    lo.sockets.push({ ...lo.sockets.at(-1), port: 8443, pid: 3103, process: "proxy" });
  });
  const p = await openPage({ sockets });
  await openExpose(p, 5174);
  assert.deepEqual(dialog(p).targets, ["Office Wi-Fi (en0 · Wi-Fi) 10.20.30.15:5174 free",
    "office-ethernet (en8 · USB 10/100/1000 LAN) 10.20.40.15:5174 held: python3 (pid 77) listens there"]);
  assert.equal(dialog(p).submit.disabled, false, "held at one address: it still opens at the other");
  press(p.window, p.$("expose-dialog"), "Escape");
  await p.quiet();
  assert.ok(!p.$("expose-dialog").open && p.$("sockets-dialog").open, "Esc closes Expose alone");

  click(p.window, p.page.store.controls.get("expose|127.0.0.1|3000"));
  await p.quiet();
  assert.deepEqual(dialog(p).warnings, ["com.docker.backend listens on every address at port 3000: it's on the network already, "
    + "with no certificate asked, and the service would be held everywhere until that app stops."]);
  assert.equal(dialog(p).submit.disabled, false);
  click(p.window, p.$("expose-close"));

  click(p.window, p.page.store.controls.get("expose|127.0.0.1|8443"));
  await p.quiet();
  assert.deepEqual(dialog(p).refusals, ["Port 8443 can't be a service's: it must be 1024 to 65535, and not 9171 or 8443."]);
  assert.ok(dialog(p).submit.disabled, "nothing to send");
  await p.close();
});

test("a refusal is said in the dialog, with its issues, and Expose can be tried again", { skip: SKIP }, async () => {
  /** @type {any} */
  let answer = { status: 422, body: fixture("errors/invalid.json") };
  const p = await openPage({ sockets: socketsWithApps(), answer: (req) => (req.method === "POST" ? answer : undefined) });
  await openExpose(p, 5174);
  click(p.window, dialog(p).submit);
  await p.quiet();
  let d = dialog(p);
  assert.ok(d.open, "still open");
  assert.equal(d.message, "That would make config.json invalid.services[dashboard].port: 8443 is the home page's port: a service can't use 9171, 8443 or 47100 to 47400");
  assert.ok(p.$("expose-message").className.includes("err"));
  assert.equal(p.$("expose-message").querySelectorAll("li").length, 1, "the issue on its own line");
  assert.equal(d.submit.disabled, false, "enabled again");
  answer = { status: 503, body: fixture("errors/timeout.json") };
  click(p.window, d.submit);
  await p.quiet();
  d = dialog(p);
  assert.ok(d.message.startsWith("The daemon didn't answer within 150 s"), d.message);
  assert.equal(d.submit.disabled, false);
  await p.close();
});

test("the offers and the checks, as words", () => {
  const desk = fixture("state/desk.json");
  assert.equal(exposeOffer({ port: 1 }, desk), null, "nothing on a line with no offer");
  assert.deepEqual(exposeOffer({ address: "::1", port: 6006, expose: { action: "none", reason: "why" } }, desk),
    { kind: "none", note: "can't expose", title: "why" });
  const add = exposeOffer({ address: "127.0.0.1", port: 5174, expose: { action: "add" } }, desk);
  assert.equal(add && add.kind === "add" && add.disabled, false);
  const refused = exposeOffer({ address: "127.0.0.1", port: 5174, expose: { action: "add" } }, fixture("state/refused.json"));
  assert.equal(refused && refused.kind === "add" && refused.disabled, true, "nothing can change while it's refused");
  assert.equal(suggestName("vite", 5174, new Set(["vite"])), "vite 5174");
  assert.equal(suggestName("\u0007", 5174, new Set()), "Port 5174");
  assert.equal(nameProblem("x".repeat(65)), "A name is at most 64 characters.");
  const x = fixture("sockets/desk.json").exposure;
  assert.equal(exposeCheck(80, x).refusal, "Port 80 can't be a service's: it must be 1024 to 65535, and not 9171 or 8443.");
  assert.equal(exposeCheck(4280, x).refusal, "Port 4280 is taken by service notes (Notes).");
  assert.deepEqual(exposeCheck(4280, x).targets.map((t) => t.held), ["Secure Localhost Loophole: Notes", "Secure Localhost Loophole: Notes"]);
});
