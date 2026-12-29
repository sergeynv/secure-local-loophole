// @ts-check
// The sockets pop-up in the DOM tier (docs/DESIGN.md 5, 8): it scans only while it's open (nothing of its own before,
// beside the Services' Process column's one scan at load; one scan as it opens, one more every 3 s while it stays open,
// none once it closes, no timer left, the scan in flight aborted and a late answer dropped); its tree is grouped by interface and address as the scan has it, folds kept by key across
// scans and reopenings; each loopback line offers Expose, the service already there, or why not; a failed scan is said
// inside it. Over fixtures/v1/sockets/desk.json. Adapted from smgw's web/test/sockets-tree.test.js, whose tree was on
// the page.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, press, settle, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture } from "./fixtures.js";
import { bsdOrder, reachText, shortAddress, socketKeys, treeOrder } from "../ui/model/sockets-tree.js";

/** How many scans the page asked for. @param {any} p */
const scans = (p) => p.urls().filter((/** @type {string} */ u) => u === "/api/v1/sockets").length;
/** A node's <li>. @param {any} p @param {string} key */
const item = (p, key) => [...p.document.querySelectorAll("#sockets-tree [data-row]")].find((e) => e.getAttribute("data-row") === key);
/** A click on a node's line, as a mouse makes it. @param {any} p @param {string} key */
const clickLine = (p, key) => click(p.window, item(p, key).children[0], { detail: 1 });
/** The first level's keys, and each node's open state. @param {any} p */
const top = (p) => [...p.$("sockets-tree").children].map((li) => li.getAttribute("data-row") + " " + (li.getAttribute("aria-expanded") || "-"));

test("the pop-up scans only while it's open", { skip: SKIP }, async () => {
  const p = await openPage();
  assert.equal(scans(p), 1, "none of its own before it opens: the one at load is the Process column's");
  await p.tick(3000);
  await p.tick(3000);
  assert.equal(scans(p), 1, "the state's poll scans nothing");
  assert.deepEqual(p.live(), [3000], "one timer: the state's");

  click(p.window, p.$("add-service"));
  await p.quiet();
  assert.ok(p.$("sockets-dialog").open, "open");
  assert.ok(p.$("page").inert, "the page behind it inert");
  assert.equal(scans(p), 2, "one scan as it opens");
  assert.deepEqual(p.live(), [3000, 3000], "the state's poll, and the scan's");

  await p.tick(3000);
  assert.equal(scans(p), 3, "one more after 3 s");
  await p.tick(3000);
  assert.equal(scans(p), 4, "and another");

  click(p.window, p.$("sockets-close"));
  await p.quiet();
  assert.ok(!p.$("sockets-dialog").open, "closed");
  assert.ok(!p.$("page").inert);
  assert.equal(p.document.activeElement, p.$("add-service"), "focus back on Add a service");
  assert.deepEqual(p.live(), [3000], "its timer stopped");
  await p.tick(3000);
  await p.tick(3000);
  assert.equal(scans(p), 4, "no scan once it's closed");

  // Esc closes it too, and stops it the same way.
  click(p.window, p.$("add-service"));
  await p.quiet();
  assert.equal(scans(p), 5);
  press(p.window, p.$("sockets-dialog"), "Escape");
  await p.quiet();
  assert.ok(!p.$("sockets-dialog").open);
  assert.deepEqual(p.live(), [3000]);
  await p.tick(3000);
  assert.equal(scans(p), 5);
  await p.close();
});

test("an answer that arrives after it closed is dropped, the scan aborted; a tick waits for the scan out", { skip: SKIP }, async () => {
  /** @type {((a: any) => void)[]} */
  const held = [];
  let hold = false;
  const p = await openPage({ answer: (req) => (hold && req.url === "/api/v1/sockets" ? new Promise((done) => { held.push(done); }) : undefined) });
  click(p.window, p.$("add-service"));
  await p.quiet();
  const tree = p.$("sockets-tree").innerHTML;
  assert.ok(tree.length > 0, "the first scan drawn");

  hold = true;
  p.intervals.filter((t) => t.live).forEach((t) => t.task());
  await settle();
  assert.equal(scans(p), 3, "the Process column's at load, the pop-up's as it opened, and its tick's");
  p.intervals.filter((t) => t.live && t !== p.intervals[0]).forEach((t) => t.task());
  await settle();
  assert.equal(scans(p), 3, "no second scan while one is out");

  click(p.window, p.$("sockets-close"));
  const out = p.requests.filter((r) => r.url === "/api/v1/sockets").at(-1);
  assert.ok(out?.signal?.aborted, "the scan in flight is aborted");
  const changed = fixture("sockets/desk.json");
  changed.groups = changed.groups.slice(0, 1);
  held[0]({ status: 200, body: changed });
  await p.quiet();
  assert.equal(p.$("sockets-tree").innerHTML, tree, "the late answer is dropped: nothing redrawn");
  assert.equal(p.$("sockets-status").hidden, true, "and nothing said");
  assert.deepEqual(p.live(), [3000]);
  await p.close();
});

test("the tree: grouped by interface and address as the scan has it, loopback open, folds kept by key", { skip: SKIP }, async () => {
  const sockets = fixture("sockets/desk.json");
  const p = await openPage({ answer: (req) => (req.url === "/api/v1/sockets" ? { status: 200, body: sockets } : undefined) });
  click(p.window, p.$("add-service"));
  await p.quiet();
  // The head counts every socket, SLL's own among them.
  assert.deepEqual([...p.$("sockets-head").children].map((c) => c.textContent), ["", "Listening sockets", "19 · 8 SLL", ""]);
  // Any address first, then the trusted interfaces, then loopback, open where the apps to expose are.
  assert.deepEqual(top(p), ["wildcard false", "wildcard_pinned_unknown -", "if:en0 false", "if:en8 false", "if:lo0 true"]);
  const lo = item(p, "if:lo0");
  assert.ok(lo.children[0].textContent.includes("loopback (lo0)"));
  assert.ok(lo.children[0].textContent.includes("127.0.0.1/8"));
  assert.equal(item(p, "if:lo0|127.0.0.1").getAttribute("aria-expanded"), "true");
  assert.equal(item(p, "if:lo0|::1").getAttribute("aria-expanded"), "false");
  const en0 = item(p, "if:en0").children[0];
  assert.ok(en0.classList.contains("trusted"));
  assert.ok(en0.textContent.includes("Office Wi-Fi (en0 · Wi-Fi)") && en0.textContent.includes("10.20.30.15/23") && en0.textContent.includes("+5 any · +1 any?"),
    en0.textContent);

  // Fold loopback's address, unfold en0 and its address: a new scan (one more socket) keeps them so.
  clickLine(p, "if:lo0|127.0.0.1");
  clickLine(p, "if:en0");
  clickLine(p, "if:en0|10.20.30.15");
  assert.equal(item(p, "if:lo0|127.0.0.1").getAttribute("aria-expanded"), "false");
  const lines = item(p, "if:en0|10.20.30.15").querySelectorAll("li[role=treeitem]");
  assert.deepEqual([...lines].map((li) => li.getAttribute("aria-label")), [
    "4280 tcp4, pinned en0, loophole 812, SLL: Notes",
    "4290 tcp4, pinned en0, loophole 812, SLL: Build Logs",
    "8443 tcp4, pinned en0, loophole 812, SLL: home",
  ]);
  sockets.groups[4].subgroups[0].sockets.push({ ...sockets.groups[4].subgroups[0].sockets[1], port: 4300, pid: 2700, process: "ruby",
    upstream_of: undefined, expose: { action: "add" } });
  sockets.groups[4].count++;
  sockets.groups[4].subgroups[0].count++;
  await p.tick(3000);
  assert.ok(item(p, "if:lo0|127.0.0.1|tcp4 127.0.0.1:4300 2700"), "the new socket drawn");
  assert.equal(item(p, "if:lo0|127.0.0.1").getAttribute("aria-expanded"), "false", "folded, as left");
  assert.equal(item(p, "if:en0|10.20.30.15").getAttribute("aria-expanded"), "true", "unfolded, as left");

  // Closed and opened again: still as left.
  click(p.window, p.$("sockets-close"));
  click(p.window, p.$("add-service"));
  await p.quiet();
  assert.equal(item(p, "if:en0").getAttribute("aria-expanded"), "true");
  assert.equal(item(p, "if:lo0|127.0.0.1").getAttribute("aria-expanded"), "false");

  // The keys: Right opens, Left closes, Down moves.
  const wild = item(p, "wildcard");
  wild.focus();
  press(p.window, wild, "ArrowRight");
  assert.equal(wild.getAttribute("aria-expanded"), "true");
  press(p.window, wild, "ArrowDown");
  assert.equal(p.document.activeElement, item(p, "wildcard|any4"));
  press(p.window, p.document.activeElement, "ArrowLeft");
  assert.equal(p.document.activeElement, wild);
  press(p.window, wild, "ArrowLeft");
  assert.equal(wild.getAttribute("aria-expanded"), "false");
  await p.close();
});

test("each loopback line's offer: Expose, the service there already, or why not; Show service goes to it", { skip: SKIP }, async () => {
  const p = await openPage();
  click(p.window, p.$("add-service"));
  await p.quiet();
  clickLine(p, "if:lo0|::1");
  const acts = [...p.$("sockets-tree").querySelectorAll("#sockets-tree [data-row^='if:lo0|'] .act")]
    .map((a) => a.closest("li").getAttribute("aria-label") + " → " + a.textContent);
  assert.deepEqual(acts, [
    "9171 tcp4, loopback, loophole 812, SLL: this page → ",
    "4280 tcp4, loopback, node 2301, SLL forwards Notes here → Show service",
    "5173 tcp4, loopback, my-dev-server-1.17.1.darwin-arm64 12588, SLL forwards Dashboard here → Show service",
    "5180 tcp4, loopback, vite 2702 → Expose",
    "9171 tcp6, loopback, loophole 812, SLL: this page → ",
    "16006 tcp6, loopback, storybook 961, → can't expose",
  ].map((s) => s.replace(", →", " →")));
  const note = p.$("sockets-tree").querySelector(".expose-note");
  assert.equal(note.getAttribute("title"), "Secure Localhost Loophole forwards to 127.0.0.1 only, and this app listens on ::1 alone");

  const show = [...p.$("sockets-tree").querySelectorAll("button.expose")].find((b) => b.closest("li").getAttribute("aria-label").startsWith("5173"));
  click(p.window, show);
  await p.quiet();
  assert.ok(!p.$("sockets-dialog").open, "the pop-up closes");
  const row = p.$("services").querySelector("[data-service='dashboard']");
  assert.ok(row.classList.contains("flash"), "Dashboard's row is marked");
  assert.equal(p.document.activeElement, p.page.store.controls.get("service-enabled|dashboard"), "its switch takes the focus");
  await p.tick(3000);
  assert.equal(scans(p), 2, "and the scanning stopped: the Process column's at load, the pop-up's as it opened");
  await p.close();
});

test("a failed scan is said inside the pop-up; the next one draws the tree again", { skip: SKIP }, async () => {
  /** @type {string} */
  let mode = "503";
  const p = await openPage({ answer: (req) => {
    if (req.url !== "/api/v1/sockets") return undefined;
    if (mode === "503") return { status: 503, body: fixture("errors/no-sockets.json") };
    if (mode === "down") throw new TypeError("Load failed");
    return undefined;
  } });
  click(p.window, p.$("add-service"));
  await p.quiet();
  assert.equal(p.text("sockets-status"), "The listening sockets can't be read: the socket scan didn't finish within 10 s.");
  assert.ok(p.$("sockets-status").className.includes("err"));
  assert.equal(p.$("sockets-tree").children.length, 0, "no tree drawn from nothing");
  mode = "ok";
  await p.tick(3000);
  assert.equal(p.$("sockets-status").hidden, true);
  assert.ok(p.$("sockets-tree").children.length > 0);
  mode = "down";
  await p.tick(3000);
  assert.ok(p.text("sockets-status").startsWith("Secure Localhost Loophole didn't answer (Load failed)"), p.text("sockets-status"));
  assert.equal(p.$("sockets-tree").children.length, 0);
  await p.close();
});

test("the tree's words", () => {
  const groups = fixture("sockets/desk.json").groups;
  const { order, idle, total, own } = treeOrder(groups);
  assert.deepEqual(order.map((g) => g.key), ["wildcard", "wildcard_pinned_unknown", "if:en0", "if:en8", "if:lo0"]);
  assert.deepEqual([idle.length, total, own], [0, 19, 8]);
  assert.equal(reachText({ any: 5, pinned: 0, unknown: 1, families: ["4"] }), "+5 any · +1 any?");
  assert.equal(shortAddress("fe80::1c2b:3a4d:5e6f:7081%en0", 19), "fe80::1c2b:…%en0");
  assert.deepEqual(["utun4", "en16", "en2"].sort(bsdOrder), ["en2", "en16", "utun4"]);
  const same = { proto: "tcp", family: "4", address: "127.0.0.1", port: 1, pid: 2 };
  assert.deepEqual(socketKeys("k", [same, same]), ["k|tcp4 127.0.0.1:1 2", "k|tcp4 127.0.0.1:1 2 #2"]);
});
