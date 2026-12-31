// @ts-check
// The Services table in the DOM tier (docs/DESIGN.md 5, 8): On (a switch), Name, "localhost → SLL" in three cells (the
// port on this Mac a link to the service there, in a new tab; the arrow; SLL's port for it, plain), State (a pill: green
// Live, amber when its app isn't there, grey while it waits; plain Off), Program (the app on its port, its command
// without a build's version; whole in the tooltip), Edit. The home page's row last: its port, its state, nothing to
// switch or edit. Held and failed listeners beneath their service. "App not running" and its kin are for a service the
// daemon has live while nothing SLL can reach answers on 127.0.0.1:<port>, by the newer of the page's scan and the
// daemon's record of a device's last connect; never for one that's off, nor for the home page. The scan, GET
// /api/v1/sockets: once at load, after each service change that went through, and on Scan again in Program's head; never
// on the state's poll; when it was read as the head's tooltip, by the page's clock; a newer scan drops an older one's
// answer; a failed one keeps what was read. A service's port is matched to the scan's lines by model/sockets-tree.js's
// listenerAt. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { flip, save, text } from "./lib/cards.js";
import { click, settle, SKIP } from "./lib/dom-env.js";
import { NOW, openPage } from "./lib/page.js";
import { fixture } from "./fixtures.js";
import { listenerAt, listenerTitle, localRank, programName } from "../ui/model/sockets-tree.js";
import { backendVerdict, noBackendWhy, serviceState, stateWords } from "../ui/model/service-state.js";
import { portCells } from "../ui/views/services.js";

process.env.TZ = "UTC";

/** A Services row's cells, by the service's id. @param {any} p @param {string} id @returns {any[]} */
const rowOf = (p, id) => [...p.$("services").querySelector("[data-service='" + id + "']").children];
/** The home page's row. @param {any} p */
const homeRow = (p) => p.$("services").querySelector("tr[data-home]");
/** A service's state, its tooltip and its colour. @param {any} p @param {string} id */
const stateOf = (p, id) => { const c = rowOf(p, id)[5]; return { text: text(c), title: c.firstChild.getAttribute("title"), cls: c.className }; };
/** A service's Program cell. @param {any} p @param {string} id */
const progOf = (p, id) => rowOf(p, id)[6];
/** The Program column's head, and its Scan again. @param {any} p */
const progHead = (p) => p.$("services").querySelector("thead th.program");
/** @param {any} p */
const again = (p) => p.page.store.controls.get("scan-again");
/** How many scans the page asked for, and how many of them were the Program column's. @param {any} p */
const scans = (p) => [p.urls().filter((/** @type {string} */ u) => u === "/api/v1/sockets").length, p.page.store.processes.seq];
/** The requests made since the `n`th, as method and URL. @param {any} p @param {number} n */
const since = (p, n) => p.requests.slice(n).map((/** @type {any} */ r) => r.method + " " + r.url);

test("the table: On, Name, localhost → SLL, State, Program, Edit; the home page last, with nothing to switch or edit", { skip: SKIP }, async () => {
  const p = await openPage();
  assert.deepEqual([...p.$("services").querySelectorAll("thead th")].map(text), ["On", "Name", "localhost", "→", "SLL", "State", "Program", "Edit"]);
  assert.deepEqual([...p.$("services").querySelectorAll("tbody tr")].map((tr) => [...tr.children].map(text)), [
    ["", "Notes", ":4280", "→", ":4280", "Live", "node", "Edit"],
    ["", "Build Logs", ":4290", "→", ":4290", "App not running", "Nothing on port 4290", "Edit"],
    ["", "Dashboard", ":5173", "→", ":5173", "Off", "my-dev-server", "Edit"],
    ["", "Storybook", ":16006", "→", ":16006", "Off", "storybook", "Edit"],
    ["", "Home page", "", "", ":8443", "Live", "Built into SLL", ""],
  ]);
  const boxes = [...p.$("services").querySelectorAll("input")];
  assert.deepEqual(boxes.map((b) => [b.getAttribute("role"), b.getAttribute("aria-label"), b.checked]),
    [["switch", "Notes on", true], ["switch", "Build Logs on", true], ["switch", "Dashboard on", false], ["switch", "Storybook on", false]]);
  assert.deepEqual([...p.$("services").querySelectorAll("tbody button")].map((b) => b.getAttribute("aria-label")),
    ["Edit Notes", "Edit Build Logs", "Edit Dashboard", "Edit Storybook"]);
  assert.equal(homeRow(p).querySelectorAll("button, input, a").length, 0);
  assert.doesNotMatch(p.text("services"), /\d+\.\d+\.\d+\.\d+/, "no address in it: where SLL is live is the status bar's and Network's");
  assert.equal(rowOf(p, "notes")[1].firstChild.getAttribute("title"), "id: notes");
  await p.close();
});

test("the ports: the one on this Mac a link the browser follows, in a new tab; SLL's plain; two ports, never assumed equal", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.services[0].port = 4281;
  s.home.port = 9443;
  const p = await openPage({ state: s });
  const a = rowOf(p, "notes")[2].firstChild;
  assert.deepEqual([a.textContent, a.getAttribute("href"), a.getAttribute("target"), a.getAttribute("rel"), a.getAttribute("title")],
    [":4281", "http://localhost:4281", "_blank", "noopener noreferrer", "Open localhost:4281, the service on this Mac"]);
  assert.equal(click(p.window, a).defaultPrevented, false);
  assert.deepEqual([rowOf(p, "notes")[4].textContent, rowOf(p, "notes")[4].children.length], [":4281", 0]);
  assert.equal(rowOf(p, "notes")[3].firstChild.getAttribute("aria-hidden"), "true", "the arrow is drawn, not read");
  assert.equal(homeRow(p).children[4].textContent, ":9443");
  const cells = portCells(4280, 14280);
  assert.deepEqual(cells.map((td) => td.textContent), [":4280", "→", ":14280"]);
  assert.equal(cells[0].firstChild.getAttribute("href"), "http://localhost:4280", "the link is the port on this Mac");
  await p.close();
});

test("Program: the command without a build's version, whole in the tooltip with its pid and where it listens; none: when that was read", { skip: SKIP }, async () => {
  const p = await openPage();
  assert.deepEqual(["notes", "dashboard", "storybook", "build-logs"].map((id) => progOf(p, id).getAttribute("title")), [
    "node, pid 2301, listening on 127.0.0.1:4280",
    "my-dev-server-1.17.1.darwin-arm64, pid 12588, listening on 127.0.0.1:5173",
    "storybook, pid 961, listening on [::1]:16006 alone: Secure Localhost Loophole forwards to 127.0.0.1 only, so it can't reach it",
    "Nothing listens on localhost:4290 (read 08:00)"]);
  assert.deepEqual(["my-dev-server-1.17.1.darwin-arm64", "python3.13", "com.docker.backend", "node", "go-grip", "app-2"].map(programName),
    ["my-dev-server", "python3.13", "com.docker.backend", "node", "go-grip", "app-2"], "only a dash and a version of two numbers or more is a build's tail");
  await p.close();
});

test("no service yet: a line across the table, then the home page; every row as wide as the head", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/starting.json") });
  assert.deepEqual([...p.$("services").querySelectorAll("tbody tr")].map((tr) => [...tr.children].map(text).filter(Boolean)), [
    ["No service yet. Add a service lists the apps listening on this Mac: expose one on 127.0.0.1."], ["Home page", ":8443", "Off", "Built into SLL"]]);
  await p.close();
  for (const name of ["starting", "desk", "troubles"]) {
    const q = await openPage({ state: fixture("state/" + name + ".json") });
    const wide = [...q.$("services").querySelectorAll("tr")].map((tr) => [...tr.children].reduce((n, c) => n + Number(c.getAttribute("colspan") || 1), 0));
    assert.ok(wide.every((n) => n === 8), name + ": " + wide);
    await q.close();
  }
});

test("held and failed listeners, beneath their service and beneath the home page, each with why", { skip: SKIP }, async () => {
  const s = fixture("state/troubles.json");
  for (const l of s.listeners) if (l.kind === "home") { l.status = "held"; l.reason = "CA 1 has no server certificate: none issued yet"; }
  const p = await openPage({ state: s });
  assert.deepEqual([...p.$("services").querySelectorAll("tr.issues-row")].map((tr) => [text(tr.previousElementSibling.children[1]), text(tr)]), [
    ["Notes", "Failed at 10.20.30.15:4280 Office Wi-Fi (en0 · Wi-Fi): the address is in use"],
    ["Build Logs", "Held at 10.20.30.15:4290 Office Wi-Fi (en0 · Wi-Fi): another app listens on every address at port 4290: node (pid 4242)"],
    ["Home page", "Held at 10.20.30.15:8443 Office Wi-Fi (en0 · Wi-Fi): CA 1 has no server certificate: none issued yet"]]);
  await p.close();
});

test("State: a pill in a few words, the daemon's own in its tooltip; plain when it's off", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.services[2].enabled = true;
  s.services[2].state = { state: "waiting", reason: "no certificate yet" };
  const p = await openPage({ state: s });
  assert.deepEqual(["notes", "build-logs", "dashboard", "storybook"].map((id) => [stateOf(p, id).cls, stateOf(p, id).text, rowOf(p, id)[5].firstChild.className]), [
    ["state state-live", "Live", "pill pill-ok"], ["state state-nobackend", "App not running", "pill pill-wait"],
    ["state state-waiting", "Waiting: no certificate yet", "pill pill-idle"], ["state state-off", "Off", "dim"]]);
  await p.close();
  const away = await openPage({ state: fixture("state/away.json") });
  assert.deepEqual([stateOf(away, "notes").text, stateOf(away, "notes").title], ["Waiting for a trusted network", "Waiting: the Mac isn't on a trusted network now"]);
  assert.equal(text(homeRow(away).children[5]), "Waiting for a trusted network");
  await away.close();
  assert.equal(stateWords({ state: "waiting", reason: "SLL is switched off on every trusted interface" }).word, "Waiting for a trusted network", "its tooltip has the daemon's own words");
});

test("the model: a service's app is the TCP line at its port that isn't SLL's own, on 127.0.0.1, else every address, else ::1", () => {
  const scan = fixture("sockets/desk.json");
  assert.deepEqual(listenerAt(scan, 4280), { pid: 2301, process: "node", address: "127.0.0.1", forwarded: true });
  assert.deepEqual(listenerAt(scan, 16006), { pid: 961, process: "storybook", address: "::1", forwarded: false });
  assert.deepEqual(listenerAt(scan, 5000), { pid: 611, process: "ControlCenter", address: "*", forwarded: true }, "every address, dual-stack");
  assert.equal(listenerAt(scan, 4290), null, "SLL's own listeners at the trusted addresses aren't the app");
  assert.equal(listenerAt(scan, 9171), null, "this page: SLL's own");
  assert.equal(listenerAt(scan, 5353), null, "UDP isn't listening for a page");
  assert.equal(listenerAt(scan, 49152), null, "an interface's address alone: localhost doesn't reach it");
  assert.equal(listenerAt(null, 4280), null, "no scan");

  // The order, whatever the lines' order in the scan.
  /** @param {Record<string, any>} o @returns {any} */
  const line = (o) => ({ count: 1, own: false, pinned: false, proto: "tcp", port: 7000, ...o });
  const lines = [
    line({ address: "*", binding: "wildcard", family: "6", pid: 4, process: "any6" }),
    line({ address: "::1", binding: "loopback", family: "6", pid: 3, process: "six" }),
    line({ address: "*", binding: "wildcard", family: "46", pid: 2, process: "any46" }),
    line({ address: "127.0.0.1", binding: "loopback", family: "4", pid: 1, process: "four" }),
    line({ address: "*", binding: "pinned", family: "4", pid: 5, process: "pinned", pinned: true, pinned_to: "en0", port: 7001 }),
    line({ address: "127.0.0.2", binding: "loopback", family: "4", pid: 6, process: "elsewhere", port: 7002 }),
    line({ address: "127.0.0.1", binding: "loopback", family: "4", pid: 7, process: "loophole", own: true, port: 7003 }),
  ];
  assert.deepEqual(lines.map(localRank), [3, 2, 1, 0, -1, -1, 0]);
  /** @param {any[]} ls */
  const scanOf = (ls) => ({ groups: [{ subgroups: [{ sockets: ls }] }] });
  /** @param {string[]} gone */
  const without = (...gone) => scanOf(lines.filter((l) => !gone.includes(l.process)));
  assert.equal(listenerAt(scanOf(lines), 7000)?.process, "four", "127.0.0.1 first, where SLL forwards");
  assert.equal(listenerAt(without("four"), 7000)?.process, "any46", "then every address, not pinned, that takes IPv4");
  assert.equal(listenerAt(without("four", "any46"), 7000)?.process, "six", "then ::1");
  assert.deepEqual(listenerAt(without("four", "any46", "six"), 7000), { pid: 4, process: "any6", address: "*", forwarded: false }, "then every IPv6 address");
  assert.equal(listenerAt(scanOf(lines), 7001), null, "pinned to an interface: loopback doesn't reach it");
  assert.equal(listenerAt(scanOf(lines), 7002), null, "another loopback address: localhost isn't it");
  assert.equal(listenerAt(scanOf(lines), 7003), null, "SLL's own");

  assert.equal(listenerTitle(listenerAt(without("four"), 7000), 7000), "any46, pid 2, listening on every address at port 7000");
  assert.equal(listenerTitle(listenerAt(without("four", "any46", "six"), 7000), 7000),
    "any6, pid 4, listening on every IPv6 address at port 7000 alone: Secure Localhost Loophole forwards to 127.0.0.1 only, so it can't reach it");
  assert.equal(listenerTitle(null, 7000), "Nothing listens on localhost:7000");
});

test("the model: whether its app is there, by the newer of the page's scan and the daemon's last connect; never when off or waiting", () => {
  const scan = fixture("sockets/desk.json"), empty = { ...scan, groups: [] };
  const T = NOW, at = (/** @type {number} */ ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  /** A service on `port`, live unless said otherwise, with its last connect if given. @param {number} port
   * @param {Record<string, any>} [o] */
  const svc = (port, o = {}) => ({ id: "x", name: "X", port, enabled: true, websocket: false, state: { state: "live", addresses: ["10.20.30.15"] }, ...o });
  /** @param {any} v @param {any} data @param {number | null} [when] */
  const word = (v, data, when = T) => serviceState(v, data === null ? null : { data, at: when }).word;

  // Neither source: live, as the daemon says.
  assert.deepEqual(serviceState(svc(4280), null), { word: "Live", cls: "state-live", title: null });
  assert.equal(backendVerdict(svc(4280), { data: null, at: null }), null, "a scan not read yet says nothing");
  // (a) The scan alone: someone on 127.0.0.1 or every address is live; nobody, or ::1 alone, isn't.
  assert.equal(word(svc(4280), scan), "Live");
  assert.equal(word(svc(5000), scan), "Live", "every address, dual-stack: 127.0.0.1 reaches it");
  assert.deepEqual(serviceState(svc(4290), { data: scan, at: T }), { word: "App not running", cls: "state-nobackend",
    title: "SLL is live for this service, but nothing listens on 127.0.0.1:4290 (scan read 08:00)" });
  assert.equal(serviceState(svc(16006), { data: scan, at: T }).word, "App not reachable");
  assert.equal(serviceState(svc(16006), { data: scan, at: T }).title, "storybook listens on ::1 only; SLL forwards to 127.0.0.1 (scan read 08:00)");
  const six = { groups: [{ subgroups: [{ sockets: [{ address: "*", binding: "wildcard", count: 1, family: "6", own: false, pid: 4, pinned: false,
    port: 7000, process: "any6", proto: "tcp" }] }] }] };
  assert.equal(serviceState(svc(7000), { data: six, at: T }).title, "any6 listens on IPv6 only; SLL forwards to 127.0.0.1 (scan read 08:00)");
  // (b) The daemon's last connect alone.
  const failed = (/** @type {number} */ ms) => ({ connect: "failed", at: at(ms) }), ok = (/** @type {number} */ ms) => ({ connect: "ok", at: at(ms) });
  assert.deepEqual(serviceState(svc(4280, { backend: failed(T) }), null), { word: "App not answering", cls: "state-nobackend",
    title: "SLL is live for this service, but a device's request couldn't connect to 127.0.0.1:4280 at 08:00" });
  assert.equal(word(svc(4290, { backend: ok(T) }), null), "Live");
  // Both: the newer decides, either way round; a tie goes to the scan.
  assert.equal(word(svc(4280, { backend: failed(T + 60000) }), scan), "App not answering", "died after the scan: a device's request found nobody");
  assert.equal(word(svc(4280, { backend: failed(T - 60000) }), scan), "Live", "back since: the scan found it");
  assert.equal(word(svc(4290, { backend: ok(T + 60000) }), scan), "Live", "came back after the scan: a device's request connected");
  assert.equal(word(svc(4290, { backend: ok(T - 60000) }), scan), "App not running", "gone since: the scan found nobody");
  assert.equal(word(svc(4280, { backend: failed(T) }), scan), "Live", "the same second: the scan's");
  assert.equal(backendVerdict(svc(4280, { backend: failed(T + 1000) }), { data: scan, at: T })?.source, "connect");
  assert.equal(backendVerdict(svc(4280, { backend: failed(T - 1000) }), { data: scan, at: T })?.source, "scan");
  assert.equal(word(svc(4280, { backend: ok(T + 1000) }), empty), "Live");
  // Off and waiting are the daemon's, whatever either source says; the home page is always the daemon's.
  assert.equal(word(svc(4290, { enabled: false, state: { state: "off" }, backend: failed(T + 60000) }), empty), "Off");
  assert.equal(word(svc(4290, { state: { state: "waiting", reason: "why" }, backend: failed(T + 60000) }), empty), "Waiting: why");
  assert.deepEqual(stateWords({ state: "live", addresses: [] }), { word: "Live", cls: "state-live", title: null });
  assert.equal(stateWords({ state: "waiting" }).word, "Waiting: why isn't known");
  assert.equal(noBackendWhy(4290, { source: "scan", at: T + 3 * 60000, answers: false, listener: null }),
    "SLL is live for this service, but nothing listens on 127.0.0.1:4290 (scan read 08:03)");
});

test("an app not there, on the page: from the scan at load; a backend that dies after it, on the next poll; one that comes back; never when off", { skip: SKIP }, async () => {
  const state = fixture("state/desk.json");
  const p = await openPage({ state: () => state });
  // At load: Build Logs is on and SLL listens for it, but its app isn't running (the scan, newer than its last connect).
  assert.deepEqual([stateOf(p, "build-logs").text, stateOf(p, "build-logs").title],
    ["App not running", "SLL is live for this service, but nothing listens on 127.0.0.1:4290 (scan read 08:00)"]);
  assert.equal(stateOf(p, "notes").text, "Live", "Notes's app answered the scan");
  const n = p.requests.length;

  // Notes's app dies after the scan: a device's request can't connect at 08:01, and the next poll says so. No scan.
  p.setNow(NOW + 90000);
  state.services[0].backend = { connect: "failed", at: "2026-12-24T08:01:00Z" };
  await p.tick(3000);
  assert.deepEqual([stateOf(p, "notes").text, stateOf(p, "notes").title],
    ["App not answering", "SLL is live for this service, but a device's request couldn't connect to 127.0.0.1:4280 at 08:01"]);
  assert.equal(text(progOf(p, "notes")), "node", "Program is the scan's, which is older: it stays till the next scan");
  // Build Logs' app comes back: a device's request connects at 08:01, and the next poll says it's live. No scan.
  state.services[1].backend = { connect: "ok", at: "2026-12-24T08:01:00Z" };
  await p.tick(3000);
  assert.equal(stateOf(p, "build-logs").text, "Live");
  assert.equal(stateOf(p, "build-logs").title, null);
  assert.deepEqual(since(p, n), ["GET /api/v1/state", "GET /api/v1/state"], "the poll only: never a scan on it");

  // Scan again at 08:02: Notes's app is back, Build Logs' isn't there any more; the scan is newer than both connects.
  p.setNow(NOW + 120000);
  click(p.window, again(p));
  await p.quiet();
  assert.deepEqual([stateOf(p, "notes").text, stateOf(p, "build-logs").text], ["Live", "App not running"]);
  assert.equal(stateOf(p, "build-logs").title, "SLL is live for this service, but nothing listens on 127.0.0.1:4290 (scan read 08:02)");

  // Off: never amber, whatever was found.
  state.services[2].backend = { connect: "failed", at: "2026-12-24T08:05:00Z" };
  state.services[0].enabled = false;
  state.services[0].state = { state: "off" };
  await p.tick(3000);
  assert.deepEqual(["notes", "dashboard", "storybook"].map((id) => stateOf(p, id).text), ["Off", "Off", "Off"]);
  await p.close();

  // Before the first scan is read (it failed), the daemon's last connect alone decides: Build Logs' failed at 07:59.
  const q = await openPage({ answer: (req) => (req.url === "/api/v1/sockets" ? { status: 503, body: fixture("errors/no-sockets.json") } : undefined) });
  assert.deepEqual([stateOf(q, "notes").text, stateOf(q, "build-logs").text], ["Live", "App not answering"]);
  assert.equal(stateOf(q, "build-logs").title, "SLL is live for this service, but a device's request couldn't connect to 127.0.0.1:4290 at 07:59");
  await q.close();
});

test("the scan: once at load, after each service change that went through, on Scan again; never on the poll", { skip: SKIP }, async () => {
  /** @type {any} */
  let reply;
  const p = await openPage({ sockets: (() => {
    // sockets/desk.json, with vite on 5174 to expose.
    const s = fixture("sockets/desk.json");
    const lo = s.groups.find((/** @type {any} */ g) => g.key === "if:lo0").subgroups[0];
    lo.sockets.push({ address: "127.0.0.1", binding: "loopback", count: 1, expose: { action: "add" }, family: "4", own: false, pid: 3101,
      pinned: false, port: 5174, process: "vite", proto: "tcp" });
    return s;
  })(), answer: (req) => (req.method === "POST" ? reply : undefined) });
  assert.deepEqual(scans(p), [1, 1], "once at load");
  assert.deepEqual(p.urls(), ["/api/v1/state", "/api/v1/sockets"]);
  for (let i = 0; i < 5; i++) await p.tick(3000);
  assert.deepEqual(scans(p), [1, 1], "the state's poll: no scan, however long");
  assert.deepEqual(p.live(), [3000], "no timer of its own");

  // Each service change: its request, the state again, then a scan.
  /** @param {() => void} act @param {string} post */
  async function change(act, post) {
    const n = p.requests.length;
    act();
    await p.quiet();
    assert.deepEqual(since(p, n), ["POST " + post, "GET /api/v1/state", "GET /api/v1/sockets"], post);
  }
  await change(() => flip(p, "service-enabled|notes"), "/api/v1/services/notes");
  await change(() => flip(p, "service-enabled|notes"), "/api/v1/services/notes");
  // Edit's: its WebSocket switch, its name, Remove.
  click(p.window, p.page.store.controls.get("service-edit|build-logs"));
  await change(() => flip(p, "service-websocket|build-logs"), "/api/v1/services/build-logs");
  await change(() => save(p, "service-dialog", "Logs"), "/api/v1/services/build-logs");
  p.window.confirm = () => true;
  click(p.window, p.page.store.controls.get("service-edit|dashboard"));
  await change(() => click(p.window, p.page.store.controls.get("service-remove|dashboard")), "/api/v1/services/dashboard/remove");
  assert.deepEqual(scans(p), [6, 6]);

  // Added with Expose: the pop-up's fresh scan, and the Program column's.
  click(p.window, p.$("add-service"));
  await p.quiet();
  assert.deepEqual(scans(p), [7, 6], "the pop-up's own scan as it opens");
  click(p.window, p.page.store.controls.get("expose|127.0.0.1|5174"));
  await p.quiet();
  click(p.window, [...p.$("expose-body").querySelectorAll("button")].find((b) => b.textContent === "Expose"));
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/services", body: { name: "vite", port: 5174 } });
  assert.deepEqual(scans(p), [9, 7], "one for the pop-up, one for Program");
  click(p.window, p.$("sockets-close"));
  await p.quiet();

  // Refused, or the same name: nothing changed, so no scan.
  reply = { status: 422, body: fixture("errors/invalid.json") };
  let n = p.requests.length;
  flip(p, "service-enabled|notes");
  await p.quiet();
  assert.deepEqual(since(p, n), ["POST /api/v1/services/notes", "GET /api/v1/state"]);
  reply = undefined;
  click(p.window, p.page.store.controls.get("service-edit|notes"));
  save(p, "service-dialog", "Notes");
  await p.quiet();
  assert.deepEqual(since(p, n).length, 2, "the same name: nothing sent, nothing scanned");
  click(p.window, p.$("rename-cancel"));

  // Scan again: a scan, and nothing else; disabled while it's out, focus kept through the redraw.
  n = p.requests.length;
  const button = again(p);
  assert.deepEqual([button.tagName, button.getAttribute("title"), button.getAttribute("aria-label"), button.textContent, button.disabled],
    ["BUTTON", "Scan again", "Scan again", "", false]);
  assert.equal(button.closest("th"), progHead(p), "in the Program column's head");
  button.focus();
  click(p.window, button);
  assert.ok(button.disabled, "disabled while it's out");
  await p.quiet();
  assert.deepEqual(since(p, n), ["GET /api/v1/sockets"]);
  assert.notEqual(again(p), button, "the table drawn again");
  assert.equal(again(p).disabled, false);
  assert.equal(p.document.activeElement, again(p), "focus back on Scan again");
  for (let i = 0; i < 3; i++) await p.tick(3000);
  assert.deepEqual(since(p, n).filter((u) => u.endsWith("/sockets")), ["GET /api/v1/sockets"], "and still none on the poll");
  await p.close();
});

test("when it was read, by the page's clock; a newer scan drops the one out; a failed one keeps what was read, and says why", { skip: SKIP }, async () => {
  /** @type {string} */
  let mode = "ok";
  /** @type {((a: any) => void)[]} */
  const held = [];
  const p = await openPage({ answer: (req) => {
    if (req.url !== "/api/v1/sockets" || mode === "ok") return undefined;
    if (mode === "hold") return new Promise((done) => { held.push(done); });
    if (mode === "503") return { status: 503, body: fixture("errors/no-sockets.json") };
    throw new TypeError("Load failed");
  } });
  assert.equal(progHead(p).getAttribute("title"), "read 08:00", "the page's clock at the answer, 24-hour, local");
  assert.equal(progHead(p).className, "program");
  p.setNow(NOW + 5 * 60000);
  click(p.window, again(p));
  await p.quiet();
  assert.equal(progHead(p).getAttribute("title"), "read 08:05");

  // A scan out, then a service change: the first is aborted, and its answer, late, dropped.
  mode = "hold";
  click(p.window, again(p));
  await settle();
  const first = p.requests.at(-1);
  flip(p, "service-enabled|dashboard");
  for (let i = 0; i < 50 && held.length < 2; i++) await settle(4);
  assert.equal(held.length, 2, "a second scan, after the change");
  assert.ok(first?.signal?.aborted, "the first aborted");
  const empty = fixture("sockets/desk.json");
  empty.groups = [];
  held[0]({ status: 200, body: empty });
  await settle();
  assert.equal(text(progOf(p, "notes")), "node", "the late answer is dropped: nothing redrawn from it");
  assert.equal(progHead(p).getAttribute("title"), "read 08:05");
  p.setNow(NOW + 7 * 60000);
  held[1]({ status: 200, body: empty });
  await p.quiet();
  assert.equal(text(progOf(p, "notes")), "Nothing on port 4280", "the newer one's drawn");
  assert.equal(progHead(p).getAttribute("title"), "read 08:07");
  assert.equal(again(p).disabled, false);

  // Failed: what was read stays, and the head says why, in the waiting colour.
  mode = "503";
  click(p.window, again(p));
  await p.quiet();
  assert.equal(progHead(p).getAttribute("title"),
    "read 08:07; the last scan failed: the listening sockets can't be read: the socket scan didn't finish within 10 s");
  assert.equal(progHead(p).className, "program warn");
  assert.equal(text(progOf(p, "build-logs")), "Nothing on port 4290", "what was read stays");
  mode = "down";
  click(p.window, again(p));
  await p.quiet();
  assert.equal(progHead(p).getAttribute("title"), "read 08:07; the last scan failed: Load failed");
  mode = "ok";
  p.setNow(NOW + 9 * 60000);
  click(p.window, again(p));
  await p.quiet();
  assert.deepEqual([progHead(p).getAttribute("title"), progHead(p).className], ["read 08:09", "program"]);
  assert.equal(text(progOf(p, "notes")), "node");
  await p.close();

  // Failed at load: nothing read, so the cells are blank, and the head says why.
  const q = await openPage({ answer: (req) => (req.url === "/api/v1/sockets" ? { status: 503, body: fixture("errors/no-sockets.json") } : undefined) });
  assert.equal(progHead(q).getAttribute("title"),
    "the last scan failed: the listening sockets can't be read: the socket scan didn't finish within 10 s");
  assert.deepEqual(["notes", "build-logs", "dashboard", "storybook"].map((id) => progOf(q, id).childNodes.length),
    Array(4).fill(0));
  await q.close();
});
