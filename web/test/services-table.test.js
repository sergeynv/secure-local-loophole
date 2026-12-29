// @ts-check
// The Services table in the DOM tier (docs/DESIGN.md 5, 8). The ports: one column, "localhost → SLL", in three cells,
// the port on this Mac right-aligned (a link to the service there, in a new tab), the arrow centred in a column of its
// own, SLL's port for it left-aligned, plain; so every row's "→" lands where the head's does; upright, digits one
// width. The home page's row last: ":8443" under SLL alone, its state, nothing else and no button. Process the same way
// about its "•": "pid:<pid>" right-aligned ("pid:" upright as the rules' keys, the pid italic), "•", the command
// italic; "-" in the "•"'s place when nothing listens; the home page's row blank; its head, "Process", centred on the
// "•" with Scan again beside it, each of the three cells naming it as its header. Every head and every cell of a row
// on one line; the command alone gives way, cut with an ellipsis, whole in its tooltip. State: a coloured dot and a word or
// two, live green and bold, no backend amber and bold, waiting and off grey; "no backend" when the daemon has a service
// live but nothing SLL can reach answers on 127.0.0.1:<port>, by the newer of the page's scan and the daemon's record
// of a device's last connect; never for a service that's off, nor for the home page. The scan, GET /api/v1/sockets:
// once at load, after each service change that went through, and on Scan again in its head; never on the state's poll;
// when it was read as the head's tooltip, by the page's clock; a newer scan drops an older one's answer; a failed one
// keeps what was read. A service's port is matched to the scan's lines by model/sockets-tree.js's listenerAt. New in
// SLL.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { click, settle, SKIP } from "./lib/dom-env.js";
import { NOW, openPage } from "./lib/page.js";
import { rename, submitName, typeName } from "./lib/rename.js";
import { fixture, WEB } from "./fixtures.js";
import { listenerAt, listenerTitle, localRank } from "../ui/model/sockets-tree.js";
import { backendVerdict, noBackendWhy, serviceState, stateWords } from "../ui/model/service-state.js";
import { portCells } from "../ui/views/services.js";

process.env.TZ = "UTC";

/** A Services row's cells, by the service's id. @param {any} p @param {string} id @returns {any[]} */
const rowOf = (p, id) => [...p.$("services").querySelector("[data-service='" + id + "']").children];
/** The home page's row. @param {any} p */
const homeRow = (p) => p.$("services").querySelector("tr[data-home]");
/** A service's State cell. @param {any} p @param {string} id */
const stateOf = (p, id) => rowOf(p, id)[6];
/** A service's three Process cells. @param {any} p @param {string} id */
const procOf = (p, id) => rowOf(p, id).slice(7, 10);
/** A service's Process cells as they read on the screen: what a screen reader alone gets left out.
 * @param {any} p @param {string} id */
const procText = (p, id) => procOf(p, id).map((td) => [...td.childNodes]
  .filter((n) => !(n.classList && n.classList.contains("sr-only"))).map((n) => n.textContent).join("")).join(" ").trim();
/** The Process column's head, and its Scan again. @param {any} p */
const procHead = (p) => p.$("services").querySelector("thead th.proc-head");
/** @param {any} p */
const again = (p) => p.page.store.controls.get("scan-again");
/** How many scans the page asked for, and how many of them were the Process column's. @param {any} p */
const scans = (p) => [p.urls().filter((/** @type {string} */ u) => u === "/api/v1/sockets").length, p.page.store.processes.seq];
/** The requests made since the `n`th, as method and URL. @param {any} p @param {number} n */
const since = (p, n) => p.requests.slice(n).map((/** @type {any} */ r) => r.method + " " + r.url);
/** A node as tag.class|text, or #text. @param {any} n */
const shape = (n) => (n.nodeType === 1 ? n.tagName + "." + n.className + "|" + n.textContent : "#" + n.textContent);

/** A switch flipped, as a click does. @param {any} p @param {string} key */
function flip(p, key) {
  const box = p.page.store.controls.get(key);
  box.checked = !box.checked;
  box.dispatchEvent(new p.window.Event("change", { bubbles: true }));
}

/** The declarations of ui.css's rules with exactly this selector, comments left out. @param {string} selector */
function declared(selector) {
  const css = readFileSync(join(WEB, "ui/ui.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/@media[^{]*\{/g, "");
  return [...css.matchAll(/([^{}]+)\{([^}]*)\}/g)]
    .filter((m) => m[1].split(",").some((s) => s.trim().replace(/\s+/g, " ") === selector)).map((m) => m[2].trim()).join("; ");
}

/** Every rule of ui.css, a selector at a time, comments left out. @returns {{selector: string, body: string}[]} */
function cssRules() {
  const css = readFileSync(join(WEB, "ui/ui.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/@media[^{]*\{/g, "");
  return [...css.matchAll(/([^{}]+)\{([^}]*)\}/g)]
    .flatMap((m) => m[1].split(",").map((x) => ({ selector: x.trim().replace(/\s+/g, " "), body: m[2].trim() })));
}

/** The custom property's value in each theme: light (the first :root), then dark. @param {string} name */
function themed(name) {
  const css = readFileSync(join(WEB, "ui/ui.css"), "utf8");
  return [...css.matchAll(new RegExp(name + ":\\s*([^;]+);", "g"))].map((m) => m[1].trim());
}

const SERVICES = /** @type {[string, number][]} */ ([["notes", 4280], ["build-logs", 4290], ["dashboard", 5173], ["storybook", 16006]]);

test("the ports: one column, localhost → SLL, in three cells, so every row's → lands where the head's does", { skip: SKIP }, async () => {
  const p = await openPage();
  const head = [...p.$("services").querySelectorAll("thead th")].slice(1, 4);
  assert.deepEqual(head.map((th) => [th.className, th.textContent, th.getAttribute("title")]), [
    ["port-l", "localhost", "The service on this Mac"],
    ["port-arrow", "→", null],
    ["port-r", "SLL", "SLL's port for it, at every address on a trusted network"],
  ], "the head reads localhost → SLL, SLL in capitals");
  assert.equal(head.map((th) => th.textContent).join(" "), "localhost → SLL");
  assert.deepEqual([...head[1].childNodes].map(shape), ["SPAN.|→"]);
  assert.equal(head[1].firstChild.getAttribute("aria-hidden"), "true", "the arrow is drawn, not read: the heads either side name the ports");
  for (const [id, port] of SERVICES) {
    const [local, arrow, sll] = rowOf(p, id).slice(1, 4);
    const a = local.firstChild;
    assert.deepEqual([local.className, local.childNodes.length, a.tagName, a.textContent, a.getAttribute("href"), a.getAttribute("target"),
      a.getAttribute("rel"), a.getAttribute("title")],
    ["port-l", 1, "A", ":" + port, "http://localhost:" + port, "_blank", "noopener noreferrer", "Open localhost:" + port + ", the service on this Mac"], id);
    assert.deepEqual([arrow.className, [...arrow.childNodes].map(shape), arrow.firstChild.getAttribute("aria-hidden")], ["port-arrow", ["SPAN.|→"], "true"], id);
    assert.deepEqual([sll.className, sll.textContent, sll.children.length], ["port-r", ":" + port, 0], id + ": plain, no link");
  }
  // The link is the browser's to follow: the page doesn't take the click.
  assert.equal(click(p.window, rowOf(p, "notes")[1].firstChild).defaultPrevented, false);

  // Aligned on the arrow: the left side right-aligned, the arrow centred with no room of its own either side, the right
  // side left-aligned; every arrow one size, the head's too; upright, digits one width, in the page's font.
  assert.match(declared("th.port-l"), /text-align: right; padding-right: 4px/);
  assert.equal(declared("td.port-l"), declared("th.port-l"));
  assert.match(declared("th.port-arrow"), /text-align: center; padding-left: 0; padding-right: 0/);
  assert.match(declared("th.port-arrow"), /font-size: 14px; font-weight: 400/);
  assert.equal(declared("td.port-arrow"), declared("th.port-arrow"));
  assert.match(declared("th.port-r"), /text-align: left; padding-left: 4px/);
  assert.equal(declared("td.port-r"), declared("th.port-r"));
  for (const sel of ["td.port-l", "td.port-r"]) {
    assert.match(declared(sel), /font-style: normal; font-variant-numeric: tabular-nums/, sel + ": not italic");
    assert.doesNotMatch(declared(sel), /font-family/, sel + ": the page's font");
  }
  assert.ok(rowOf(p, "notes").slice(1, 4).every((td) => !td.classList.contains("value")), "no value class: upright");

  // Its two ports are drawn apart: equal today, but nothing here makes them so.
  const cells = portCells(4280, 14280);
  assert.deepEqual(cells.map((td) => td.textContent), [":4280", "→", ":14280"]);
  assert.equal(cells[0].firstChild.getAttribute("href"), "http://localhost:4280", "the link is the port on this Mac");
  await p.close();

  // SLL's port follows the service's: a service on another port shows it on both sides.
  const s = fixture("state/desk.json");
  s.services[0].port = 4281;
  const q = await openPage({ state: s });
  assert.deepEqual(rowOf(q, "notes").slice(1, 4).map((td) => td.textContent), [":4281", "→", ":4281"]);
  assert.equal(rowOf(q, "notes")[1].firstChild.getAttribute("href"), "http://localhost:4281");
  await q.close();
});

test("the home page's row, last: :8443 alone under SLL, no arrow, and its state; nothing to open, switch, rename or remove", { skip: SKIP }, async () => {
  const p = await openPage();
  const home = homeRow(p), cells = [...home.children];
  assert.equal([...p.$("services").querySelectorAll("tbody tr")].at(-1), home, "the table's last row");
  assert.equal(home.getAttribute("data-service"), null, "not a service");
  assert.deepEqual(cells.map((td) => td.textContent), ["Home page", "", "", ":8443", "", "", "●live", "", "", "", ""]);
  assert.deepEqual([1, 2, 4, 5, 7, 8, 9, 10].map((i) => cells[i].childNodes.length), [0, 0, 0, 0, 0, 0, 0, 0],
    "localhost, the arrow, On, WS, Process and the buttons' place blank: no node at all");
  assert.deepEqual(cells.slice(1, 4).map((td) => td.className), ["port-l", "port-arrow", "port-r"], "its port where SLL's are");
  assert.deepEqual([cells[0].querySelector(".svc-name").textContent, cells[6].className], ["Home page", "state state-live"]);
  assert.equal(home.querySelectorAll("button, input, a").length, 0, "no button, no switch, no link");
  await p.close();

  // Its state, whatever it is: waiting with why, off before it's ready; on the port the state gives it.
  const away = await openPage({ state: fixture("state/away.json") });
  assert.deepEqual([homeRow(away).children[6].className, homeRow(away).children[6].textContent],
    ["state state-waiting", "●waiting: the Mac isn't on a trusted network now"]);
  await away.close();
  const starting = await openPage({ state: fixture("state/starting.json") });
  assert.deepEqual([...starting.$("services").querySelectorAll("tbody tr")].map((tr) => [...tr.children].map((td) => td.textContent)),
    [["No service yet. Add a service lists the apps listening on this Mac: expose one on 127.0.0.1."],
      ["Home page", "", "", ":8443", "", "", "●off", "", "", "", ""]],
    "with no service: the line that says so, spanning the table, then the home page's row");
  assert.equal(starting.$("services").querySelector("tbody td").getAttribute("colspan"), "11");
  assert.equal([...starting.$("services").querySelectorAll("thead tr > *")].reduce((n, th) => n + Number(th.getAttribute("colspan") || 1), 0), 11,
    "as many columns as the head has");
  await starting.close();
  const s = fixture("state/desk.json");
  s.home.port = 9443;
  const moved = await openPage({ state: s });
  assert.equal(homeRow(moved).children[3].textContent, ":9443");
  await moved.close();
});

test("Process: pid:<pid> • <command> in three cells, so every row's • lands in one place; - when nothing listens; the home page's blank", { skip: SKIP }, async () => {
  const p = await openPage();
  assert.equal(procHead(p).textContent, "Process");
  for (const [id, pid, command] of [["notes", "2301", "node"], ["dashboard", "12588", "my-dev-server-1.17.1.darwin-arm64"], ["storybook", "961", "storybook"]]) {
    const [l, sep, r] = procOf(p, id);
    assert.deepEqual([l, sep, r].map((td) => td.className), ["proc-l", "proc-sep", "proc-r"], id);
    assert.deepEqual([...l.childNodes].map(shape), ["SPAN.proc-key|pid:", "SPAN.proc-pid|" + pid], id);
    assert.deepEqual([...sep.childNodes].map(shape), ["SPAN.|•"], id);
    assert.equal(sep.firstChild.getAttribute("aria-hidden"), "true", id + ": the bullet is drawn, not read");
    assert.deepEqual([...r.childNodes].map(shape), ["SPAN.proc-cmd|" + command], id);
    assert.equal(procText(p, id), "pid:" + pid + " • " + command);
  }
  // Who listens where, on each of the three cells.
  assert.deepEqual(procOf(p, "notes").map((td) => td.getAttribute("title")), Array(3).fill("node, pid 2301, listening on 127.0.0.1:4280"));
  assert.deepEqual(procOf(p, "storybook").map((td) => td.getAttribute("title")), Array(3).fill(
    "storybook, pid 961, listening on [::1]:16006 alone: Secure Localhost Loophole forwards to 127.0.0.1 only, so it can't reach it"),
  "on ::1 alone: localhost reaches it in a browser, SLL doesn't");
  // Nothing on Build Logs' port, though it's on: "-" in the bullet's place, nothing either side; the words for a screen
  // reader and in the tooltip, with when it was read. SLL's own listeners on 4290 at the trusted addresses don't count.
  const [l, sep, r] = procOf(p, "build-logs");
  assert.deepEqual([l.childNodes.length, r.childNodes.length], [0, 0]);
  assert.deepEqual([...sep.childNodes].map(shape), ["SPAN.proc-none|-", "SPAN.sr-only|nothing listening"]);
  assert.equal(sep.firstChild.getAttribute("aria-hidden"), "true");
  assert.equal(procText(p, "build-logs"), "-");
  assert.deepEqual(procOf(p, "build-logs").map((td) => td.getAttribute("title")), Array(3).fill("Nothing listens on localhost:4290 (read 08:00)"));
  assert.deepEqual([...homeRow(p).children].slice(7, 10).map((td) => [td.className, td.childNodes.length]),
    [["proc-l", 0], ["proc-sep", 0], ["proc-r", 0]], "the home page's: blank");

  // Aligned on the bullet: the pid's cell right-aligned and narrow, the bullet centred with no room of its own, the
  // command's left-aligned; one line each. "pid:" upright as the rules' keys are; the pid and the command italic.
  assert.match(declared("td.proc-l"), /width: 1%; text-align: right; padding-right: 4px/);
  assert.match(declared("td.proc-sep"), /width: 1%; text-align: center; padding-left: 0; padding-right: 0/);
  assert.match(declared("td.proc-r"), /text-align: left; padding-left: 4px/);
  for (const sel of ["td.proc-l", "td.proc-sep", "td.proc-r"]) assert.match(declared(sel), /white-space: nowrap/, sel);
  assert.equal(declared(".proc-key"), declared(".rule-key"), "pid: as the rules' keys");
  assert.doesNotMatch(declared(".proc-key"), /italic/);
  assert.match(declared(".proc-pid"), /font-style: italic; font-variant-numeric: tabular-nums/);
  assert.equal(declared(".proc-cmd"), declared(".proc-pid"));
  assert.equal(declared(".proc-pid").includes("min-width"), false, "no slot of a guessed width any more");
  await p.close();
});

test("the Process head: the word in the •'s cell, centred on it, Scan again beside it; each of the three cells names it as its header", { skip: SKIP }, async () => {
  const p = await openPage();
  const row = [...p.$("services").querySelectorAll("thead tr > *")];
  assert.deepEqual(row.map((c) => c.tagName + "." + c.className + "|" + c.textContent), [
    "TH.tight|Service", "TH.port-l|localhost", "TH.port-arrow|→", "TH.port-r|SLL", "TH.tight switch|On", "TH.tight switch|WS", "TH.|State",
    "TD.proc-l|", "TH.proc-sep proc-head|Process", "TD.proc-r|", "TH.|"], "three cells over Process's three, the word over the •");
  const th = procHead(p);
  assert.equal(row[8], th);
  assert.deepEqual([th.id, th.getAttribute("scope"), th.getAttribute("colspan")], ["services-process", "col", null]);
  assert.deepEqual([row[7].childNodes.length, row[9].childNodes.length], [0, 0], "the cells either side empty, and no header of their own");
  // The word in a box of no width; Scan again in the word's box, right after the word.
  assert.deepEqual([...th.childNodes].map(shape), ["SPAN.proc-anchor|Process"]);
  const anchor = th.firstChild, label = anchor.firstChild;
  assert.deepEqual([anchor.childNodes.length, label.className, [...label.childNodes].map((n) => (n.nodeType === 1 ? n.tagName + "." + n.className : "#" + n.textContent))],
    [1, "proc-label", ["#Process", "BUTTON.again"]]);
  assert.equal(label.lastChild, again(p));
  assert.deepEqual([again(p).getAttribute("aria-label"), again(p).getAttribute("title")], ["Scan again", "Scan again"], "its name and tooltip as before");
  // Each Process cell of every row, the home page's and the blank ones too, names the head as its header; no other cell.
  const named = [...p.$("services").querySelectorAll("tbody td[headers]")];
  assert.deepEqual(named, [...p.$("services").querySelectorAll("tbody tr[data-service], tbody tr[data-home]")].flatMap((tr) => [...tr.children].slice(7, 10)));
  assert.equal(named.length, 15);
  assert.ok(named.every((td) => td.getAttribute("headers") === "services-process"));
  await p.close();
  const q = await openPage({ answer: (req) => (req.url === "/api/v1/sockets" ? { status: 503, body: fixture("errors/no-sockets.json") } : undefined) });
  assert.ok(procOf(q, "notes").every((td) => td.getAttribute("headers") === "services-process"), "blank, before a scan is read");
  await q.close();

  // ui.css: the •'s cell the same in the head as in a row, centred, no padding; the word centred in a box of no width,
  // overflowing it equally both ways, so it neither widens the column nor moves the •; Scan again positioned just right
  // of the word, out of the centring; room in the pid's head cell for the word's left half when no pid is shown.
  assert.equal(declared("th.proc-sep"), declared("td.proc-sep"));
  assert.match(declared("th.proc-sep"), /width: 1%; text-align: center; padding-left: 0; padding-right: 0/);
  assert.equal(declared("th.proc-head .proc-anchor"), "display: inline-flex; justify-content: center; width: 0;");
  assert.equal(declared("th.proc-head .proc-label"), "flex: none; position: relative;");
  assert.match(declared("th.proc-head button.again"), /^position: absolute; left: 100%; top: /);
  assert.match(declared("thead td.proc-l::before"), /content: ""; display: inline-block; width: 2.5em/);
});

test("every head and every cell of a row on one line, the name, the state and the buttons too; the lines across the table wrap", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/troubles.json") });
  const t = p.$("services");
  assert.equal(t.className, "services");
  assert.equal(declared("table.services th"), "white-space: nowrap;");
  assert.equal(declared("table.services td"), "white-space: nowrap;");
  // But a listener's issue, and the line for no service, spanning the table: those wrap, rather than widen it.
  const issues = [...t.querySelectorAll("tr.issues-row")];
  assert.equal(issues.length, 2, "Notes's failed listener, Build Logs' held one");
  assert.ok(issues.every((tr) => tr.children.length === 1 && tr.firstChild.getAttribute("colspan") === "11"));
  assert.equal(declared("table.services tr.issues-row td"), "white-space: normal;");
  assert.equal(declared("table.services td.note"), "white-space: normal;");
  await p.close();
  const starting = await openPage({ state: fixture("state/starting.json") });
  assert.deepEqual([...starting.$("services").querySelectorAll("tbody td[colspan]")].map((td) => td.className), ["dim note"]);
  await starting.close();
  // Nothing turns wrapping back on inside a row: no rule for the table's cells or what's in them lets a line break.
  const inside = /\b(svc|svc-name|port-l|port-arrow|port-r|proc-[a-z]+|state[a-z-]*|dot|switch|tight|actions|again|icon|button-icon)\b/;
  const lax = cssRules().filter((r) => inside.test(r.selector) && /white-space: (normal|pre-wrap|pre-line)|overflow-wrap|word-break/.test(r.body));
  assert.deepEqual(lax.map((r) => r.selector), [], "no wrapping box for a long name any more");
  assert.equal(declared("td.svc .svc-name"), "");
});

test("when the table doesn't fit, the command alone gives way: cut with an ellipsis, a few characters at least, whole in its tooltip; then it scrolls", { skip: SKIP }, async () => {
  // The command's cell takes what the others leave (width 100%, max-width 0, so its text asks for no room of its own),
  // and ends in an ellipsis; never under 6 characters and its padding.
  const cmd = declared("td.proc-r");
  for (const d of ["width: 100%", "max-width: 0", "min-width: calc(6ch + 12px)", "overflow: hidden", "text-overflow: ellipsis", "white-space: nowrap"]) {
    assert.ok(cmd.includes(d), d);
  }
  // The command's cell alone: no other cell of any table is cut, nor takes the room left over (the sockets pop-up's
  // lines are cut as before, by their own rules).
  const rules = cssRules();
  assert.deepEqual(rules.filter((r) => /text-overflow: ellipsis/.test(r.body) && !/^\.(tl|tree-head)\b/.test(r.selector)).map((r) => r.selector), ["td.proc-r"]);
  assert.deepEqual(rules.filter((r) => /^(td|th)(\.[\w-]+)*$/.test(r.selector) && /(^|; )(max-)?width: (100%|0)/.test(r.body)).map((r) => r.selector),
    ["td.proc-r"]);
  for (const sel of ["td.proc-l", "td.proc-sep"]) assert.doesNotMatch(declared(sel), /overflow|ellipsis|max-width/, sel + ": the pid and the • never cut");
  // Past the command's least, the table scrolls sideways in its card.
  const p = await openPage();
  assert.equal(p.$("services").parentElement.className, "scroll");
  assert.match(declared(".scroll"), /overflow-x: auto/);
  // The DOM holds the command whole; its tooltip says it whole, with what it said before.
  const [l, sep, r] = procOf(p, "dashboard");
  assert.deepEqual([r.textContent, r.querySelector(".proc-cmd").textContent], ["my-dev-server-1.17.1.darwin-arm64", "my-dev-server-1.17.1.darwin-arm64"]);
  assert.equal(r.getAttribute("title"), "my-dev-server-1.17.1.darwin-arm64, pid 12588, listening on 127.0.0.1:5173");
  assert.deepEqual([l.getAttribute("title"), sep.getAttribute("title")], [r.getAttribute("title"), r.getAttribute("title")]);
  await p.close();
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

test("State: a coloured dot and a word or two; live green and no backend amber, both bold; waiting and off grey; the dot decorative", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.services[2].enabled = true;
  s.services[2].state = { state: "waiting", reason: "no certificate yet" };
  const p = await openPage({ state: s });
  assert.deepEqual(["notes", "build-logs", "dashboard", "storybook"].map((id) => [stateOf(p, id).className, [...stateOf(p, id).childNodes].map(shape)]), [
    ["state state-live", ["SPAN.dot|●", "#live"]],
    ["state state-nobackend", ["SPAN.dot|●", "#no backend"]],
    ["state state-waiting", ["SPAN.dot|●", "#waiting: no certificate yet"]],
    ["state state-off", ["SPAN.dot|●", "#off"]],
  ]);
  assert.ok([...p.$("services").querySelectorAll("td.state .dot")].every((d) => d.getAttribute("aria-hidden") === "true"), "the word carries the meaning");
  assert.deepEqual([homeRow(p).children[6].className, homeRow(p).children[6].textContent], ["state state-live", "●live"]);
  assert.deepEqual(["notes", "dashboard", "storybook"].map((id) => stateOf(p, id).getAttribute("title")), [null, null, null], "no tooltip but no backend's");
  await p.close();

  // The colours: the dot and the word share the cell's; the page's own green and amber, defined for both themes.
  assert.equal(declared(".state-live"), "color: var(--ok); font-weight: 600;");
  assert.equal(declared(".state-nobackend"), "color: var(--wait); font-weight: 600;");
  assert.equal(declared(".state-waiting"), "color: var(--dim);");
  assert.equal(declared(".state-off"), "color: var(--dim);");
  assert.doesNotMatch(declared(".state .dot"), /color/, "the dot in its word's colour");
  for (const v of ["--ok", "--wait", "--dim"]) assert.equal(themed(v).length, 2, v + ": light and dark");
  assert.deepEqual(themed("--wait"), ["#9a6700", "#f0b429"], "amber, readable on white and on the dark card");
});

test("the model: no backend by the newer of the page's scan and the daemon's last connect; never when off or waiting", () => {
  const scan = fixture("sockets/desk.json"), empty = { ...scan, groups: [] };
  const T = NOW, at = (/** @type {number} */ ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  /** A service on `port`, live unless said otherwise, with its last connect if given. @param {number} port
   * @param {Record<string, any>} [o] */
  const svc = (port, o = {}) => ({ id: "x", name: "X", port, enabled: true, websocket: false, state: { state: "live", addresses: ["10.20.30.15"] }, ...o });
  /** @param {any} v @param {any} data @param {number | null} [when] */
  const word = (v, data, when = T) => serviceState(v, data === null ? null : { data, at: when }).word;

  // Neither source: live, as the daemon says.
  assert.deepEqual(serviceState(svc(4280), null), { word: "live", cls: "state-live", title: null });
  assert.equal(backendVerdict(svc(4280), { data: null, at: null }), null, "a scan not read yet says nothing");
  // (a) The scan alone: someone on 127.0.0.1 or every address is live; nobody, or ::1 alone, isn't.
  assert.equal(word(svc(4280), scan), "live");
  assert.equal(word(svc(5000), scan), "live", "every address, dual-stack: 127.0.0.1 reaches it");
  assert.deepEqual(serviceState(svc(4290), { data: scan, at: T }), { word: "no backend", cls: "state-nobackend",
    title: "SLL is live for this service, but nothing listens on 127.0.0.1:4290 (scan read 08:00)" });
  assert.equal(serviceState(svc(16006), { data: scan, at: T }).title, "storybook listens on ::1 only; SLL forwards to 127.0.0.1 (scan read 08:00)");
  const six = { groups: [{ subgroups: [{ sockets: [{ address: "*", binding: "wildcard", count: 1, family: "6", own: false, pid: 4, pinned: false,
    port: 7000, process: "any6", proto: "tcp" }] }] }] };
  assert.equal(serviceState(svc(7000), { data: six, at: T }).title, "any6 listens on IPv6 only; SLL forwards to 127.0.0.1 (scan read 08:00)");
  // (b) The daemon's last connect alone.
  const failed = (/** @type {number} */ ms) => ({ connect: "failed", at: at(ms) }), ok = (/** @type {number} */ ms) => ({ connect: "ok", at: at(ms) });
  assert.deepEqual(serviceState(svc(4280, { backend: failed(T) }), null), { word: "no backend", cls: "state-nobackend",
    title: "SLL is live for this service, but a device's request couldn't connect to 127.0.0.1:4280 at 08:00" });
  assert.equal(word(svc(4290, { backend: ok(T) }), null), "live");
  // Both: the newer decides, either way round; a tie goes to the scan.
  assert.equal(word(svc(4280, { backend: failed(T + 60000) }), scan), "no backend", "died after the scan: a device's request found nobody");
  assert.equal(word(svc(4280, { backend: failed(T - 60000) }), scan), "live", "back since: the scan found it");
  assert.equal(word(svc(4290, { backend: ok(T + 60000) }), scan), "live", "came back after the scan: a device's request connected");
  assert.equal(word(svc(4290, { backend: ok(T - 60000) }), scan), "no backend", "gone since: the scan found nobody");
  assert.equal(word(svc(4280, { backend: failed(T) }), scan), "live", "the same second: the scan's");
  assert.equal(backendVerdict(svc(4280, { backend: failed(T + 1000) }), { data: scan, at: T })?.source, "connect");
  assert.equal(backendVerdict(svc(4280, { backend: failed(T - 1000) }), { data: scan, at: T })?.source, "scan");
  assert.equal(word(svc(4280, { backend: ok(T + 1000) }), empty), "live");
  // Off and waiting are the daemon's, whatever either source says; the home page is always the daemon's.
  assert.equal(word(svc(4290, { enabled: false, state: { state: "off" }, backend: failed(T + 60000) }), empty), "off");
  assert.equal(word(svc(4290, { state: { state: "waiting", reason: "why" }, backend: failed(T + 60000) }), empty), "waiting: why");
  assert.deepEqual(stateWords({ state: "live", addresses: [] }), { word: "live", cls: "state-live", title: null });
  assert.equal(stateWords({ state: "waiting" }).word, "waiting: why isn't known");
  assert.equal(noBackendWhy(4290, { source: "scan", at: T + 3 * 60000, answers: false, listener: null }),
    "SLL is live for this service, but nothing listens on 127.0.0.1:4290 (scan read 08:03)");
});

test("no backend on the page: from the scan at load; a backend that dies after it, on the next poll; one that comes back; never when off", { skip: SKIP }, async () => {
  const state = fixture("state/desk.json");
  const p = await openPage({ state: () => state });
  // At load: Build Logs is on and SLL listens for it, but its app isn't running (the scan, newer than its last connect).
  assert.deepEqual([stateOf(p, "build-logs").textContent, stateOf(p, "build-logs").getAttribute("title")],
    ["●no backend", "SLL is live for this service, but nothing listens on 127.0.0.1:4290 (scan read 08:00)"]);
  assert.equal(stateOf(p, "notes").textContent, "●live", "Notes's app answered the scan");
  const n = p.requests.length;

  // Notes's app dies after the scan: a device's request can't connect at 08:01, and the next poll says so. No scan.
  p.setNow(NOW + 90000);
  state.services[0].backend = { connect: "failed", at: "2026-12-24T08:01:00Z" };
  await p.tick(3000);
  assert.deepEqual([stateOf(p, "notes").textContent, stateOf(p, "notes").getAttribute("title")],
    ["●no backend", "SLL is live for this service, but a device's request couldn't connect to 127.0.0.1:4280 at 08:01"]);
  assert.equal(procText(p, "notes"), "pid:2301 • node", "Process is the scan's, which is older: it stays till the next scan");
  // Build Logs' app comes back: a device's request connects at 08:01, and the next poll says it's live. No scan.
  state.services[1].backend = { connect: "ok", at: "2026-12-24T08:01:00Z" };
  await p.tick(3000);
  assert.equal(stateOf(p, "build-logs").textContent, "●live");
  assert.equal(stateOf(p, "build-logs").getAttribute("title"), null);
  assert.deepEqual(since(p, n), ["GET /api/v1/state", "GET /api/v1/state"], "the poll only: never a scan on it");

  // Scan again at 08:02: Notes's app is back, Build Logs' isn't there any more; the scan is newer than both connects.
  p.setNow(NOW + 120000);
  click(p.window, again(p));
  await p.quiet();
  assert.deepEqual([stateOf(p, "notes").textContent, stateOf(p, "build-logs").textContent], ["●live", "●no backend"]);
  assert.equal(stateOf(p, "build-logs").getAttribute("title"), "SLL is live for this service, but nothing listens on 127.0.0.1:4290 (scan read 08:02)");

  // Off: never no backend, whatever was found.
  state.services[2].backend = { connect: "failed", at: "2026-12-24T08:05:00Z" };
  state.services[0].enabled = false;
  state.services[0].state = { state: "off" };
  await p.tick(3000);
  assert.deepEqual(["notes", "dashboard", "storybook"].map((id) => stateOf(p, id).textContent), ["●off", "●off", "●off"]);
  await p.close();

  // Before the first scan is read (it failed), the daemon's last connect alone decides: Build Logs' failed at 07:59.
  const q = await openPage({ answer: (req) => (req.url === "/api/v1/sockets" ? { status: 503, body: fixture("errors/no-sockets.json") } : undefined) });
  assert.deepEqual([stateOf(q, "notes").textContent, stateOf(q, "build-logs").textContent], ["●live", "●no backend"]);
  assert.equal(stateOf(q, "build-logs").getAttribute("title"), "SLL is live for this service, but a device's request couldn't connect to 127.0.0.1:4290 at 07:59");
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
  await change(() => flip(p, "service-websocket|build-logs"), "/api/v1/services/build-logs");
  await change(() => { click(p.window, p.page.store.controls.get("service-rename|build-logs")); typeName(p, "Logs"); submitName(p); },
    "/api/v1/services/build-logs");
  p.window.confirm = () => true;
  await change(() => click(p.window, p.page.store.controls.get("service-remove|dashboard")), "/api/v1/services/dashboard/remove");
  assert.deepEqual(scans(p), [6, 6]);

  // Added with Expose: the pop-up's fresh scan, and the Process column's.
  click(p.window, p.$("add-service"));
  await p.quiet();
  assert.deepEqual(scans(p), [7, 6], "the pop-up's own scan as it opens");
  click(p.window, p.page.store.controls.get("expose|127.0.0.1|5174"));
  await p.quiet();
  click(p.window, [...p.$("expose-body").querySelectorAll("button")].find((b) => b.textContent === "Expose"));
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/services", body: { name: "vite", port: 5174 } });
  assert.deepEqual(scans(p), [9, 7], "one for the pop-up, one for Process");
  click(p.window, p.$("sockets-close"));
  await p.quiet();

  // Refused, or the same name: nothing changed, so no scan.
  reply = { status: 422, body: fixture("errors/invalid.json") };
  let n = p.requests.length;
  flip(p, "service-enabled|notes");
  await p.quiet();
  assert.deepEqual(since(p, n), ["POST /api/v1/services/notes", "GET /api/v1/state"]);
  reply = undefined;
  await rename(p, p.page.store.controls.get("service-rename|notes"), "Notes");
  assert.deepEqual(since(p, n).length, 2, "the same name: nothing sent, nothing scanned");
  click(p.window, p.$("rename-cancel"));

  // Scan again: a scan, and nothing else; disabled while it's out, focus kept through the redraw.
  n = p.requests.length;
  const button = again(p);
  assert.deepEqual([button.tagName, button.getAttribute("title"), button.getAttribute("aria-label"), button.textContent, button.disabled],
    ["BUTTON", "Scan again", "Scan again", "", false]);
  assert.equal(button.closest("th"), procHead(p), "in the Process column's head");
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
  assert.equal(procHead(p).getAttribute("title"), "read 08:00", "the page's clock at the answer, 24-hour, local");
  assert.equal(procHead(p).className, "proc-sep proc-head");
  p.setNow(NOW + 5 * 60000);
  click(p.window, again(p));
  await p.quiet();
  assert.equal(procHead(p).getAttribute("title"), "read 08:05");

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
  assert.equal(procText(p, "notes"), "pid:2301 • node", "the late answer is dropped: nothing redrawn from it");
  assert.equal(procHead(p).getAttribute("title"), "read 08:05");
  p.setNow(NOW + 7 * 60000);
  held[1]({ status: 200, body: empty });
  await p.quiet();
  assert.equal(procText(p, "notes"), "-", "the newer one's drawn");
  assert.equal(procHead(p).getAttribute("title"), "read 08:07");
  assert.equal(again(p).disabled, false);

  // Failed: what was read stays, and the head says why, in the waiting colour.
  mode = "503";
  click(p.window, again(p));
  await p.quiet();
  assert.equal(procHead(p).getAttribute("title"),
    "read 08:07; the last scan failed: the listening sockets can't be read: the socket scan didn't finish within 10 s");
  assert.equal(procHead(p).className, "proc-sep proc-head warn");
  assert.equal(procText(p, "build-logs"), "-", "what was read stays");
  mode = "down";
  click(p.window, again(p));
  await p.quiet();
  assert.equal(procHead(p).getAttribute("title"), "read 08:07; the last scan failed: Load failed");
  mode = "ok";
  p.setNow(NOW + 9 * 60000);
  click(p.window, again(p));
  await p.quiet();
  assert.deepEqual([procHead(p).getAttribute("title"), procHead(p).className], ["read 08:09", "proc-sep proc-head"]);
  assert.equal(procText(p, "notes"), "pid:2301 • node");
  await p.close();

  // Failed at load: nothing read, so the cells are blank, and the head says why.
  const q = await openPage({ answer: (req) => (req.url === "/api/v1/sockets" ? { status: 503, body: fixture("errors/no-sockets.json") } : undefined) });
  assert.equal(procHead(q).getAttribute("title"),
    "the last scan failed: the listening sockets can't be read: the socket scan didn't finish within 10 s");
  assert.deepEqual(["notes", "build-logs", "dashboard", "storybook"].map((id) => procOf(q, id).map((td) => td.childNodes.length)),
    Array(4).fill([0, 0, 0]));
  await q.close();
});
