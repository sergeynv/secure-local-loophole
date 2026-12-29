// @ts-check
// Space and one font family, in the DOM tier (docs/DESIGN.md 8). The Services table: the ports in three cells, localhost,
// the arrow and SLL, each as narrow as what's in it; the WebSocket column headed "WS", "WebSocket" its tooltip and accessible name,
// it and On as narrow as their switches; the Service cell the name alone,
// its id in the name's tooltip ("id: notes") and in the Rename prompt, a long name on one line, as every value of the
// table is (test/services-table.test.js). One font family across the page and the device pages: no rule sets a monospace or code font, and what one
// used to set apart (addresses, subnets, ports, ids, fingerprints, the certificate pop-up's values, the sockets' values,
// the log, the PEM) is italic, its digits one width; but the Services table's ports, upright, their digits one width.
// New in SLL.

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { click, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture, STATES, WEB } from "./fixtures.js";

/** A stylesheet's rules, comments left out: each selector of a rule, with the rule's declarations, @media blocks'
 * included. @param {string} path under web/ @returns {{selector: string, body: string}[]} */
function rulesOf(path) {
  const css = readFileSync(join(WEB, path), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/@media[^{]*\{/g, "");
  return [...css.matchAll(/([^{}]+)\{([^}]*)\}/g)]
    .flatMap((m) => m[1].split(",").map((s) => ({ selector: s.trim().replace(/\s+/g, " "), body: m[2].trim() })));
}

const PAGE = rulesOf("ui/ui.css"), DEVICE = rulesOf("device/style.css");

/** The declarations of the rules with exactly this selector. @param {{selector: string, body: string}[]} rules
 * @param {string} selector */
const declared = (rules, selector) => rules.filter((r) => r.selector === selector).map((r) => r.body).join("; ");

/** A Services row's cells. @param {any} p @param {string} id */
const rowOf = (p, id) => [...p.$("services").querySelector("[data-service='" + id + "']").children];

test("the Services table: localhost → SLL in three narrow cells; WS, its tooltip and name WebSocket; On and WS as narrow as their switches", { skip: SKIP }, async () => {
  const p = await openPage();
  const head = [...p.$("services").querySelectorAll("thead th")];
  assert.deepEqual(head.map((th) => th.textContent), ["Service", "localhost", "→", "SLL", "On", "WS", "State", "Process", ""]);
  const ws = head[5];
  assert.deepEqual([ws.getAttribute("title"), ws.getAttribute("aria-label")], ["WebSocket", "WebSocket"]);
  assert.deepEqual(head.map((th) => th.className), ["tight", "port-l", "port-arrow", "port-r", "tight switch", "tight switch", "", "proc-sep proc-head", ""]);
  for (const id of ["notes", "build-logs", "dashboard", "storybook"]) {
    const cells = rowOf(p, id);
    assert.deepEqual(cells.slice(0, 7).map((td) => td.className),
      ["tight svc", "port-l", "port-arrow", "port-r", "tight switch", "tight switch", "state " + (id === "notes" ? "state-live" : id === "build-logs" ? "state-nobackend" : "state-off")], id);
    assert.deepEqual(cells.slice(4, 6).map((td) => [td.children.length, td.firstChild.getAttribute("type")]), [[1, "checkbox"], [1, "checkbox"]]);
  }
  assert.equal(rowOf(p, "build-logs")[5].firstChild.getAttribute("aria-label"), "WebSocket: Build Logs", "the switch still says what it is");
  // As narrow as what's in them: a 1% column that doesn't wrap, the switch centred under its head; the ports' three too.
  assert.match(declared(PAGE, "th.tight"), /width: 1%; white-space: nowrap/);
  assert.equal(declared(PAGE, "th.tight"), declared(PAGE, "td.tight"));
  assert.match(declared(PAGE, "th.switch"), /text-align: center/);
  for (const sel of ["th.port-l", "td.port-l", "th.port-arrow", "td.port-arrow", "th.port-r", "td.port-r"]) {
    assert.match(declared(PAGE, sel), /width: 1%; white-space: nowrap/, sel);
  }
  await p.close();
});

test("the Service cell: the name alone, its id in its tooltip and the Rename prompt; a long name on one line", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.services[0].name = "Team Projects Dashboard With a Very Long Name";
  const p = await openPage({ state: s });
  for (const v of s.services) {
    const cell = rowOf(p, v.id)[0];
    assert.equal(cell.textContent, v.name, v.id + ": no id in view");
    assert.deepEqual([...cell.children].map((e) => e.className + "|" + e.getAttribute("title")), ["svc-name|id: " + v.id]);
  }
  assert.ok(!p.text("services").includes("build-logs"), "the id only in the tooltip");
  /** @type {[string, string][]} */
  const asked = [];
  p.window.prompt = (/** @type {string} */ q, /** @type {string} */ value) => { asked.push([q, value]); return null; };
  click(p.window, p.page.store.controls.get("service-rename|build-logs"));
  assert.deepEqual(asked, [["A new name for Build Logs (id: build-logs, which stays):", "Build Logs"]], "the id, visible when renaming");
  // A long name on one line: no box of its own to wrap in any more; the cell a tight one, as narrow as the name, which
  // doesn't wrap; the command gives way instead.
  assert.deepEqual([rowOf(p, "notes")[0].className, rowOf(p, "notes")[0].textContent], ["tight svc", "Team Projects Dashboard With a Very Long Name"]);
  assert.equal(declared(PAGE, "td.svc .svc-name"), "", "no wrapping box");
  assert.ok(!PAGE.some((r) => /svc-name/.test(r.selector) && /white-space: normal|max-width/.test(r.body)));
  assert.match(declared(PAGE, "td.tight"), /white-space: nowrap/);
  await p.close();
});

test("one font family: no rule of the page or the device pages sets a monospace or code font", () => {
  const code = /monospace|ui-monospace|SFMono|SF Mono|Menlo|Monaco|Consolas|Courier|Lucida Console|\bcode\b/i;
  /** @type {[string, {selector: string, body: string}[]][]} */
  const sheets = [["ui/ui.css", PAGE], ["device/style.css", DEVICE]];
  for (const [name, rules] of sheets) {
    const bad = rules.filter((r) => code.test(r.body));
    assert.deepEqual(bad.map((r) => r.selector + " { " + r.body + " }"), [], name);
    // Every family a rule names is the page's own.
    for (const r of rules) {
      const family = /font-family:\s*([^;]+)/.exec(r.body)?.[1] ?? /(?:^|;)\s*font:[^;]*?\d+px(?:\/[\d.]+(?:px)?)?\s+([^;]+)/.exec(r.body)?.[1];
      if (family) assert.match(family.trim(), /^(system-ui, ?sans-serif|inherit)$/, name + ": " + r.selector);
    }
  }
  // And no page module or markup asks for one: no code element, no monospace class.
  /** @param {string} dir @returns {string[]} */
  const files = (dir) => readdirSync(join(WEB, dir), { recursive: true, encoding: "utf8" })
    .filter((f) => /\.(js|html)$/.test(f)).map((f) => join(dir, f));
  for (const f of [...files("ui"), ...files("device")]) {
    const text = readFileSync(join(WEB, f), "utf8");
    assert.doesNotMatch(text, /\bmono\b|<code|<kbd|<samp|<tt\b|monospace/, f);
  }
});

test("what a code font set apart is italic, its digits one width: values, fingerprints, the log and PEM, the sockets' values, the device pages' fingerprint", () => {
  for (const sel of [".value", "pre", ".fp", ".rule-value", ".proc-pid", ".proc-cmd", ".tl .port", ".tl .proto", ".tl .bind", ".tl .addr", ".tl .label.value", ".tl .pid",
    ".tl .n", ".tl .times", ".tl .reach", ".tree-head .n"]) {
    assert.match(declared(PAGE, sel), /font-style: italic/, sel);
    assert.match(declared(PAGE, sel), /font-variant-numeric: tabular-nums/, sel);
  }
  assert.match(declared(PAGE, "td"), /font-variant-numeric: tabular-nums/, "every cell's digits one width: dates, ports, addresses");
  assert.match(declared(PAGE, "dl.kv dd"), /font-variant-numeric: tabular-nums/, "the certificate pop-up's values too");
  assert.match(declared(PAGE, ".fp a.cert-link"), /text-decoration: none/, "a fingerprint's link as before: no underline through its groups");
  assert.match(declared(DEVICE, ".fp"), /font-style:italic;font-variant-numeric:tabular-nums/);
});

test("on the page: no element in a monospace class, in any state, the pop-ups included; the values in the italic one", { skip: SKIP }, async () => {
  for (const name of STATES) {
    const p = await openPage({ state: fixture("state/" + name + ".json") });
    assert.equal(p.document.querySelectorAll(".mono").length, 0, name);
    await p.close();
  }
  const p = await openPage();
  /** Each element's text with the value class in a part of the page. @param {any} root */
  const values = (root) => [...root.querySelectorAll(".value")].map((e) => e.textContent);
  assert.deepEqual(values(p.$("services")), [], "the ports upright now, the pids and commands italic by their own classes");
  assert.deepEqual([...p.$("services").querySelectorAll(".proc-pid, .proc-cmd")].map((e) => e.textContent),
    ["2301", "node", "12588", "my-dev-server-1.17.1.darwin-arm64", "961", "storybook"], "the pids and the commands");
  assert.deepEqual(values(p.$("live-at")), ["10.20.30.15", "10.20.30.0/23", "10.20.40.15", "10.20.40.0/23"], "the addresses, the subnets");
  assert.deepEqual(values(p.$("interfaces")), ["10.20.30.15/23", "10.20.40.15/23"]);
  assert.deepEqual(values(p.$("cas")), ["10.20.30.0/23, 10.20.40.0/23", "10.20.30.15", "10.20.40.15"], "the CA's names, its certificate's addresses");
  assert.deepEqual([...p.$("cas").querySelectorAll(".fp")].map((e) => e.textContent.slice(0, 4)), ["B8D2", "41F7"]);
  assert.deepEqual([...p.$("devices").querySelectorAll("td.fp")].map((e) => e.textContent), ["3C9E 3C9E 3C9E 3C9E", "7A41 7A41 7A41 7A41"]);

  // The certificate pop-up: its hex, its names, its OIDs.
  click(p.window, p.$("cas").querySelector("a.cert-link"));
  await p.quiet();
  const body = p.$("cert-body");
  assert.ok(body.querySelectorAll("dd.value").length >= 6, "the serial, the keys, the signature, the fingerprints");
  assert.ok([...body.querySelectorAll(".oid")].every((e) => e.classList.contains("value")));
  assert.equal(body.querySelector("pre.pem-text").tagName, "PRE", "the PEM: a pre, italic like every pre");
  assert.equal(p.$("cert-dialog").querySelectorAll(".mono").length, 0);
  p.$("cert-close").click();
  await p.quiet();

  // The sockets pop-up: its lines in the page's font, its values in the italic classes.
  click(p.window, p.$("add-service"));
  await p.quiet();
  const tree = p.$("sockets-tree");
  assert.ok(tree.querySelectorAll(".tl .port").length > 0 && tree.querySelectorAll(".tl .addr").length > 0);
  assert.equal(p.$("sockets-dialog").querySelectorAll(".mono").length, 0);
  await p.close();
});
