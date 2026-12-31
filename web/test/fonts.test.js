// @ts-check
// The stylesheets (docs/DESIGN.md 8). One font family across the page and the device pages: no rule sets a monospace or
// code font, not even by leaving a pre to the browser's own. On the page itself an address, a port, a date and a
// fingerprint are upright, their digits one width; in the denser places (a certificate's All details, the sockets pop-up,
// the log) what a code font used to set apart is italic too. The colours: every one defined for light and for dark, and
// text readable on what it's on, in both. The Services table on one line a row, scrolling in its card. Switches drawn from
// checkboxes, with the browser's own where colours are forced. New in SLL.

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { click, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { renameDialog } from "./lib/rename.js";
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

/** The page's colours by name, light then dark. @returns {Record<string, string>[]} */
function themes() {
  const css = readFileSync(join(WEB, "ui/ui.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  return [...css.matchAll(/:root\s*\{([^}]*)\}/g)].map((m) => Object.fromEntries([...m[1].matchAll(/(--[a-z-]+):\s*([^;]+);/g)].map((v) => [v[1], v[2].trim()])));
}

/** WCAG's contrast ratio of two #rrggbb or #rgb colours. @param {string} a @param {string} b */
function contrast(a, b) {
  /** @param {string} hex */
  const lum = (hex) => {
    const h = hex.length === 4 ? hex.slice(1).split("").map((c) => c + c).join("") : hex.slice(1);
    const [r, g, bl] = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255)
      .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  };
  const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m);
  return (x + 0.05) / (y + 0.05);
}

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

test("a pre takes the page's font: left alone, the browser would give it a code font", () => {
  assert.match(declared(PAGE, "pre"), /font-family: inherit/);
});

test("digits one width: upright on the page, italic in the denser places", () => {
  for (const sel of ["td", ".num-text", ".field-value", ".fp", "a.cert-link", ".fingerprint-whole", "dl.kv dd"]) {
    assert.match(declared(PAGE, sel), /font-variant-numeric: tabular-nums/, sel);
    assert.doesNotMatch(declared(PAGE, sel), /italic/, sel);
  }
  for (const sel of [".value", "pre", ".tl .port", ".tl .proto", ".tl .bind", ".tl .addr", ".tl .label.value", ".tl .pid", ".tl .n", ".tl .times",
    ".tl .reach", ".tree-head .n"]) {
    assert.match(declared(PAGE, sel), /font-style: italic/, sel);
    assert.match(declared(PAGE, sel), /font-variant-numeric: tabular-nums/, sel);
  }
  assert.match(declared(DEVICE, ".fp"), /font-style:italic;font-variant-numeric:tabular-nums/);
});

test("on the page: no element in a monospace class, in any state, the pop-ups included", { skip: SKIP }, async () => {
  for (const name of STATES) {
    const p = await openPage({ state: fixture("state/" + name + ".json") });
    assert.equal(p.document.querySelectorAll(".mono").length, 0, name);
    await p.close();
  }
  const p = await openPage();
  click(p.window, p.$("cas").querySelector("a.cert-link"));
  await p.quiet();
  const body = p.$("cert-body");
  assert.ok(body.querySelectorAll("dd.value").length >= 6, "the serial, the keys, the signature, the fingerprints");
  assert.ok([...body.querySelectorAll(".oid")].every((e) => e.classList.contains("value")));
  await p.close();
});

test("the colours: the same names in light and dark, each used; text readable on what it's on in both", () => {
  const [light, dark, ...more] = themes();
  assert.equal(more.length, 0);
  assert.deepEqual(Object.keys(light).sort(), Object.keys(dark).sort());
  const css = readFileSync(join(WEB, "ui/ui.css"), "utf8"), used = new Set([...css.matchAll(/var\((--[a-z-]+)\)/g)].map((m) => m[1]));
  assert.deepEqual([...used].sort(), Object.keys(light).sort(), "none undefined, none unused");
  /** Text on its ground, 4.5:1. @type {[string, string][]} */
  const text = [["fg", "bg"], ["fg", "card"], ["fg", "soft"], ["fg", "good-bg"], ["dim", "bg"], ["dim", "card"], ["dim", "soft"], ["dim", "good-bg"], ["dim", "good-off"],
    ["accent", "card"], ["accent", "good-bg"], ["accent", "soft"], ["on-accent", "accent"], ["ok", "card"], ["wait", "card"], ["wait", "good-bg"], ["wait", "soft"],
    ["err", "card"], ["err", "good-bg"], ["ok-fg", "ok-bg"], ["wait-fg", "wait-bg"], ["fg", "wait-bg"], ["err-fg", "err-bg"], ["idle-fg", "idle-bg"],
    ["bar-fg", "bar-bg"], ["bar-dim", "bar-bg"], ["own-fg", "own-bg"]];
  /** Marks and controls, 3:1. @type {[string, string][]} */
  const marks = [["control", "card"], ["badge-fg", "badge-bg"], ["badge-fg", "badge-idle"], ["switch-on", "card"], ["switch-off", "card"], ["switch-on", "good-bg"], ["wait-mark", "wait-bg"]];
  for (const [name, t] of /** @type {[string, Record<string, string>][]} */ ([["light", light], ["dark", dark]])) {
    const low = [...text.map((x) => /** @type {const} */ ([...x, 4.5])), ...marks.map((x) => /** @type {const} */ ([...x, 3]))]
      .map(([a, b, least]) => ({ a, b, least, is: contrast(t["--" + a], t["--" + b]) })).filter((x) => x.is < x.least);
    assert.deepEqual(low.map((x) => x.a + " on " + x.b + ": " + x.is.toFixed(2) + " < " + x.least), [], name);
  }
});

test("the Services table: a row on one line, but the lines across it; wider than its card, it scrolls inside it", { skip: SKIP }, async () => {
  assert.match(declared(PAGE, "table.services td"), /white-space: nowrap/);
  assert.match(declared(PAGE, "table.services tr.issues-row td"), /white-space: normal/);
  assert.match(declared(PAGE, "table.services td.note"), /white-space: normal/);
  assert.match(declared(PAGE, ".scroll"), /position: relative; overflow-x: auto/, "positioned, so what's hidden for a screen reader scrolls with it and never widens the page");
  const p = await openPage();
  assert.equal(p.$("services").parentElement.className, "scroll");
  await p.close();
});

test("a switch is a checkbox drawn as one; the browser's own where colours are forced", () => {
  assert.match(declared(PAGE, "input.sw"), /appearance: none[\s\S]*appearance: auto/, "the drawn one, then the forced-colors rule's");
  assert.match(readFileSync(join(WEB, "ui/ui.css"), "utf8"), /@media \(forced-colors: active\) \{ input\.sw/);
  assert.match(declared(PAGE, "input.sw:checked"), /var\(--switch-on\)[\s\S]*right center/, "on: green, and its knob at the other end, not by colour alone");
  assert.match(declared(PAGE, "input:focus-visible"), /outline: 3px solid var\(--accent\)/);
});
