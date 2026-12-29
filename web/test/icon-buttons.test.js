// @ts-check
// Rename and Remove as square icon buttons, in the DOM tier (docs/DESIGN.md 8): the Services' rows, the trust rules' and
// the devices', the same two actions drawn alike by lib/dom.js's iconButton. No visible text: an icon, an inline SVG in
// currentColor hidden from a screen reader (a pencil on a line, a bin); "Rename <name>" and "Remove <name>" (a rule's
// id) to a screen reader, "Rename" and "Remove" as the tooltips, but a device's Remove, which doesn't ask, says so. Square, the height of a text button, a small gap between them;
// Rename white (the dark theme's button surface) with the blue outline and icon; Remove red with a white icon in both
// themes, a red that white reads on; hover, press, focus and disabled. Rename opens the Rename dialog; Remove does what it
// did. Every other button keeps its words. New in SLL.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { click, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { rename, renameDialog } from "./lib/rename.js";
import { fixture, WEB } from "./fixtures.js";
import { ICONS } from "../ui/lib/dom.js";

const CSS = readFileSync(join(WEB, "ui/ui.css"), "utf8");

/** The declarations of ui.css's rules with exactly this selector, comments left out, on one line.
 * @param {string} selector */
function declared(selector) {
  const css = CSS.replace(/\/\*[\s\S]*?\*\//g, "").replace(/@media[^{]*\{/g, "");
  return [...css.matchAll(/([^{}]+)\{([^}]*)\}/g)]
    .filter((m) => m[1].split(",").some((s) => s.trim().replace(/\s+/g, " ") === selector)).map((m) => m[2].trim().replace(/\s+/g, " ")).join("; ");
}

/** A custom property's value in each theme that sets it: light (the first :root), then dark. @param {string} name */
const themed = (name) => [...CSS.matchAll(new RegExp(name + ":\\s*([^;]+);", "g"))].map((m) => m[1].trim());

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

/** An actions cell's buttons as they're built: tag and class, text, name, tooltip, key, and the icon. @param {any} td */
const buttons = (td) => [...td.childNodes].map((b) => {
  const icon = b.firstChild;
  return { el: b.tagName + "." + b.className, type: b.getAttribute("type"), text: b.textContent, name: b.getAttribute("aria-label"),
    tip: b.getAttribute("title"), key: b.getAttribute("data-key"), children: b.childNodes.length,
    icon: icon && [icon.tagName.toLowerCase(), icon.getAttribute("class"), icon.getAttribute("viewBox"), icon.getAttribute("aria-hidden"),
      [...icon.childNodes].map((n) => n.tagName.toLowerCase() + " " + n.getAttribute("d"))] };
});

/** What a Rename and Remove pair is, for `name` under `key` (service, rule or device) and `id`; Remove's tooltip.
 * @param {string} name @param {string} key @param {string} id @param {string} [removeTip] */
const pair = (name, key, id, removeTip = "Remove") => [
  { el: "BUTTON.icon rename", type: "button", text: "", name: "Rename " + name, tip: "Rename", key: key + "-rename|" + id, children: 1,
    icon: ["svg", "button-icon", "0 0 24 24", "true", ["path " + ICONS.rename]] },
  { el: "BUTTON.icon remove", type: "button", text: "", name: "Remove " + name, tip: removeTip, key: key + "-remove|" + id, children: 1,
    icon: ["svg", "button-icon", "0 0 24 24", "true", ["path " + ICONS.remove]] },
];

test("the Services' rows, the rules' and the devices': Rename and Remove, an icon each and no text, each named for a screen reader", { skip: SKIP }, async () => {
  const p = await openPage();
  const s = fixture("state/desk.json");
  for (const v of s.services) {
    const td = p.$("services").querySelector("tr[data-service='" + v.id + "'] td.actions");
    assert.deepEqual(buttons(td), pair(v.name, "service", v.id), v.id + ": the two buttons alone, no text node between");
  }
  assert.equal(p.$("services").querySelector("tr[data-home]").querySelectorAll("button").length, 0, "the home page's row: none");
  for (const r of s.rules) {
    const td = p.$("rules").querySelector("tr[data-rule='" + r.id + "'] td.actions");
    assert.deepEqual(buttons(td), pair(r.id, "rule", r.id), r.id);
  }
  // A device's Remove revokes it at once, with no confirm: its tooltip says so.
  for (const d of s.devices) {
    const td = p.$("devices").querySelector("tr[data-device='" + d.id + "'] td.actions");
    assert.deepEqual(buttons(td), pair(d.name, "device", d.id, "Revoke " + d.name + " now: it's refused at once, and its connections close"), d.name);
  }
  // The icons: drawn, not written: no emoji, no text, no title of their own (the button holds the name).
  const icons = [...p.document.querySelectorAll("button.icon svg")];
  assert.equal(icons.length, 2 * (s.services.length + s.rules.length + s.devices.length));
  assert.ok(icons.every((i) => i.textContent === "" && !i.querySelector("title") && !i.hasAttribute("role")));
  assert.deepEqual(Object.keys(ICONS), ["rename", "remove"]);
  for (const d of Object.values(ICONS)) assert.match(d, /^M[\d. hvlaLMHVAZz-]+$/, "a path of lines and arcs");
  await p.close();
});

test("what they do: Rename opens the Rename dialog, Remove confirms (a device's doesn't); a cancel sends nothing", { skip: SKIP }, async () => {
  const p = await openPage();
  /** @type {string[]} */
  const asked = [];
  p.window.confirm = (/** @type {string} */ q) => { asked.push(q); return false; };
  for (const key of ["service-rename|build-logs", "rule-rename|office-wifi", "device-rename|" + fixture("state/desk.json").devices[0].id]) {
    click(p.window, p.page.store.controls.get(key));
    const d = renameDialog(p);
    asked.push(d.title + " | " + d.value);
    assert.ok(d.open && !d.save, key + ": open, nothing to rename yet");
    click(p.window, p.$("rename-cancel"));
    assert.equal(renameDialog(p).open, false, "Cancel closes it");
    assert.equal(p.document.activeElement, p.page.store.controls.get(key), "focus back on the pencil");
  }
  for (const key of ["service-remove|dashboard", "rule-remove|office-ethernet"]) {
    click(p.window, p.page.store.controls.get(key));
    await p.quiet();
  }
  assert.deepEqual(asked, [
    "Rename Build Logs | Build Logs",
    "Rename the rule office-wifi | office-wifi",
    "Rename My iPad | My iPad",
    "Remove Dashboard? Its listeners close at once. The app on 127.0.0.1:5173 keeps running.",
    "Stop trusting office-ethernet? Its listeners close at once. CA 1 stays, so trusting this network again needs nothing on the devices.",
  ]);
  assert.deepEqual(p.posts(), [], "cancelled: nothing sent");
  p.window.confirm = () => true;
  await rename(p, p.page.store.controls.get("service-rename|build-logs"), "Logs");
  for (const key of ["service-remove|dashboard", "rule-remove|office-ethernet"]) {
    click(p.window, p.page.store.controls.get(key));
    await p.quiet();
  }
  await rename(p, p.page.store.controls.get("rule-rename|office-wifi"), "floor-3-wifi");
  assert.deepEqual(p.posts().map((x) => x.path), ["/api/v1/services/build-logs", "/api/v1/services/dashboard/remove",
    "/api/v1/networks/office-ethernet/remove", "/api/v1/networks/office-wifi/rename"]);
  await p.close();

  // Off until the daemon is ready, as every control that changes something: but a device's, as before, since revoking
  // must never wait.
  const starting = fixture("state/desk.json");
  starting.health = { state: "starting" };
  const q = await openPage({ state: starting });
  const all = [...q.document.querySelectorAll("button.icon")];
  assert.equal(all.length, 16);
  assert.ok(all.filter((b) => b.closest("table")?.id !== "devices").every((b) => b.disabled));
  assert.ok(all.filter((b) => b.closest("table")?.id === "devices").every((b) => !b.disabled));
  await q.close();
});

test("ui.css: square, a text button's height, a small gap; Rename white or the dark surface, blue; Remove red, its icon white, readable in both themes", () => {
  assert.match(declared("button.icon"), /display: inline-flex; align-items: center; justify-content: center; width: 30px; height: 30px; padding: 0/);
  assert.equal(declared("button.icon + button.icon"), "margin-left: 6px;");
  // The icon: 18px, in the button's colour, stroked as Scan again's arrow is (about 1.3px on the screen).
  const icon = declared(".button-icon"), arrow = declared(".again-arrow");
  assert.match(icon, /width: 18px; height: 18px; fill: none; stroke: currentColor; stroke-width: 1\.75; stroke-linecap: round; stroke-linejoin: round/);
  /** The stroke's width on the screen, of a 24-unit icon. @param {string} body */
  const onScreen = (body) => Number(/stroke-width: ([\d.]+)/.exec(body)?.[1]) * Number(/width: (\d+)px/.exec(body)?.[1]) / 24;
  assert.ok(Math.abs(onScreen(icon) - onScreen(arrow)) < 0.05, onScreen(icon) + " against " + onScreen(arrow));

  // Rename: the button surface (white, or the dark theme's), the blue outline and icon.
  assert.equal(declared("button.icon.rename"), "background: var(--card); border-color: var(--accent); color: var(--accent);");
  assert.match(declared("button"), /background: var\(--card\)/, "every button's surface");
  assert.deepEqual(themed("--card"), ["#fff", "#1d1d1f"]);
  assert.deepEqual(themed("--accent"), ["#0066cc", "#4da3ff"]);
  // Remove: red, its icon white in both themes. The light theme's red is the page's own (--err); the dark theme's own
  // red is too light for white (2.8:1), so the fill there is a deeper one.
  assert.equal(declared("button.icon.remove"), "background: var(--danger-fill); border-color: var(--danger-fill); color: var(--on-danger);");
  const [light, dark] = themed("--danger-fill");
  assert.deepEqual([light, dark, themed("--on-danger")], ["#b42318", "#d93b2f", ["#fff"]], "white in both: the dark theme doesn't set it");
  assert.equal(light, themed("--err")[0], "the page's own red");
  assert.ok(contrast(themed("--err")[1], "#fff") < 3, "the dark theme's own red is too light for white");
  for (const red of [light, dark]) assert.ok(contrast(red, "#fff") >= 4.5, red + ": " + contrast(red, "#fff").toFixed(2));
  assert.ok(contrast(dark, "#1d1d1f") >= 3, "and the dark button stands out from the dark card");
  assert.ok(contrast("#0066cc", "#fff") >= 4.5 && contrast("#4da3ff", "#1d1d1f") >= 4.5, "the blue icon on its surface, both themes");

  // Hover and press, never on a disabled one; focus and disabled as every button's.
  assert.equal(declared("button.icon.rename:hover:not(:disabled)"), "background: var(--own-bg);");
  assert.match(declared("button.icon.rename:active:not(:disabled)"), /background: var\(--own-bg\); border-color: var\(--own-fg\); color: var\(--own-fg\)/);
  assert.match(declared("button.icon.remove:hover:not(:disabled)"), /background: color-mix\(in srgb, var\(--danger-fill\) 86%, #000\)/);
  assert.match(declared("button.icon.remove:active:not(:disabled)"), /background: color-mix\(in srgb, var\(--danger-fill\) 72%, #000\)/);
  assert.match(declared("button:focus-visible"), /outline: 2px solid var\(--accent\); outline-offset: 2px/);
  assert.match(declared("button:disabled"), /opacity: 0\.5/);
  assert.equal(CSS.match(/button\.icon[^{]*:hover(?!:not\(:disabled\))/g), null, "no hover rule that a disabled one would take");
});

test("every other button keeps its words: a CA's Remove, the sections' and the dialogs', Ask for Location", { skip: SKIP }, async () => {
  const p = await openPage();
  const words = [...p.document.querySelectorAll("button")].filter((b) => !b.classList.contains("icon") && !b.classList.contains("again"));
  assert.ok(words.every((b) => b.textContent.trim() !== ""), "every other button has its words");
  assert.ok(words.every((b) => !b.querySelector("svg")));
  assert.deepEqual([...p.document.querySelectorAll("button.icon")].map((b) => b.closest("table")?.id), [...Array(8).fill("services"), ...Array(4).fill("rules"), ...Array(4).fill("devices")]);
  await p.close();

  // Where macOS hides a Wi-Fi's name: Ask for Location, in the interfaces' table, is words too; the icons are where they were.
  const h = await openPage({ state: fixture("state/hidden-name.json") });
  const asks = [...h.$("interfaces").querySelectorAll("button")];
  assert.deepEqual(asks.map((b) => [b.textContent, b.className, !!b.querySelector("svg")]), [["Ask for Location", "", false]]);
  assert.deepEqual([...h.document.querySelectorAll("button.icon")].map((b) => b.closest("table")?.id), [...Array(8).fill("services"), ...Array(4).fill("rules"), ...Array(4).fill("devices")]);
  await h.close();
});
