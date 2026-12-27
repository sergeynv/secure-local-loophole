// @ts-check
// Networks in the DOM tier (docs/DESIGN.md 4, 8): two tables in the page's table style and its text font. The
// interfaces: Interface (the label, with the badge of what the interface is, never the trusted seal), Addresses (the
// address and its prefix, or blank), Trusted (the rule that trusts it, or blank), a trusted one's row green, its verdict
// and why the row's tooltip and the Trusted cell's accessible name, and why nothing opens on a trusted one that's
// unusable. The rules: Rule (bold), Network, Subnet, CA (a link that opens its certificate in the certificate dialog),
// Now on (interface) (each label with its kind's badge, never the seal), Remove. New in SLL.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { click, press, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture, WEB } from "./fixtures.js";

/** ui.css's rules, comments left out: each selector of a rule, with the rule's declarations. Only the top level's:
 * a rule in an @media block is read with the block's head as its selector, which matches nothing here.
 * @returns {{selector: string, body: string}[]} */
function cssRules() {
  const css = readFileSync(join(WEB, "ui", "ui.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  return [...css.matchAll(/([^{}]+)\{([^}]*)\}/g)]
    .flatMap((m) => m[1].split(",").map((s) => ({ selector: s.trim().replace(/\s+/g, " "), body: m[2] })));
}

/** The classes ui.css sets a monospace font with: each class of a rule's last compound selector. */
const MONO = new Set(cssRules().filter((r) => /monospace/.test(r.body))
  .flatMap((r) => [...(r.selector.split(/[\s>+~]+/).at(-1) || "").matchAll(/\.([\w-]+)/g)].map((m) => m[1])));

/** The declarations of the rule with exactly this selector. @param {string} selector */
const declared = (selector) => cssRules().filter((r) => r.selector === selector).map((r) => r.body.trim()).join(" ");

/** A table's header cells and each body row's cells, as text. @param {any} p @param {string} id */
function table(p, id) {
  const t = p.$(id);
  return {
    head: [...t.querySelectorAll("thead th")].map((th) => th.textContent),
    rows: [...t.querySelectorAll("tbody tr")].map((tr) => [...tr.children].map((td) => td.textContent.replace(/\s+/g, " ").trim())),
  };
}

/** The desk, with the Thunderbolt bridge of a fresh install beside its two trusted interfaces: untrusted, no address. */
function mixed() {
  const s = fixture("state/desk.json");
  s.interfaces.unshift(fixture("state/first-install.json").interfaces[0]);
  return s;
}

test("the fonts: no cell of either table in a monospace class; the Rule bold; a trusted row green", () => {
  assert.ok(MONO.has("mono") && MONO.has("fp"), "the classes are read: " + [...MONO].join(", "));
  assert.match(declared(".rule-name"), /^font-weight: 600;$/, "bold, as the services' and devices' names, nothing else");
  assert.match(declared("tr.iface-row.trusted > td"), /background: var\(--trusted-bg\)/, "the green trusted items have");
});

test("the interfaces: Interface, Addresses, Trusted; kind badges, never the seal; blank cells; green rows; tooltips", { skip: SKIP }, async () => {
  const p = await openPage({ state: mixed() });
  const t = table(p, "interfaces");
  assert.deepEqual(t.head, ["Interface", "Addresses", "Trusted"]);
  assert.deepEqual(t.rows, [
    ["bridge (bridge0 · Thunderbolt Bridge)", "", ""],
    ["Office Wi-Fi (en0 · Wi-Fi)", "10.20.30.15/23", "office-wifi"],
    ["office-ethernet (en8 · USB 10/100/1000 LAN)", "10.20.40.15/23", "office-ethernet"],
  ], "the label, the address and its prefix or blank, the rule or blank; no verdict in view");
  const rows = [...p.$("interfaces").querySelectorAll("tbody tr")];
  assert.deepEqual(rows.map((r) => r.className), ["iface-row", "iface-row trusted", "iface-row trusted"], "trusted rows green");
  assert.deepEqual(rows.map((r) => r.getAttribute("data-interface")), ["bridge0", "en0", "en8"]);

  // The badge of what each one is, with what it is as its name and tooltip; the seal nowhere.
  assert.equal(p.$("interfaces").querySelectorAll("svg.trusted-badge").length, 0, "no seal, trusted or not");
  const badges = [...p.$("interfaces").querySelectorAll(".iface-badge")];
  assert.deepEqual(badges.map((b) => b.getAttribute("data-badge")), ["🌉", "📶", "🔌"]);
  assert.deepEqual(badges.map((b) => b.getAttribute("aria-label")), ["bridge", "Wi-Fi", "Ethernet"]);
  assert.deepEqual(badges.map((b) => b.getAttribute("title")), ["Bridge", "Wi-Fi", "Ethernet"]);

  // The verdict and why: the row's tooltip, and the Trusted cell's accessible name, blank or not.
  const verdicts = [
    "Not trusted: it's a bridge between this Mac's Thunderbolt ports",
    "Trusted, network office-wifi: on Office Wi-Fi (WPA2_8021X)",
    "Trusted, network office-ethernet: on Ethernet (router 10.20.40.1, aa:bb:cc:dd:ee:ff)",
  ];
  assert.deepEqual(rows.map((r) => r.getAttribute("title")), verdicts);
  assert.deepEqual(rows.map((r) => r.children[2].getAttribute("aria-label")), verdicts);
  assert.deepEqual(rows.map((r) => r.querySelector(".iface-label").getAttribute("title")), [null, null, null],
    "the label has no tooltip of its own, so the row's shows over it");

  // One font: the page's text font in every cell.
  for (const e of p.$("interfaces").querySelectorAll("*")) {
    assert.deepEqual([...e.classList].filter((c) => MONO.has(c)), [], e.tagName + "." + e.className);
  }
  assert.deepEqual(rows.map((r) => r.children[1].className), ["nowrap", "nowrap", "nowrap"]);
  await p.close();
});

test("an untrusted interface with an address, and one with none, away from the trusted networks", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/away.json") });
  assert.deepEqual(table(p, "interfaces").rows, [
    ["Home Wi-Fi (en0 · Wi-Fi)", "192.168.1.20/24", ""],
    ["Ethernet (en8 · USB 10/100/1000 LAN)", "", ""],
  ]);
  const rows = [...p.$("interfaces").querySelectorAll("tbody tr")];
  assert.ok(rows.every((r) => !r.classList.contains("trusted")), "no green row");
  assert.deepEqual(rows.map((r) => r.getAttribute("title")), ["Not trusted: SSID \"Home Wi-Fi\" isn't trusted", "Not trusted: it has no IPv4 address"]);
  assert.deepEqual(rows.map((r) => r.children[2].getAttribute("aria-label")), rows.map((r) => r.getAttribute("title")));
  assert.ok(!p.text("interfaces").includes("not trusted"), "the verdict is out of view");
  await p.close();
});

test("a trusted interface nothing opens on: its rule, and why, in its Trusted cell", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/troubles.json") });
  const en8 = p.$("interfaces").querySelector("[data-interface='en8']");
  assert.ok(en8.classList.contains("trusted"));
  const cell = en8.children[2];
  assert.equal(cell.firstChild.textContent, "annex-ethernet");
  const why = "Nothing opens here: no CA names 10.20.80.15: trust its network again, or replace the CAs";
  assert.deepEqual([...cell.querySelectorAll(".warn.unusable")].map((e) => e.textContent), [why]);
  assert.equal(cell.getAttribute("aria-label"), "Trusted, network annex-ethernet: on Ethernet (router 10.20.40.1). " + why);
  await p.close();
});

test("a new router behind the same address: the Ethernet row not green, its tooltip says whose hardware address", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/new-router.json") });
  assert.deepEqual(table(p, "interfaces").rows, [
    ["Office Wi-Fi (en0 · Wi-Fi)", "10.20.30.15/23", "office-wifi"],
    ["Ethernet (en8 · USB 10/100/1000 LAN)", "10.20.40.15/23", ""],
  ]);
  const en8 = p.$("interfaces").querySelector("[data-interface='en8']");
  assert.ok(!en8.classList.contains("trusted"));
  const why = "Not trusted: the router's hardware address aa:bb:cc:dd:ee:01 isn't aa:bb:cc:dd:ee:ff";
  assert.equal(en8.getAttribute("title"), why);
  assert.equal(en8.children[2].getAttribute("aria-label"), why, "the blank cell says why");
  const rule = p.$("rules").querySelector("[data-rule='office-ethernet']");
  assert.equal(rule.children[1].textContent, "Ethernet, router 10.20.40.1 (aa:bb:cc:dd:ee:ff), domain office.example", "what it pins");
  assert.equal(rule.children[4].textContent, "not connected");
  await p.close();
});

test("a rule from before router_mac: its DHCP server, no hardware address", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/troubles.json") });
  const rule = p.$("rules").querySelector("[data-rule='annex-ethernet']");
  assert.equal(rule.children[1].textContent, "Ethernet, router 10.20.40.1, DHCP server 10.20.40.2");
  await p.close();
});

test("no interface: said in the table, as it is before the daemon is ready", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.interfaces = [];
  const p = await openPage({ state: s });
  assert.deepEqual(table(p, "interfaces"), { head: [], rows: [["No interface reported."]] });
  await p.close();
  const starting = await openPage({ state: fixture("state/starting.json") });
  assert.deepEqual(table(starting, "interfaces"), { head: [], rows: [["Nothing to show until it's ready."]] });
  await starting.close();
});

test("the rules: the columns, the Rule bold, one font, Now on (interface) with kind badges, never the seal", { skip: SKIP }, async () => {
  const p = await openPage({ state: mixed() });
  const t = table(p, "rules");
  assert.deepEqual(t.head, ["Rule", "Network", "Subnet", "CA", "Now on (interface)", ""]);
  assert.deepEqual(t.rows, [
    ["office-wifi", "Wi-Fi “Office Wi-Fi”, 802.1X", "10.20.30.0/23", "CA 1", "Office Wi-Fi (en0 · Wi-Fi)", "Remove"],
    ["office-ethernet", "Ethernet, router 10.20.40.1 (aa:bb:cc:dd:ee:ff), domain office.example", "10.20.40.0/23", "CA 1",
      "office-ethernet (en8 · USB 10/100/1000 LAN)", "Remove"],
  ]);
  const rows = [...p.$("rules").querySelectorAll("tbody tr")];
  assert.deepEqual(rows.map((r) => r.children[0].className), ["rule-name nowrap", "rule-name nowrap"], "the Rule bold");
  for (const e of p.$("rules").querySelectorAll("*")) {
    assert.deepEqual([...e.classList].filter((c) => MONO.has(c)), [], e.tagName + "." + e.className);
  }
  assert.equal(p.$("rules").querySelectorAll("svg.trusted-badge").length, 0, "no seal: the row is what trusts it");
  const badges = rows.map((r) => [...r.children[4].querySelectorAll(".iface-badge")].map((b) => [b.getAttribute("data-badge"), b.getAttribute("aria-label")]));
  assert.deepEqual(badges, [[["📶", "Wi-Fi"]], [["🔌", "Ethernet"]]]);
  await p.close();
});

test("a rule's CA: a link to its certificate, its number alone while it isn't loaded, or that none names it", { skip: SKIP }, async () => {
  const s = fixture("state/troubles.json");
  const p = await openPage({ state: s });
  const ca = (/** @type {string} */ id) => p.$("rules").querySelector("[data-rule='" + id + "']").children[3];
  const link = ca("office-wifi").querySelector("a.cert-link");
  assert.equal(link.textContent, "CA 1");
  assert.equal(link.getAttribute("href"), "/api/v1/certificates/" + s.cas[0].certificate);
  assert.equal(link.getAttribute("title"), "Show CA 1's certificate");
  assert.equal(ca("office-wifi").className, "nowrap");
  assert.equal(ca("lab-wifi").textContent, "CA 2");
  assert.equal(ca("lab-wifi").querySelector("a"), null, "CA 2's certificate isn't loaded: no link");
  assert.deepEqual([...ca("annex-ethernet").children].map((e) => e.className + " " + e.textContent), ["warn none names it"]);
  assert.equal(p.$("rules").querySelector("[data-rule='office-wifi']").children[4].textContent, "Office Wi-Fi (en0 · Wi-Fi)");
  assert.equal(p.$("rules").querySelector("[data-rule='office-ethernet']").children[4].textContent, "not connected");
  await p.close();
});

test("a rule's CA link opens the certificate pop-up; Esc gives focus back to that rule's link", { skip: SKIP }, async () => {
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s });
  const linkOf = (/** @type {string} */ id) => p.$("rules").querySelector("[data-rule='" + id + "'] a.cert-link");
  const first = linkOf("office-ethernet");
  const e = click(p.window, first);
  assert.ok(e.defaultPrevented, "the pop-up, not the JSON");
  assert.deepEqual([p.$("cert-dialog").open, p.$("page").inert, p.text("cert-title"), p.text("cert-body")], [true, true, "CA 1", "Loading…"]);
  await p.quiet();
  assert.equal(p.requests.at(-1)?.url, "/api/v1/certificates/" + s.cas[0].certificate);
  assert.equal(p.text("cert-title"), fixture("certificates/ca.json").certificate.common_name);
  // The poll redraws the table meanwhile: focus goes back to the new link in the same rule's row, not the other's.
  s = { ...s, generation: 43 };
  await p.load();
  const redrawn = linkOf("office-ethernet");
  assert.notEqual(redrawn, first);
  press(p.window, p.$("cert-dialog"), "Escape");
  await p.quiet();
  assert.deepEqual([p.$("cert-dialog").open, p.$("page").inert], [false, false]);
  assert.equal(p.document.activeElement, redrawn);
  await p.close();
});
