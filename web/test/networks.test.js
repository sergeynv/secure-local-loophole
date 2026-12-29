// @ts-check
// Networks in the DOM tier (docs/DESIGN.md 4, 8): two tables in the page's table style and its text font. The
// interfaces: Interface (the label, with the badge of what the interface is, never the trusted seal), Addresses (the
// address and its prefix, or blank), Trusted (the label of the rule that trusts it, or blank), a trusted one's row
// green, its verdict and why the row's tooltip and the Trusted cell's accessible name, why nothing opens on a trusted
// one that's unusable, and why a Wi-Fi's name is hidden, by what macOS says of Location, with Ask for Location while
// macOS can still ask. The rules: Rule (its label: the trusted seal when an interface passes it now, else the
// seal's dim outline, each saying which, then its id, bold), Network (as YAML would write it, its subnet the first key:
// nested definition lists, the title bold, the keys regular, the values italic), Passes (each label with its kind's
// badge, never the seal; "none"), Rename and Remove, icon buttons named for a screen reader; no Subnet column, and no
// CA in it (Live at and the CAs' section link those).
// And every table cell on the page centred vertically. New in SLL.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { click, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture, WEB } from "./fixtures.js";
import { SCHEMA } from "./lib/page.js";
import { passWords, ruleFields, securityName } from "../ui/model/networks.js";

/** ui.css's rules, comments left out: each selector of a rule, with the rule's declarations. Only the top level's:
 * a rule in an @media block is read with the block's head as its selector, which matches nothing here.
 * @returns {{selector: string, body: string}[]} */
function cssRules() {
  const css = readFileSync(join(WEB, "ui", "ui.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  return [...css.matchAll(/([^{}]+)\{([^}]*)\}/g)]
    .flatMap((m) => m[1].split(",").map((s) => ({ selector: s.trim().replace(/\s+/g, " "), body: m[2] })));
}

/** The classes ui.css sets in italic: each class of a rule's last compound selector. */
const ITALIC = new Set(cssRules().filter((r) => /font-style: italic/.test(r.body))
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

/** A Network cell as the lines YAML would write, two spaces a level, read from its nested definition lists: each
 * entry a div of a dt (its key, with the title's class at the top and the keys' beneath) and a dd (a field's value,
 * italic, or a group's fields beneath it). Anything else in them fails. @param {any} td */
function yaml(td) {
  /** @type {string[]} */
  const out = [];
  /** @param {any} dl @param {number} depth */
  const walk = (dl, depth) => {
    assert.equal(dl.tagName, "DL");
    assert.equal(dl.className, depth ? "rule-map" : "rule-net");
    for (const div of dl.children) {
      const [dt, dd, ...more] = div.children;
      assert.deepEqual([dt.tagName, dt.className, dd.tagName, more.length], ["DT", depth ? "rule-key" : "rule-title", "DD", 0]);
      const pad = "  ".repeat(depth);
      assert.equal(div.tagName + "." + div.className, dd.className === "rule-sub" ? "DIV.rule-group" : "DIV.rule-field");
      if (dd.className === "rule-sub") {
        out.push(pad + dt.textContent);
        assert.equal(dd.children.length, 1);
        walk(dd.children[0], depth + 1);
      } else {
        assert.equal(dd.className, "rule-value", "a value is italic");
        assert.equal(dd.children.length, 0);
        out.push(pad + dt.textContent + " " + dd.textContent);
      }
    }
  };
  assert.equal(td.children.length, 1);
  walk(td.children[0], 0);
  return out;
}

/** The rules table: its header, and each row's Rule, Network (yaml), Passes and last cell: four, no more.
 * @param {any} p */
function rules(p) {
  const t = p.$("rules");
  return {
    head: [...t.querySelectorAll("thead th")].map((th) => th.textContent),
    rows: [...t.querySelectorAll("tbody tr")].map((tr) => {
      const [rule, network, passes, actions, ...more] = tr.children;
      assert.equal(more.length, 0);
      // The buttons: icons, no text; what a screen reader says for each (test/icon-buttons.test.js has the rest).
      assert.equal(actions.textContent, "");
      return { rule: rule.textContent, network: yaml(network), passes: passes.textContent,
        actions: [...actions.querySelectorAll("button")].map((b) => b.getAttribute("aria-label")).join(", ") };
    }),
  };
}

/** A rule's row. @param {any} p @param {string} id */
const ruleRow = (p, id) => p.$("rules").querySelector("[data-rule='" + id + "']");

/** The desk, with the Thunderbolt bridge of a fresh install beside its two trusted interfaces: untrusted, no address. */
function mixed() {
  const s = fixture("state/desk.json");
  s.interfaces.unshift(fixture("state/first-install.json").interfaces[0]);
  return s;
}

test("the fonts: one family, no monospace; the Rule and the Network's title bold, its keys regular, the values italic; a trusted row green", () => {
  assert.ok(ITALIC.has("value") && ITALIC.has("fp") && ITALIC.has("rule-value"), "the classes are read: " + [...ITALIC].join(", "));
  assert.ok(!cssRules().some((r) => /monospace/.test(r.body)), "no monospace in ui.css");
  assert.match(declared(".rule-name"), /^font-weight: 600;$/, "bold, as the services' and devices' names, nothing else");
  assert.match(declared(".rule-title"), /^font-weight: 600;$/, "the Network's title bold, nothing else");
  assert.match(declared(".rule-key"), /^font-weight: 400;$/, "its keys regular");
  assert.match(declared(".rule-value"), /^font-style: italic; font-variant-numeric: tabular-nums;$/,
    "the values italic, their digits one width, nothing else: the subnet's too");
  assert.match(declared("dl.rule-map"), /padding-left: 1\.25em/, "a group's fields indented");
  assert.match(declared(".rule-field"), /padding-left: 1em; text-indent: -1em/, "a field too long for the column goes on indented");
  assert.match(declared(".idle-seal .seal"), /fill: none; stroke: var\(--dim\)/, "the marker: the seal's outline, dim");
  assert.match(declared("tr.iface-row.trusted > td"), /background: var\(--trusted-bg\)/, "the green trusted items have");
});

test("the interfaces: Interface, Addresses, Trusted; kind badges, the seal only in the rule's label; blank cells; green rows; tooltips", { skip: SKIP }, async () => {
  const p = await openPage({ state: mixed() });
  const t = table(p, "interfaces");
  assert.deepEqual(t.head, ["Interface", "Addresses", "Trusted"]);
  assert.deepEqual(t.rows, [
    ["bridge (bridge0 · Thunderbolt Bridge)", "", ""],
    ["Office Wi-Fi (en0 · Wi-Fi)", "10.20.30.15/23", "office-wifi"],
    ["Ethernet (en8 · USB 10/100/1000 LAN)", "10.20.40.15/23", "office-ethernet"],
  ], "the label, the address and its prefix or blank, the rule's label or blank; no verdict in view");
  const rows = [...p.$("interfaces").querySelectorAll("tbody tr")];
  assert.deepEqual(rows.map((r) => r.className), ["iface-row", "iface-row trusted", "iface-row trusted"], "trusted rows green");
  assert.deepEqual(rows.map((r) => r.getAttribute("data-interface")), ["bridge0", "en0", "en8"]);

  // The badge of what each one is, with what it is as its name and tooltip; the seal only in the rules' labels.
  assert.deepEqual([...p.$("interfaces").querySelectorAll(".iface-badge svg")].length, 0, "no seal in a label, trusted or not");
  const badges = [...p.$("interfaces").querySelectorAll(".iface-badge")];
  assert.deepEqual(badges.map((b) => b.getAttribute("data-badge")), ["🌉", "🛜", "🔌"]);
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

  // Trusted: the rule's label, the seal and the id in the bold class, the same element as the rules table's Rule.
  assert.deepEqual(rows.map((r) => [...r.children[2].children].map((e) => e.className)), [[], ["rule-label"], ["rule-label"]]);
  assert.deepEqual(rows.slice(1).map((r) => [r.querySelector(".rule-label .rule-badge").getAttribute("title"),
    r.querySelector(".rule-label svg.trusted-badge").getAttribute("aria-label"), r.querySelector(".rule-label .rule-name").textContent]), [
    ["Passes now on en0", "passes now on en0", "office-wifi"], ["Passes now on en8", "passes now on en8", "office-ethernet"],
  ]);
  assert.equal(rows[1].children[2].innerHTML, ruleRow(p, "office-wifi").children[0].innerHTML, "the Rule column's label, to the markup");

  // One font: the page's in every cell; the addresses italic, as every value is.
  assert.equal(p.$("interfaces").querySelectorAll(".mono").length, 0);
  assert.deepEqual(rows.map((r) => r.children[1].className), ["nowrap value", "nowrap value", "nowrap value"]);
  assert.deepEqual(rows.map((r) => r.children[0].querySelectorAll(".value").length), [0, 0, 0], "a label isn't a value");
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
  assert.deepEqual([cell.firstChild.className, cell.firstChild.textContent], ["rule-label", "annex-ethernet"]);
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
  const rule = ruleRow(p, "office-ethernet");
  assert.deepEqual(yaml(rule.children[1]), ["Ethernet (IPv4):", "  Subnet: 10.20.40.0/23", "  Router:", "    IP address: 10.20.40.1",
    "    Hardware address: aa:bb:cc:dd:ee:ff", "  DHCP domain: office.example"], "what it pins");
  assert.equal(rule.children[2].textContent, "none");
  assert.ok(rule.querySelector(".rule-badge svg.idle-seal"), "no interface passes it: the dim marker");
  await p.close();
});

test("a rule from before router_mac: its DHCP server, no hardware address", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/troubles.json") });
  assert.deepEqual(yaml(ruleRow(p, "annex-ethernet").children[1]),
    ["Ethernet (IPv4):", "  Subnet: 10.20.80.0/23", "  Router:", "    IP address: 10.20.40.1", "  DHCP server: 10.20.40.2"]);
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

test("the rules: the columns, the Rule its label, one font, the Network in fields, Passes with kind badges", { skip: SKIP }, async () => {
  const p = await openPage({ state: mixed() });
  assert.deepEqual(rules(p), {
    head: ["Rule", "Network", "Passes", ""],
    rows: [
      { rule: "office-wifi", network: ["Wi-Fi:", "  Subnet: 10.20.30.0/23", "  SSID: Office Wi-Fi", "  Security: 802.1X"],
        passes: "Office Wi-Fi (en0 · Wi-Fi)", actions: "Rename office-wifi, Remove office-wifi" },
      { rule: "office-ethernet", network: ["Ethernet (IPv4):", "  Subnet: 10.20.40.0/23", "  Router:", "    IP address: 10.20.40.1",
        "    Hardware address: aa:bb:cc:dd:ee:ff", "  DHCP domain: office.example"],
        passes: "Ethernet (en8 · USB 10/100/1000 LAN)", actions: "Rename office-ethernet, Remove office-ethernet" },
    ],
  });
  const rows = [...p.$("rules").querySelectorAll("tbody tr")];
  assert.deepEqual(rows.map((r) => [r.children[0].className, ...[...r.children[0].children].map((e) => e.className)]),
    [["nowrap", "rule-label"], ["nowrap", "rule-label"]], "the Rule: the rule's label");
  assert.deepEqual(rows.map((r) => [...r.querySelector(".rule-label").children].map((e) => e.className + " " + e.textContent)),
    [["rule-badge ", "rule-name office-wifi"], ["rule-badge ", "rule-name office-ethernet"]], "the badge, then the id, bold");
  assert.equal(p.$("rules").querySelectorAll(".mono").length, 0, "one font");
  // The values italic, by class: each field's value, the subnet's first; no link, no CA.
  assert.deepEqual([...rows[0].querySelectorAll(".rule-value")].map((e) => e.tagName + " " + e.textContent),
    ["DD 10.20.30.0/23", "DD Office Wi-Fi", "DD 802.1X"]);
  assert.deepEqual([...rows[1].querySelectorAll(".rule-title, .rule-key")].map((e) => e.className + " " + e.textContent),
    ["rule-title Ethernet (IPv4):", "rule-key Subnet:", "rule-key Router:", "rule-key IP address:", "rule-key Hardware address:",
      "rule-key DHCP domain:"]);
  assert.equal(p.$("rules").querySelectorAll("a").length, 0, "no link in the rules: the CAs are Live at's and the CAs' section's");
  assert.ok(!p.text("rules").includes("CA"), p.text("rules"));
  // Passes: each label with the badge of what it is, never the seal; the seal only before a Rule.
  const badges = rows.map((r) => [...r.children[2].querySelectorAll(".iface-badge")].map((b) => [b.getAttribute("data-badge"), b.getAttribute("aria-label")]));
  assert.deepEqual(badges, [[["🛜", "Wi-Fi"]], [["🔌", "Ethernet"]]]);
  assert.deepEqual(rows.map((r) => r.children[2].querySelectorAll("svg").length), [0, 0], "no seal in Passes");
  assert.deepEqual([...p.$("rules").querySelectorAll("svg.trusted-badge")].map((e) => e.closest("td") === e.closest("tr").children[0]),
    [true, true], "the seal only in the Rule");
  await p.close();
});

test("the Rule's badge: the seal when an interface passes it now, else a dim marker, each with its tooltip and name", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/troubles.json") });
  /** @param {string} id */
  const badge = (id) => {
    const cell = ruleRow(p, id).children[0], b = cell.querySelector(".rule-label").firstChild, svg = b.firstChild;
    assert.equal(cell.textContent, id, id + ": the badge adds no text");
    return [b.className, b.getAttribute("title"), svg.getAttribute("class"), svg.getAttribute("role"), svg.getAttribute("aria-label")];
  };
  assert.deepEqual(badge("office-wifi"), ["rule-badge", "Passes now on en0", "trusted-badge", "img", "passes now on en0"]);
  assert.deepEqual(badge("office-ethernet"), ["rule-badge idle", "No interface passes it now", "idle-seal", "img", "no interface passes it now"]);
  assert.deepEqual(badge("lab-wifi"), ["rule-badge idle", "No interface passes it now", "idle-seal", "img", "no interface passes it now"]);
  assert.deepEqual(badge("annex-ethernet"), ["rule-badge", "Passes now on en8", "trusted-badge", "img", "passes now on en8"],
    "trusted, though nothing opens on it: it passes");
  assert.equal(ruleRow(p, "lab-wifi").querySelector(".idle-seal .check"), null, "the marker has no check");
  assert.deepEqual(["office-wifi", "office-ethernet", "lab-wifi", "annex-ethernet"].map((id) => ruleRow(p, id).children[2].textContent),
    ["Office Wi-Fi (en0 · Wi-Fi)", "none", "none", "Ethernet (en8 · USB 10/100/1000 LAN)"]);
  assert.equal(ruleRow(p, "lab-wifi").children[2].firstChild.className, "dim");
  await p.close();

  // Away: nothing passes, so every rule has the marker and Passes says none.
  const away = await openPage({ state: fixture("state/away.json") });
  assert.deepEqual(rules(away).rows.map((r) => [r.rule, r.passes]), [["office-wifi", "none"], ["office-ethernet", "none"]]);
  assert.equal(away.$("rules").querySelectorAll("svg.trusted-badge").length, 0);
  assert.equal(away.$("rules").querySelectorAll(".rule-badge.idle svg.idle-seal").length, 2);
  await away.close();

  // Two interfaces passing one rule: both named, in its badge and in Passes.
  const s = fixture("state/desk.json");
  s.interfaces[1] = { ...s.interfaces[1], network: "office-wifi" };
  const two = await openPage({ state: s });
  assert.deepEqual(badgeOf(two, "office-wifi"), ["Passes now on en0 and en8", "passes now on en0 and en8"]);
  assert.equal(ruleRow(two, "office-wifi").children[2].textContent, "Office Wi-Fi (en0 · Wi-Fi), Ethernet (en8 · USB 10/100/1000 LAN)");
  assert.equal(ruleRow(two, "office-ethernet").children[2].textContent, "none");
  await two.close();
});

/** A rule's badge's tooltip and accessible name. @param {any} p @param {string} id */
function badgeOf(p, id) {
  const b = ruleRow(p, id).querySelector(".rule-badge");
  return [b.getAttribute("title"), b.querySelector("svg").getAttribute("aria-label")];
}

test("the Network's words: a Wi-Fi's security as people read it; the subnet first; what an Ethernet rule pins; passes", () => {
  assert.deepEqual(["8021X", "PSK|SAE", "SAE|PSK", "PSK", "SAE", "WPA2_8021X", "8021X|PSK", "WPA3_8021X|WPA2_8021X", "", undefined].map(securityName),
    ["802.1X", "WPA2/WPA3 Personal", "WPA2/WPA3 Personal", "WPA2 Personal", "WPA3 Personal", "WPA2_8021X", "8021X or PSK",
      "WPA3_8021X or WPA2_8021X", "", ""]);
  const subnet = { key: "Subnet", value: "10.0.0.0/24" };
  assert.deepEqual(ruleFields({ id: "w", kind: "wifi", subnet: "10.0.0.0/24", ssid: "Cafe", security: "PSK" }),
    { key: "Wi-Fi", fields: [subnet, { key: "SSID", value: "Cafe" }, { key: "Security", value: "WPA2 Personal" }] });
  assert.deepEqual(ruleFields({ id: "e", kind: "ethernet", subnet: "10.0.0.0/24", router_in: "10.0.0.1/32" }),
    { key: "Ethernet (IPv4)", fields: [subnet, { key: "Router", fields: [{ key: "IP address", value: "10.0.0.1" }] }] },
    "no hardware address, no domain: no lines for them");
  assert.deepEqual(ruleFields({ id: "e", kind: "ethernet", subnet: "10.0.0.0/24", router_in: "10.0.0.0/29", server_in: "10.0.0.0/30" }),
    { key: "Ethernet (IPv4)", fields: [subnet, { key: "Router", fields: [{ key: "IP address", value: "10.0.0.0/29" }] },
      { key: "DHCP server", value: "10.0.0.0/30" }] }, "a block wider than a /32 as written");
  assert.deepEqual(passWords([]), { passes: false, name: "no interface passes it now", tip: "No interface passes it now" });
  assert.deepEqual(passWords([{ bsd: "en0" }]), { passes: true, name: "passes now on en0", tip: "Passes now on en0" });
  assert.deepEqual(passWords([{ bsd: "en0" }, { bsd: "en7" }, { bsd: "en8" }]).name, "passes now on en0, en7 and en8");
});

test("each Network layout: Wi-Fi and Ethernet, with and without the optional lines, an older rule's DHCP server", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.rules = [
    { id: "lab-wifi", kind: "wifi", subnet: "10.20.60.0/23", ssid: "Lab Wi-Fi", security: "PSK|SAE" },
    { id: "home-wifi", kind: "wifi", subnet: "192.168.1.0/24", ssid: "Home Wi-Fi", security: "PSK" },
    { id: "new-wifi", kind: "wifi", subnet: "192.168.2.0/24", ssid: "New Wi-Fi", security: "SAE" },
    { id: "odd-wifi", kind: "wifi", subnet: "192.168.3.0/24", ssid: "Odd Wi-Fi", security: "WPA2_8021X|WPA3_8021X" },
    { id: "bare-ethernet", kind: "ethernet", subnet: "10.20.90.0/24", router_in: "10.20.90.1/32" },
    { id: "pinned-ethernet", kind: "ethernet", subnet: "10.20.91.0/24", router_in: "10.20.91.1/32", router_mac: "aa:bb:cc:dd:ee:02" },
    { id: "domain-ethernet", kind: "ethernet", subnet: "10.20.92.0/24", router_in: "10.20.92.1/32", dhcp_domain: "lab.example" },
    { id: "block-ethernet", kind: "ethernet", subnet: "10.20.93.0/24", router_in: "10.20.93.0/29", server_in: "10.20.93.0/30" },
    { id: "older-ethernet", kind: "ethernet", subnet: "10.20.94.0/24", router_in: "10.20.94.1/32", server_in: "10.20.94.2/32",
      dhcp_domain: "annex.example" },
  ];
  assert.deepEqual(SCHEMA.check(s, "State"), [], "rules as the state has them");
  const p = await openPage({ state: s });
  assert.deepEqual(Object.fromEntries(rules(p).rows.map((r) => [r.rule, r.network])), {
    "lab-wifi": ["Wi-Fi:", "  Subnet: 10.20.60.0/23", "  SSID: Lab Wi-Fi", "  Security: WPA2/WPA3 Personal"],
    "home-wifi": ["Wi-Fi:", "  Subnet: 192.168.1.0/24", "  SSID: Home Wi-Fi", "  Security: WPA2 Personal"],
    "new-wifi": ["Wi-Fi:", "  Subnet: 192.168.2.0/24", "  SSID: New Wi-Fi", "  Security: WPA3 Personal"],
    "odd-wifi": ["Wi-Fi:", "  Subnet: 192.168.3.0/24", "  SSID: Odd Wi-Fi", "  Security: WPA2_8021X or WPA3_8021X"],
    "bare-ethernet": ["Ethernet (IPv4):", "  Subnet: 10.20.90.0/24", "  Router:", "    IP address: 10.20.90.1"],
    "pinned-ethernet": ["Ethernet (IPv4):", "  Subnet: 10.20.91.0/24", "  Router:", "    IP address: 10.20.91.1",
      "    Hardware address: aa:bb:cc:dd:ee:02"],
    "domain-ethernet": ["Ethernet (IPv4):", "  Subnet: 10.20.92.0/24", "  Router:", "    IP address: 10.20.92.1", "  DHCP domain: lab.example"],
    "block-ethernet": ["Ethernet (IPv4):", "  Subnet: 10.20.93.0/24", "  Router:", "    IP address: 10.20.93.0/29",
      "  DHCP server: 10.20.93.0/30"],
    "older-ethernet": ["Ethernet (IPv4):", "  Subnet: 10.20.94.0/24", "  Router:", "    IP address: 10.20.94.1", "  DHCP server: 10.20.94.2",
      "  DHCP domain: annex.example"],
  });
  for (const r of s.rules) {
    const row = ruleRow(p, r.id), network = row.children[1];
    assert.equal(row.children.length, 4, r.id + ": Rule, Network, Passes and Remove: no Subnet column");
    assert.equal(network.querySelector("pre"), null, r.id + ": nested lists, not spaces in a pre");
    const first = network.querySelector("dl.rule-map > div");
    assert.deepEqual([first.className, first.children[0].textContent, first.children[1].className, first.children[1].textContent],
      ["rule-field", "Subnet:", "rule-value", r.subnet], r.id + ": the subnet the first key, its value italic");
  }
  await p.close();
});

test("no Subnet column, and no CA in the rules, whatever the CAs: the subnet is the Network's first key", { skip: SKIP }, async () => {
  for (const name of ["desk", "replaced", "troubles", "away"]) {
    const s = fixture("state/" + name + ".json");
    const p = await openPage({ state: s });
    const t = rules(p);
    assert.deepEqual(t.head, ["Rule", "Network", "Passes", ""], name);
    assert.deepEqual(t.rows.map((r) => r.network[1]), s.rules.map((/** @type {any} */ r) => "  Subnet: " + r.subnet), name);
    assert.ok(!/named in|not named|CA \d/.test(p.text("rules")), name + ": " + p.text("rules"));
    assert.equal(p.$("rules").querySelectorAll("a.cert-link").length, 0, name);
    await p.close();
  }
});

test("every table cell on the page is centred vertically: th and td, no rule putting one back to the top", () => {
  assert.match(declared("th"), /vertical-align: middle/);
  assert.match(declared("td"), /vertical-align: middle/);
  /** Whether a selector picks table cells: its last compound is a th or a td (td.actions, tr.flash > td). @param {string} sel */
  const cells = (sel) => /^(th|td)\b/.test(sel.split(/[\s>+~]+/).at(-1) || "");
  const aligned = cssRules().filter((r) => cells(r.selector) && /vertical-align/.test(r.body));
  assert.deepEqual(aligned.map((r) => r.selector + ": " + (/vertical-align:\s*([^;]+)/.exec(r.body) || [])[1]), ["th: middle", "td: middle"],
    "one rule aligns the cells, every table's, every column's");
  // A cell of several lines, a rule's Network, is one block of definition lists: centred as one, still to the left.
  assert.match(declared("th"), /text-align: left/);
  assert.doesNotMatch(declared("dl.rule-net") + declared("dl.rule-map") + declared(".rule-field") + declared(".rule-group > dd"), /text-align|vertical-align/);
});

test("a Wi-Fi whose name macOS hides: why, in plain words, and Ask for Location, which asks once per click", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/hidden-name.json") });
  assert.deepEqual(table(p, "interfaces").rows[0], [
    "Wi-Fi (en0)", "10.20.30.15/23",
    "macOS hides this Wi-Fi's name until Secure Localhost Loophole may use Location. It hasn't been allowed or refused yet. "
      + "Ask for Location",
  ]);
  const en0 = p.$("interfaces").querySelector("[data-interface='en0']");
  assert.ok(!en0.classList.contains("trusted"), "no name, no rule: not green");
  assert.equal(en0.getAttribute("title"), "Not trusted: macOS hides its network's name (SSID)");
  const cell = en0.children[2];
  assert.equal(cell.getAttribute("aria-label"), "Not trusted: macOS hides its network's name (SSID). macOS hides this Wi-Fi's "
    + "name until Secure Localhost Loophole may use Location. It hasn't been allowed or refused yet.");
  assert.deepEqual([...cell.querySelectorAll(".warn.hidden-name")].length, 1);
  assert.equal(p.$("interfaces").querySelector("[data-interface='en8'] .hidden-name"), null, "the Ethernet has no such note");

  const button = cell.querySelector(".hidden-name button");
  assert.equal(button.textContent, "Ask for Location");
  assert.equal(button.disabled, false);
  const before = p.requests.length;
  click(p.window, button);
  await p.quiet();
  const posts = p.requests.slice(before).filter((r) => r.method === "POST");
  assert.deepEqual(posts.map((r) => [r.url, r.body]), [["/api/v1/location/request", "{}"]], "one request, the empty body");
  assert.equal(p.text("message"), fixture("location/asked.json").message);
  await p.close();
});

test("while the request runs, and while macOS hasn't said: the words, and a button only when no request runs", { skip: SKIP }, async () => {
  const s = fixture("state/hidden-name.json");
  const note = async (/** @type {any} */ location) => {
    const p = await openPage({ state: { ...s, location: { ...s.location, ...location } } });
    const n = p.$("interfaces").querySelector("[data-interface='en0'] .hidden-name");
    const out = [n.firstChild.textContent, !!n.querySelector("button")];
    await p.close();
    return out;
  };
  const why = "macOS hides this Wi-Fi's name until Secure Localhost Loophole may use Location.";
  assert.deepEqual(await note({ asked: true, asking: true }), [why + " macOS is asking on this Mac's screen: choose Allow there.", false]);
  assert.deepEqual(await note({ status: "unknown" }), [why + " macOS hasn't said yet whether it may.", true]);
  assert.deepEqual(await note({ status: "restricted" }),
    [why + " It's restricted on this Mac, by a configuration profile or parental controls.", false]);
  assert.deepEqual(await note({ status: "off" }),
    [why + " Location Services are off: turn them on in System Settings › Privacy & Security › Location Services.", false]);
});

test("Location turned off, or nothing hidden: where to turn it on, no button; no note on a name ipconfig shows", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/location-denied.json") });
  const note = p.$("interfaces").querySelector("[data-interface='en0'] .hidden-name");
  assert.equal(note.textContent, "macOS hides this Wi-Fi's name until Secure Localhost Loophole may use Location. It's turned "
    + "off: turn it on in System Settings › Privacy & Security › Location Services.");
  assert.equal(note.querySelector("button"), null, "macOS won't ask again: nothing to click");
  await p.close();
  for (const name of ["desk", "away", "first-install"]) {
    const q = await openPage({ state: fixture("state/" + name + ".json") });
    assert.equal(q.$("interfaces").querySelector(".hidden-name"), null, name);
    await q.close();
  }
});

test("a hidden Wi-Fi name beside the reworked rules: its rule passes none, dim; the Ethernet's label; Rename is one request", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/hidden-name.json") });
  assert.deepEqual(rules(p).rows.map((r) => [r.rule, r.passes, r.actions]), [
    ["office-wifi", "none", "Rename office-wifi, Remove office-wifi"],
    ["office-ethernet", "Ethernet (en8 · USB 10/100/1000 LAN)", "Rename office-ethernet, Remove office-ethernet"],
  ], "the Wi-Fi's name hidden, nothing passes its rule");
  assert.ok(ruleRow(p, "office-wifi").querySelector(".rule-badge.idle svg.idle-seal"), "the dim marker");
  const [en0, en8] = ["en0", "en8"].map((b) => p.$("interfaces").querySelector("[data-interface='" + b + "']").children[2]);
  assert.deepEqual([...en0.children].map((e) => e.className), ["warn hidden-name"], "no rule's label, the note alone");
  assert.deepEqual([...en8.children].map((e) => e.className), ["rule-label"], "the rule's label, no note");
  assert.equal(en8.firstChild.textContent, "office-ethernet");

  // Ask for Location keeps its words, as every button but Rename and Remove does; renaming sends no Location request.
  const ask = en0.querySelector("button");
  assert.deepEqual([ask.textContent, ask.className, ask.querySelector("svg")], ["Ask for Location", "", null]);
  p.window.prompt = () => "floor-3-wifi";
  click(p.window, p.page.store.controls.get("rule-rename|office-wifi"));
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/office-wifi/rename", body: { id: "floor-3-wifi" } }]);
  await p.close();
});
