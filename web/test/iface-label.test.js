// @ts-check
// An interface's label, wherever the page names one: `<badge> <title> (<BSD name> · <name>)`. The model
// (model/iface.js) over the shared cases of fixtures/v1/labels.json, which SLLAdminTests' ContractTests runs against
// SLLCore's InterfaceLabel, so neither side can drift alone; lib/dom.js's labelNode, which draws it to the character;
// and the labels the page draws for the state's interfaces. Adapted from smgw's web/test/iface-label.test.js: the cases
// are the shared file's, not the test's own.

import assert from "node:assert/strict";
import { test } from "node:test";
import { openWindow, SKIP } from "./lib/dom-env.js";
import { openPage, SCHEMA } from "./lib/page.js";
import { fixture, readJSON } from "./fixtures.js";
import { absentLabel, addressLabel, bsdLabel, interfaceLabel, kindLabel, KINDS, kindOf, verdictTip } from "../ui/model/iface.js";

const labels = readJSON("fixtures/v1/labels.json");

test("labels.json's words are the page's", () => {
  const words = Object.fromEntries(Object.entries(KINDS).map(([k, v]) => [k, v.word]));
  assert.deepEqual(words, labels.words);
});

test("every shared case: its badge's kind and its plain text", () => {
  assert.ok(labels.interfaces.length > 20);
  for (const c of labels.interfaces) {
    assert.deepEqual(SCHEMA.check(c.interface, "Interface"), [], c.case + ": an Interface as the state has it");
    const l = interfaceLabel(c.interface);
    assert.equal(kindOf(c.interface), c.kind, c.case);
    assert.equal(l.kind, c.kind, c.case);
    assert.equal(l.text, c.text, c.case);
    assert.equal(l.badge, c.interface.trusted ? "" : KINDS[c.kind].badge, c.case + ": the seal when trusted, else the kind's emoji");
    assert.ok(l.spoken.startsWith(c.text + ", "), c.case);
  }
  for (const c of labels.absent) assert.equal(absentLabel(c.bsd).text, c.text, c.case);
  const kinds = new Set([...labels.interfaces.map((/** @type {any} */ c) => c.kind), "absent"]);
  assert.deepEqual([...kinds].sort(), Object.keys(KINDS).sort(), "every badge is some case's");
});

test("the tooltips: trusted on which network, or why not, with what a kind means where its word needs it", () => {
  const [wifi] = labels.interfaces;
  const l = interfaceLabel(wifi.interface);
  assert.equal(l.badgeTip, "Trusted, network home-wifi: on Home Wi-Fi (WPA2_PSK)");
  assert.equal(l.badgeName, "trusted, network home-wifi");
  const device = labels.interfaces.find((/** @type {any} */ c) => c.interface.bsd === "en16").interface;
  assert.equal(interfaceLabel(device).badgeTip, "Device link, not trusted: it isn't one of this Mac's hardware ports. " + KINDS.device.hint);
  const desk = fixture("state/desk.json");
  assert.equal(bsdLabel("en5", desk).text, "not present (en5)");
  assert.equal(addressLabel("10.20.40.15", desk)?.text, "office-ethernet (en8 · USB 10/100/1000 LAN)");
  assert.equal(addressLabel("10.9.9.9", desk), null);
});

test("kindLabel, for Networks' tables: the same text, the badge of what it is whether trusted or not, never the seal", () => {
  for (const c of labels.interfaces) {
    const l = kindLabel(c.interface), k = KINDS[c.kind];
    assert.equal(l.text, c.text, c.case);
    assert.equal(l.kind, c.kind, c.case);
    assert.equal(l.badge, k.badge, c.case + ": the kind's emoji, trusted or not");
    assert.equal(l.trusted, !!c.interface.trusted, c.case + ": still says whether it's trusted");
    assert.equal(l.badgeName, k.word, c.case);
    assert.equal(l.spoken, c.text + ", " + k.word, c.case);
  }
  const [wifi] = labels.interfaces;
  assert.equal(kindLabel(wifi.interface).badgeTip, "Wi-Fi", "what it is; the row says whether it's trusted");
  const device = labels.interfaces.find((/** @type {any} */ c) => c.interface.bsd === "en16").interface;
  assert.equal(kindLabel(device).badgeTip, "Device link. " + KINDS.device.hint);
  assert.equal(verdictTip(wifi.interface), "Trusted, network home-wifi: on Home Wi-Fi (WPA2_PSK)");
  assert.equal(verdictTip(device), "Not trusted: it isn't one of this Mac's hardware ports");
});

test("labelNode draws every case to the character: the badge, the title, the BSD name, the port's name", { skip: SKIP }, async () => {
  const w = openWindow("http://localhost:9171/", "<html><body></body></html>");
  const { labelNode } = await import("../ui/lib/dom.js");
  for (const c of labels.interfaces) {
    const node = labelNode(interfaceLabel(c.interface));
    assert.equal(node.textContent, c.text, c.case + ": the emoji is drawn by ui.css, so the text is the plain text");
    const badge = node.querySelector(".iface-badge");
    if (c.interface.trusted) assert.ok(badge.querySelector("svg.trusted-badge"), c.case + ": the seal");
    else assert.equal(badge.getAttribute("data-badge"), KINDS[c.kind].badge, c.case);
    assert.ok(badge.getAttribute("title"), c.case + ": the badge's tooltip");
  }
  for (const c of labels.interfaces) {
    const node = labelNode(kindLabel(c.interface));
    assert.equal(node.textContent, c.text, c.case);
    const badge = node.querySelector(".iface-badge");
    assert.equal(badge.querySelector("svg"), null, c.case + ": never the seal");
    assert.equal(badge.getAttribute("data-badge"), KINDS[c.kind].badge, c.case);
    assert.equal(badge.getAttribute("aria-label"), KINDS[c.kind].word, c.case);
  }
  const compact = labelNode(interfaceLabel(labels.interfaces[0].interface), true);
  assert.equal(compact.textContent, "en0");
  await w.close();
});

test("the page names every interface by its label", { skip: SKIP }, async () => {
  const s = fixture("state/troubles.json");
  const p = await openPage({ state: s });
  const drawn = [...p.$("interfaces").querySelectorAll(".iface-label")].map((e) => e.textContent);
  assert.deepEqual(drawn, s.interfaces.map((/** @type {any} */ i) => interfaceLabel(i).text));
  assert.deepEqual(drawn, ["Office Wi-Fi (en0 · Wi-Fi)", "annex-ethernet (en8 · USB 10/100/1000 LAN)"]);
  await p.close();
});
