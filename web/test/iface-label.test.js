// @ts-check
// An interface's label, wherever the page names one: `<badge> <title> (<BSD name> · <name>)`, the badge what it is
// (🛜 for Wi-Fi), whether it's trusted or not. The model
// (model/iface.js) over the shared cases of fixtures/v1/labels.json, which SLLAdminTests' ContractTests runs against
// SLLCore's InterfaceLabel, so neither side can drift alone; lib/dom.js's labelNode, which draws it to the character;
// the plainer names the cards use; and the labels the page draws for the state's interfaces. Adapted from smgw's
// web/test/iface-label.test.js: the cases are the shared file's, not the test's own.

import assert from "node:assert/strict";
import { test } from "node:test";
import { openWindow, SKIP } from "./lib/dom-env.js";
import { openPage, SCHEMA } from "./lib/page.js";
import { fixture, readJSON } from "./fixtures.js";
import { absentLabel, addressLabel, bsdLabel, interfaceLabel, kindName, KINDS, kindOf, netName, portName, verdictTip } from "../ui/model/iface.js";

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
    assert.equal(l.badge, KINDS[c.kind].badge, c.case + ": the kind's emoji, trusted or not");
    assert.equal(l.spoken, c.text + ", " + KINDS[c.kind].word + ", " + (c.interface.trusted ? "trusted, network " + c.interface.network : "not trusted"),
      c.case);
  }
  for (const c of labels.absent) assert.equal(absentLabel(c.bsd).text, c.text, c.case);
  const kinds = new Set([...labels.interfaces.map((/** @type {any} */ c) => c.kind), "absent"]);
  assert.deepEqual([...kinds].sort(), Object.keys(KINDS).sort(), "every badge is some case's");
});

test("the badges: what each kind is, 🛜 for Wi-Fi; the title of a trusted Ethernet is the word, not its rule's id", () => {
  assert.deepEqual(Object.fromEntries(Object.entries(KINDS).map(([k, v]) => [k, v.badge])), {
    wifi: "🛜", ethernet: "🔌", loopback: "🔄", device: "📲", tunnel: "🚇", awdl: "📡", llw: "📡", bridge: "🌉", other: "⚪", absent: "⚪",
  });
  assert.equal(KINDS.wifi.badge, "\u{1F6DC}", "U+1F6DC WIRELESS, not 📶");
  const ethernet = labels.interfaces.find((/** @type {any} */ c) => c.interface.kind === "ethernet" && c.interface.trusted).interface;
  assert.deepEqual([interfaceLabel(ethernet).title, interfaceLabel(ethernet).text], ["Ethernet", "Ethernet (en8 · USB 10/100/1000 LAN)"]);
  assert.equal(interfaceLabel({ ...ethernet, network: undefined, trusted: false }).text, interfaceLabel(ethernet).text, "as untrusted");
  const desk = fixture("state/desk.json");
  assert.deepEqual(desk.interfaces.map((/** @type {any} */ i) => [i.trusted, interfaceLabel(i).text]),
    [[true, "Office Wi-Fi (en0 · Wi-Fi)"], [true, "Ethernet (en8 · USB 10/100/1000 LAN)"]], "a trusted Wi-Fi keeps its SSID");
});

test("the tooltips: trusted on which network, or why not, with what a kind means where its word needs it", () => {
  const [wifi] = labels.interfaces;
  const l = interfaceLabel(wifi.interface);
  assert.equal(l.badgeTip, "Wi-Fi, trusted, network home-wifi: on Home Wi-Fi (WPA2_PSK)");
  assert.equal(l.badgeName, "Wi-Fi, trusted, network home-wifi");
  const device = labels.interfaces.find((/** @type {any} */ c) => c.interface.bsd === "en16").interface;
  assert.equal(interfaceLabel(device).badgeTip, "Device link, not trusted: it isn't one of this Mac's hardware ports. " + KINDS.device.hint);
  const desk = fixture("state/desk.json");
  assert.equal(bsdLabel("en5", desk).text, "not present (en5)");
  assert.equal(addressLabel("10.20.40.15", desk)?.text, "Ethernet (en8 · USB 10/100/1000 LAN)");
  assert.equal(addressLabel("10.9.9.9", desk), null);
});

test("the verdict, as a row's tooltip says it", () => {
  const [wifi] = labels.interfaces;
  assert.equal(verdictTip(wifi.interface), "Trusted, network home-wifi: on Home Wi-Fi (WPA2_PSK)");
  const device = labels.interfaces.find((/** @type {any} */ c) => c.interface.bsd === "en16").interface;
  assert.equal(verdictTip(device), "Not trusted: it isn't one of this Mac's hardware ports");
});

test("labelNode draws every case to the character: the badge, the title, the BSD name, the port's name", { skip: SKIP }, async () => {
  const w = openWindow("http://localhost:9171/", "<html><body></body></html>");
  const { labelNode } = await import("../ui/lib/dom.js");
  for (const c of labels.interfaces) {
    const node = labelNode(interfaceLabel(c.interface));
    assert.equal(node.textContent, c.text, c.case + ": the emoji is drawn by ui.css, so the text is the plain text");
    const badge = node.querySelector(".iface-badge");
    assert.equal(badge.querySelector("svg"), null, c.case + ": the emoji alone, trusted or not");
    assert.equal(badge.getAttribute("data-badge"), KINDS[c.kind].badge, c.case);
    assert.equal(badge.getAttribute("role"), "img", c.case);
    assert.ok(badge.getAttribute("title"), c.case + ": the badge's tooltip");
  }
  const compact = labelNode(interfaceLabel(labels.interfaces[0].interface), true);
  assert.equal(compact.textContent, "en0");
  assert.equal(compact.querySelector(".iface-badge").getAttribute("data-badge"), "🛜");
  await w.close();
});

test("the page's icon and word for an interface: what it is; its port's name in the untrusted ones' list", () => {
  const desk = fixture("state/desk.json").interfaces;
  assert.deepEqual(desk.map(kindName), ["Wi-Fi", "Ethernet"]);
  assert.deepEqual(desk.map(portName), ["Wi-Fi", "USB 10/100/1000 LAN"]);
  const device = labels.interfaces.find((/** @type {any} */ c) => c.interface.bsd === "en16").interface;
  assert.deepEqual([kindName(device), portName(device)], ["iPhone or iPad link", "iPhone or iPad link"], "no port's name: what it is");
  assert.deepEqual(desk.map(netName), ["Office Wi-Fi", "USB 10/100/1000 LAN"], "its network's own name: the SSID, the adapter");
  assert.equal(netName({ ...desk[0], ssid: undefined, ssid_hidden: true }), "Wi-Fi", "a name macOS hides");
});

test("a listener's issue and a setup name their interface by its label", { skip: SKIP }, async () => {
  const s = fixture("state/troubles.json");
  const p = await openPage({ state: s });
  const wifi = interfaceLabel(s.interfaces[0]).text;
  assert.deepEqual([...p.$("services").querySelectorAll(".issue .iface-label")].map((e) => e.textContent), [wifi, wifi]);
  assert.equal(p.$("setup-progress").querySelector(".iface-label").textContent, wifi);
  await p.close();
});
