// @ts-check
// Network in the DOM tier (docs/DESIGN.md 4, 5, 8): a card for each trust rule, green with a green shield while an
// interface passes it, white with a grey one when none does; a row in it for each interface that passes, its address a
// link to SLL's home page only while that's open there; SLL's switch at the end of each row, one request, which turns
// that row alone white and changes nothing of the rule's; why nothing opens on a trusted one that's unusable. Then the
// untrusted interfaces in one grey card: those with a network a row each, with why a Wi-Fi's name is hidden and Ask for
// Location while macOS can still ask; the rest a list. Each interface's verdict and why is its tooltip. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, SKIP } from "./lib/dom-env.js";
import { fields, flip, head, row, text } from "./lib/cards.js";
import { openPage } from "./lib/page.js";
import { fixture, STATES } from "./fixtures.js";
import { idleWords, inSubnet, reportedSecurity, ruleFields, ruleLine, securityName, untrusted } from "../ui/model/networks.js";

/** A rule's card. @param {any} p @param {string} id */
const card = (p, id) => p.$("rules").querySelector("[data-rule='" + id + "']");
/** An interface's row, wherever it is. @param {any} p @param {string} bsd */
const rowOf = (p, bsd) => p.document.querySelector("[data-interface='" + bsd + "']");
/** SLL's switch on an interface. @param {any} p @param {string} rule @param {string} bsd */
const sll = (p, rule, bsd) => p.page.store.controls.get("sll|" + rule + "|" + bsd);

test("a card per rule, green: what it checks; a row per interface that passes it, with its address a link home, and SLL's switch", { skip: SKIP }, async () => {
  const p = await openPage();
  assert.deepEqual([...p.$("rules").children].map(head), [
    { title: "office-wifi", line: "Wi-Fi “Office Wi-Fi”, 802.1X security, subnet 10.20.30.0/23", good: true, badge: "green" },
    { title: "office-ethernet", line: "Ethernet with router 10.20.40.1, subnet 10.20.40.0/23", good: true, badge: "green" },
  ]);
  assert.deepEqual([...p.$("rules").querySelectorAll(".iface-row")].map(row), [
    { name: "Office Wi-Fi", Type: "Wi-Fi", Interface: "en0", Address: "10.20.30.15", Security: "802.1X" },
    { name: "USB 10/100/1000 LAN", Type: "Ethernet", Interface: "en8", Address: "10.20.40.15", Router: "10.20.40.1" },
  ]);
  const links = [...p.$("rules").querySelectorAll("a")];
  assert.deepEqual(links.map((a) => [a.textContent, a.getAttribute("href"), a.getAttribute("target"), a.getAttribute("rel")]), [
    ["10.20.30.15", "https://10.20.30.15:8443/", "_blank", "noopener noreferrer"],
    ["10.20.40.15", "https://10.20.40.15:8443/", "_blank", "noopener noreferrer"],
  ]);
  assert.deepEqual([rowOf(p, "en0"), rowOf(p, "en8")].map((r) => r.getAttribute("title")), [
    "Trusted, network office-wifi: on Office Wi-Fi (WPA2_8021X)",
    "Trusted, network office-ethernet: on Ethernet (router 10.20.40.1, aa:bb:cc:dd:ee:ff)"]);
  const boxes = [sll(p, "office-wifi", "en0"), sll(p, "office-ethernet", "en8")];
  assert.deepEqual(boxes.map((b) => [b.getAttribute("role"), b.getAttribute("aria-label"), b.checked]),
    [["switch", "SLL on Office Wi-Fi, 10.20.30.15", true], ["switch", "SLL on USB 10/100/1000 LAN, 10.20.40.15", true]]);
  assert.ok(boxes.every((b) => b.closest(".iface-row").lastElementChild.contains(b)), "at the row's far right");
  assert.deepEqual([...p.$("rules").querySelectorAll(".sll-field .field-label")].map(text), ["On", "On"], "as in Services");
  assert.equal(p.$("untrusted").children.length, 0, "every interface is trusted: no card for the others");
  await p.close();
});

test("the home page's port follows the state; no link where its listener isn't open", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.home.port = 9443;
  for (const l of s.listeners) if (l.kind === "home") { l.port = 9443; if (l.interface === "en8") { l.status = "held"; l.reason = "why"; } }
  const p = await openPage({ state: s });
  assert.deepEqual([...p.$("rules").querySelectorAll("a")].map((a) => a.getAttribute("href")), ["https://10.20.30.15:9443/"]);
  assert.equal(fields(rowOf(p, "en8")).Address, "10.20.40.15", "still said");
  await p.close();
});

test("SLL switched off on an interface: its row alone turns, no link; the rule's card and shield stay green", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/switched-off.json") });
  assert.deepEqual([...p.$("rules").children].map((c) => [head(c).good, head(c).badge]), [[true, "green"], [true, "green"]], "the rule still trusts it");
  assert.deepEqual([rowOf(p, "en0"), rowOf(p, "en8")].map((r) => r.classList.contains("off")), [false, true]);
  assert.deepEqual([...p.$("rules").querySelectorAll("a")].map((a) => a.textContent), ["10.20.30.15"]);
  assert.equal(fields(rowOf(p, "en8")).Address, "10.20.40.15");
  assert.deepEqual([sll(p, "office-wifi", "en0").checked, sll(p, "office-ethernet", "en8").checked], [true, false]);
  await p.close();
});

test("the switch: one request for that interface, off and on again; its words; a refusal puts it back", { skip: SKIP }, async () => {
  /** @type {any} */
  let reply;
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s, answer: (req) => (req.method === "POST" ? reply : undefined) });
  const key = "sll|office-ethernet|en8";
  reply = { status: 200, body: fixture("actions/sll-switched.json") };
  const box = flip(p, key);
  assert.equal(p.text("message"), "Switching SLL off on USB 10/100/1000 LAN…");
  assert.ok(box.disabled, "disabled while it runs");
  s = fixture("state/switched-off.json");
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/networks/office-ethernet/sll", body: { interface: "en8", on: false } }]);
  assert.deepEqual(p.posts()[0].body, fixture("requests/sll.json"));
  assert.equal(p.text("message"), fixture("actions/sll-switched.json").message);
  assert.ok(rowOf(p, "en8").classList.contains("off"));

  // The Mac moved to another network meanwhile: refused, said, and the switch back as it was.
  reply = { status: 409, body: { error: "changed", message: "en8 isn't on office-ethernet now: the Mac's connections changed, so look again" } };
  flip(p, key);
  await p.quiet();
  assert.deepEqual(p.posts().at(-1), { path: "/api/v1/networks/office-ethernet/sll", body: { interface: "en8", on: true } });
  assert.equal(p.text("message"), "en8 isn't on office-ethernet now: the Mac's connections changed, so look again.");
  assert.equal(sll(p, "office-ethernet", "en8").checked, false);
  await p.close();
});

test("one rule, two interfaces: a row and a switch each", { skip: SKIP }, async () => {
  const s = fixture("state/switched-off.json");
  s.interfaces.push({ ...s.interfaces[1], bsd: "en9", address: "10.20.40.16", switched_off: undefined });
  s.listeners.push({ ...s.listeners.find((/** @type {any} */ l) => l.kind === "home"), interface: "en9", address: "10.20.40.16" });
  const p = await openPage({ state: s });
  assert.deepEqual([...card(p, "office-ethernet").querySelectorAll(".iface-row")].map((r) => [r.getAttribute("data-interface"),
    r.classList.contains("off"), r.querySelector("input").checked, r.querySelectorAll("a").length]), [["en8", true, false, 0], ["en9", false, true, 1]]);
  await p.close();
});

test("a rule nothing passes now: white, a grey shield, its own values since no row has them", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/troubles.json") });
  assert.deepEqual([...p.$("rules").children].map((c) => ({ ...head(c), rows: c.querySelectorAll(".iface-row").length,
    says: text(c.querySelector(".card-row.dim")) })), [
    { title: "office-wifi", line: "Wi-Fi “Office Wi-Fi”, 802.1X security, subnet 10.20.30.0/23", good: true, badge: "green", rows: 1, says: null },
    { title: "office-ethernet", line: "Ethernet with router 10.20.40.1, subnet 10.20.40.0/23", good: false, badge: "grey", rows: 0, says: "This Mac isn't on this network right now" },
    { title: "lab-wifi", line: "Wi-Fi “Lab Wi-Fi”, WPA2/WPA3 Personal security, subnet 10.20.60.0/23", good: false, badge: "grey", rows: 0,
      says: "This Mac isn't on this network right now" },
    { title: "annex-ethernet", line: "Ethernet with router 10.20.40.1, subnet 10.20.80.0/23", good: true, badge: "green", rows: 1, says: null },
  ]);
  // Trusted, but nothing can open on it: why, in its row.
  assert.equal(text(rowOf(p, "en8").querySelector(".row-note")),
    "Nothing opens here: no CA names 10.20.80.15: trust its network again, or replace the CAs");
  assert.equal(rowOf(p, "en8").querySelectorAll("a").length, 0);
  await p.close();
});

test("a new router behind the same address: untrusted, and its row says whose hardware address", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/new-router.json") });
  const en8 = rowOf(p, "en8"), why = "Not trusted: the router's hardware address aa:bb:cc:dd:ee:01 isn't aa:bb:cc:dd:ee:ff";
  assert.ok(p.$("untrusted-card").contains(en8));
  assert.equal(en8.getAttribute("title"), why);
  assert.equal(text(en8.querySelector(".sr-only")), why, "for a screen reader too");
  assert.equal(head(card(p, "office-ethernet")).badge, "grey");
  await p.close();
});

test("the untrusted interfaces: one grey card, those with a network a row each, the rest a list folded in one line, which a redraw leaves as it was; no switch, no link", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/first-install.json") });
  const u = p.$("untrusted-card");
  assert.deepEqual(head(u), { title: "Untrusted interfaces", line: "No rule lets these through, so nothing is served on them", good: false, badge: "grey" });
  assert.deepEqual([...u.querySelectorAll(".iface-row")].map(row), [
    { name: "Home Wi-Fi", Type: "Wi-Fi", Interface: "en0", Address: "192.168.1.20", Security: "WPA2 Personal" }]);
  assert.deepEqual([...u.querySelectorAll(".idle-list li")].map((li) => [text(li), li.getAttribute("title")]), [
    ["Thunderbolt Bridge bridge0", "Not trusted: it's a bridge between this Mac's Thunderbolt ports"],
    ["USB 10/100/1000 LAN en8", "Not trusted: it has no IPv4 address"]]);
  assert.equal(u.querySelectorAll("input, a, button").length, 0);
  assert.deepEqual([text(u.querySelector("summary")), u.querySelector("details").open], ["2 interfaces not connected to a network", false]);
  u.querySelector("details").open = true;
  p.page.render();
  assert.equal(p.$("untrusted-card").querySelector("details").open, true, "still open once redrawn");
  assert.equal(p.$("rules").children.length, 0);
  assert.equal(p.$("trust-offer").hidden, false);
  await p.close();
});

test("every interface the state has is on the page once, in every state", { skip: SKIP }, async () => {
  for (const name of STATES) {
    const s = fixture("state/" + name + ".json"), p = await openPage({ state: s });
    assert.deepEqual([...p.document.querySelectorAll("section [data-interface]")].map((e) => e.getAttribute("data-interface")).sort(),
      s.interfaces.map((/** @type {any} */ i) => i.bsd).sort(), name);
    await p.close();
  }
});

test("no interface: said, as it is before the daemon is ready", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.interfaces = [];
  const p = await openPage({ state: s });
  assert.equal(p.text("untrusted"), "No interface reported.");
  await p.close();
  const starting = await openPage({ state: fixture("state/starting.json") });
  assert.equal(starting.text("untrusted"), "Nothing to show until it's ready.");
  assert.ok(starting.$("trust").disabled);
  await starting.close();
});

test("a Wi-Fi whose name macOS hides: why, in plain words, and Ask for Location, which asks once per click", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/hidden-name.json") });
  const en0 = rowOf(p, "en0");
  assert.ok(p.$("untrusted-card").contains(en0), "no name, no rule");
  assert.equal(row(en0).name, "Wi-Fi", "what it is, for want of its name");
  assert.equal(en0.getAttribute("title"), "Not trusted: macOS hides its network's name (SSID)");
  assert.equal(text(en0.querySelector(".hidden-name")), "macOS hides this Wi-Fi's name until Secure Localhost Loophole may use Location. "
    + "It hasn't been allowed or refused yet. Ask for Location");
  assert.equal(p.document.querySelectorAll(".hidden-name").length, 1, "the Ethernet has no such note");
  const button = en0.querySelector(".hidden-name button");
  assert.deepEqual([button.textContent, button.disabled], ["Ask for Location", false]);
  click(p.window, button);
  await p.quiet();
  assert.deepEqual(p.posts(), [{ path: "/api/v1/location/request", body: {} }], "one request, the empty body");
  assert.equal(p.text("message"), fixture("location/asked.json").message);
  await p.close();
});

test("while the request runs, and while macOS hasn't said: the words, and a button only when no request runs", { skip: SKIP }, async () => {
  const s = fixture("state/hidden-name.json");
  const note = async (/** @type {any} */ location) => {
    const p = await openPage({ state: { ...s, location: { ...s.location, ...location } } });
    const n = rowOf(p, "en0").querySelector(".hidden-name");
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
  const denied = fixture("state/location-denied.json");
  assert.deepEqual(await note(denied.location),
    [why + " It's turned off: turn it on in System Settings › Privacy & Security › Location Services.", false], "macOS won't ask again: nothing to click");
});

test("the model: a rule's line and fields; the security in words; which untrusted interfaces get a row", () => {
  assert.deepEqual(["8021X", "PSK|SAE", "SAE|PSK", "PSK", "SAE", "WPA2_8021X", "8021X|PSK", "WPA3_8021X|WPA2_8021X", "", undefined].map(securityName),
    ["802.1X", "WPA2/WPA3 Personal", "WPA2/WPA3 Personal", "WPA2 Personal", "WPA3 Personal", "WPA2_8021X", "8021X or PSK",
      "WPA3_8021X or WPA2_8021X", "", ""]);
  assert.deepEqual(["WPA2_8021X", "FT_8021X", "WPA2_PSK", "WPA3_SAE", "NONE", undefined].map(reportedSecurity),
    ["802.1X", "802.1X", "WPA2 Personal", "WPA3 Personal", "NONE", ""]);
  const subnet = { key: "Subnet", value: "10.0.0.0/24" };
  assert.deepEqual(ruleFields({ id: "w", kind: "wifi", subnet: "10.0.0.0/24", ssid: "Cafe", security: "PSK" }),
    { key: "Wi-Fi", fields: [subnet, { key: "SSID", value: "Cafe" }, { key: "Security", value: "WPA2 Personal" }] });
  assert.deepEqual(ruleFields({ id: "e", kind: "ethernet", subnet: "10.0.0.0/24", router_in: "10.0.0.1/32" }),
    { key: "Ethernet (IPv4)", fields: [subnet, { key: "Router", fields: [{ key: "IP address", value: "10.0.0.1" }] }] },
    "no hardware address, no domain: no lines for them");
  const block = { id: "e", kind: "ethernet", subnet: "10.0.0.0/24", router_in: "10.0.0.0/29", server_in: "10.0.0.0/30" };
  assert.deepEqual(ruleFields(block),
    { key: "Ethernet (IPv4)", fields: [subnet, { key: "Router", fields: [{ key: "IP address", value: "10.0.0.0/29" }] },
      { key: "DHCP server", value: "10.0.0.0/30" }] }, "a block wider than a /32 as written");
  assert.deepEqual([ruleLine(block), ruleLine({ ...block, router_in: undefined })],
    ["Ethernet with a router in 10.0.0.0/29, subnet 10.0.0.0/24", "Ethernet, subnet 10.0.0.0/24"], "any router in the block passes");
  assert.deepEqual([["10.0.1.255", "10.0.0.0/23"], ["10.0.2.0", "10.0.0.0/23"], ["10.0.0.7", "10.0.0.7/32"], ["200.1.2.3", "0.0.0.0/0"]]
    .map(([a, c]) => inSubnet(a, c)), [true, false, true, true]);
  assert.equal(idleWords(1), "1 interface not connected to a network");
  const state = { interfaces: [{ bsd: "en0", address: "10.0.0.2", trusted: true }, { bsd: "en1", trusted: false },
    { bsd: "en2", address: "169.254.3.4", trusted: false }, { bsd: "en3", address: "10.1.0.2", trusted: false }, { bsd: "en4", ssid_hidden: true, trusted: false }] };
  assert.deepEqual([untrusted(state).connected, untrusted(state).idle].map((l) => l.map((i) => i.bsd)), [["en3", "en4"], ["en1", "en2"]],
    "an address of its own, or a name that's hidden; a self-assigned address is no network");
});

test("the ? beside the heading opens how trust rules work; Close gives focus back to it", { skip: SKIP }, async () => {
  const p = await openPage();
  const b = p.$("rules-help");
  assert.deepEqual([b.getAttribute("aria-label"), text(b)], ["How trust rules work", "?"]);
  click(p.window, b);
  assert.ok(p.$("rules-help-dialog").open);
  assert.equal(p.document.activeElement, p.$("rules-help-close"));
  assert.deepEqual([...p.$("rules-help-dialog").querySelectorAll("h3")].map(text), ["A Wi-Fi rule checks", "An Ethernet rule checks", "When it applies"]);
  click(p.window, p.$("rules-help-close"));
  assert.ok(!p.$("rules-help-dialog").open);
  assert.equal(p.document.activeElement, b);
  await p.close();
});
