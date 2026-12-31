// @ts-check
// The status bar, in the DOM tier (docs/DESIGN.md 5, 8): the first thing on the page, three columns: the trusted networks,
// the enrolled devices, the services, each counted, with a chip for each: green, it works; amber, a problem; grey, switched
// off; white, on or trusted but not in use now, which its tooltip and a screen reader get in words. On no trusted network:
// why nothing is served, and Trust a network. No links: an address leads somewhere only in the Network section. Hidden
// until the daemon is ready, when a banner says why instead. Its words are model/status.js's. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, SKIP } from "./lib/dom-env.js";
import { text } from "./lib/cards.js";
import { NOW, openPage } from "./lib/page.js";
import { fixture, STATES } from "./fixtures.js";
import { liveAddresses } from "../ui/model/networks.js";
import { statusOf } from "../ui/model/status.js";

/** A column as drawn: its title, what's beneath it, its chips, colour first, and its button. @param {any} p @param {string} name */
function column(p, name) {
  const c = p.$("status").querySelector("[data-column='" + name + "']");
  return { title: text(c.querySelector(".status-title")), sub: text(c.querySelector(".status-sub")),
    chips: [...c.querySelectorAll(".chip")].map((x) => x.className.replace("chip chip-", "") + ": "
      + [...x.querySelectorAll(".chip-lead, .chip-name")].map(text).join(" ")),
    buttons: [...c.querySelectorAll("button")].map(text) };
}
/** A column's tooltips. @param {any} p @param {string} name */
const tips = (p, name) => [...p.$("status").querySelectorAll("[data-column='" + name + "'] .chip")].map((c) => c.getAttribute("title"));

test("at the desk: networks, devices and services, counted, a chip each, coloured by how it is and saying so", { skip: SKIP }, async () => {
  const p = await openPage();
  await p.quiet();
  assert.deepEqual([...p.$("status").children].map((c) => c.getAttribute("data-column")), ["networks", "devices", "services"]);
  assert.deepEqual(column(p, "networks"), { title: "2 trusted networks", sub: null,
    chips: ["live: 10.20.30.15 Office Wi-Fi", "live: 10.20.40.15 USB 10/100/1000 LAN"], buttons: [] });
  assert.deepEqual(column(p, "devices"), { title: "2 enrolled devices", sub: null, chips: ["live: My iPad", "idle: My iPhone"], buttons: [] });
  assert.deepEqual(tips(p, "devices"), ["My iPad: last seen 14 minutes ago", "My iPhone: never seen"]);
  assert.deepEqual(column(p, "services"), { title: "4 services", sub: null,
    chips: ["live: Notes", "warn: Build Logs", "off: Dashboard", "off: Storybook"], buttons: [] }, "never the home page");
  assert.deepEqual(tips(p, "services"), ["Notes: live", "Build Logs: app not running", "Dashboard: switched off", "Storybook: switched off"]);
  for (const c of p.$("status").querySelectorAll(".chip")) {
    assert.ok((c.getAttribute("title") || "").endsWith(text(c.querySelector(".sr-only"))?.slice(2) || "?"), "the colour in words, for a screen reader too");
  }
  assert.equal(p.$("status").querySelectorAll("a").length, 0);
  assert.ok([...p.$("status").querySelectorAll("svg")].every((e) => e.closest("[aria-hidden='true']")), "the icons are decoration");
  await p.close();
});

test("a network switched off: still counted, its chip grey, no word added; off on all: the services wait, white", { skip: SKIP }, async () => {
  let s = fixture("state/switched-off.json");
  const p = await openPage({ state: () => s });
  assert.deepEqual(column(p, "networks"), { title: "2 trusted networks", sub: null,
    chips: ["live: 10.20.30.15 Office Wi-Fi", "off: 10.20.40.15 USB 10/100/1000 LAN"], buttons: [] });
  s = structuredClone(s);
  s.interfaces[0].switched_off = true;
  s.listeners = [];
  for (const v of s.services) if (v.enabled) v.state = { state: "waiting", reason: "SLL is switched off on every trusted interface" };
  await p.load();
  assert.deepEqual(column(p, "networks").chips, ["off: 10.20.30.15 Office Wi-Fi", "off: 10.20.40.15 USB 10/100/1000 LAN"]);
  assert.equal(column(p, "networks").title, "2 trusted networks");
  assert.deepEqual(column(p, "services").chips, ["idle: Notes", "idle: Build Logs", "off: Dashboard", "off: Storybook"]);
  assert.equal(tips(p, "services")[0], "Notes: waiting for a trusted network");
  await p.close();
});

test("away, and a fresh install: why nothing is served, and Trust a network, which opens its dialog and gets focus back", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/away.json") });
  assert.deepEqual(column(p, "networks"), { title: "Not on a trusted network",
    sub: "Nothing is served right now. SLL starts again by itself on a trusted network.", chips: [], buttons: ["Trust a network"] });
  assert.deepEqual(column(p, "services").chips, ["idle: Notes", "idle: Build Logs", "off: Dashboard", "off: Storybook"]);
  click(p.window, p.$("status").querySelector("button"));
  await p.quiet();
  assert.ok(p.$("trust-dialog").open);
  click(p.window, p.$("trust-close"));
  assert.equal(p.document.activeElement, p.$("status").querySelector("button"), "focus back on the bar's button, not the section's");
  await p.close();

  const fresh = await openPage({ state: fixture("state/first-install.json") });
  assert.deepEqual(column(fresh, "networks"), { title: "No network is trusted yet", sub: "Nothing is served. Trust a network to start.",
    chips: [], buttons: ["Trust a network"] });
  assert.deepEqual([column(fresh, "devices"), column(fresh, "services")].map((c) => [c.title, c.chips]), [["No enrolled devices", []], ["No services yet", []]]);
  await fresh.close();
});

test("trusted, but nothing open there: amber, never green, and why; a rule the Mac isn't on: white, by its network's name", { skip: SKIP }, async () => {
  const s = fixture("state/troubles.json");
  const p = await openPage({ state: s });
  assert.deepEqual(column(p, "networks"), { title: "4 trusted networks", sub: null, buttons: [],
    chips: ["live: 10.20.30.15 Office Wi-Fi", "warn: 10.20.80.15 USB 10/100/1000 LAN", "idle: office-ethernet", "idle: Lab Wi-Fi"] });
  assert.deepEqual(tips(p, "networks").slice(1), [
    "USB 10/100/1000 LAN: nothing opens here: no CA names 10.20.80.15: trust its network again, or replace the CAs",
    "office-ethernet: trusted, but this Mac isn't on this network right now", "Lab Wi-Fi: trusted, but this Mac isn't on this network right now"]);
  assert.deepEqual([column(p, "services").chips[0], tips(p, "services")[0]], ["warn: Notes", "Notes: not open at 10.20.30.15: Services says why"]);
  await p.close();
  for (const l of s.listeners) l.status = "held";
  const q = await openPage({ state: s });
  assert.equal(column(q, "networks").chips[0], "warn: 10.20.30.15 Office Wi-Fi");
  assert.equal(tips(q, "networks")[0], "Office Wi-Fi: nothing is open here: Services says why");
  await q.close();
});

test("hidden until the daemon is ready: a banner says why then; every state has words", { skip: SKIP }, async () => {
  for (const name of STATES) {
    const p = await openPage({ state: fixture("state/" + name + ".json") });
    const hidden = name === "starting" || name === "refused";
    assert.equal(p.$("status").hidden, hidden, name);
    assert.equal(p.$("status").children.length, hidden ? 0 : 3, name);
    await p.close();
  }
});

test("the model: networks counted by rule, a chip for each interface; null until the daemon is ready", () => {
  const s = fixture("state/desk.json");
  s.interfaces[1].network = "office-wifi";
  s.rules.pop();
  const networks = statusOf(s, null, NOW)?.networks;
  assert.deepEqual([networks?.title, networks?.chips.length], ["1 trusted network", 2], "two interfaces one rule trusts: one network, a chip each");
  assert.equal(statusOf({ ...s, health: { state: "starting" } }, null, NOW), null);
});

test("the model: open listeners only, each address once, its CAs by number", () => {
  const s = fixture("state/desk.json");
  assert.deepEqual(liveAddresses(s).map((x) => [x.address, x.iface.bsd, x.rule.id, x.cas]),
    [["10.20.30.15", "en0", "office-wifi", [1]], ["10.20.40.15", "en8", "office-ethernet", [1]]]);
  s.listeners[0] = { ...s.listeners[0], ca: 3 };
  assert.deepEqual(liveAddresses(s)[0].cas, [1, 3], "should listeners ever present several CAs' certificates: each, by number");
  assert.deepEqual(liveAddresses(fixture("state/away.json")), []);
  assert.deepEqual(liveAddresses({}), []);
  // The setup's listener counts: SLL is live there too.
  const setup = fixture("state/setup-open.json");
  setup.listeners = setup.listeners.filter((/** @type {any} */ l) => l.kind === "setup");
  assert.deepEqual(liveAddresses(setup).map((x) => x.address), ["10.20.30.15"]);
});
