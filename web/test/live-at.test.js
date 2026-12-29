// @ts-check
// Where SLL is live, in the DOM tier (docs/DESIGN.md 5, 8). The Services table's State is a short state only, a dot and
// "live" (green), "no backend", "off", or "waiting: <why>", the same for every address, so no address in it; held and failed listeners
// still listed beneath their service. Live at, below it: a row for each address SLL has a listener open at now.
// Address: the bare address, a link to the home page there (https://<address>:<home port>/, in a new tab). Interface:
// its label with the badge of what it is, or blank. Trusted: the label of the rule that trusts it, or blank. Subnet:
// that rule's subnet, or blank. Server certificate · CA: the short fingerprint of the server certificate presented
// there, a link to its pop-up, then the CA, a link to its pop-up; "opens the home page at <address>:<port>" the
// address link's tooltip. No such address: a line that says so. Nothing beneath it: the home page's port and state are
// its row in the Services table, and no note says where the addresses lead. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { click, press, SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture, STATES } from "./fixtures.js";
import { liveAddresses } from "../ui/model/networks.js";

/** The Live at table: its header, and each row's cells as text. @param {any} p */
function liveAt(p) {
  const t = p.$("live-at");
  return {
    head: [...t.querySelectorAll("thead th")].map((th) => th.textContent),
    rows: [...t.querySelectorAll("tbody tr")].map((tr) => [...tr.children].map((td) => td.textContent.replace(/\s+/g, " ").trim())),
  };
}

/** A Live at row, by its address. @param {any} p @param {string} a */
const rowAt = (p, a) => p.$("live-at").querySelector("[data-address='" + a + "']");

/** A link's text, href, target, rel and tooltip. @param {any} a */
const link = (a) => [a.textContent, a.getAttribute("href"), a.getAttribute("target"), a.getAttribute("rel"), a.getAttribute("title")];

/** A State cell of the Services table. @param {any} p @param {string} id */
const stateOf = (p, id) => p.$("services").querySelector("[data-service='" + id + "']").children[6];
/** The Services table's home page row. @param {any} p */
const homeRow = (p) => p.$("services").querySelector("tr[data-home]");

const SERVER = "server-" + "41f7".repeat(16), CA = "ca-" + "b8d2".repeat(16);
const url = (/** @type {string} */ id) => "/api/v1/certificates/" + id;

test("the Services' State: a short state only, live green, off, waiting with why; no address in it", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/desk.json") });
  assert.deepEqual(["notes", "build-logs", "dashboard", "storybook"].map((id) => [stateOf(p, id).className, stateOf(p, id).textContent,
    [...stateOf(p, id).children].map((e) => e.className)]),
  [["state state-live", "●live", ["dot"]], ["state state-nobackend", "●no backend", ["dot"]], ["state state-off", "●off", ["dot"]],
    ["state state-off", "●off", ["dot"]]],
  "its dot and a word or two, no list, no link");
  assert.deepEqual([...p.$("services").querySelectorAll("a")].map((a) => a.getAttribute("href")),
    ["http://localhost:4280", "http://localhost:4290", "http://localhost:5173", "http://localhost:16006"], "no link in it but localhost's");
  assert.doesNotMatch(p.text("services"), /\d+\.\d+\.\d+\.\d+/, "no address in it");
  await p.close();

  const away = await openPage({ state: fixture("state/away.json") });
  assert.deepEqual([stateOf(away, "notes").className, stateOf(away, "notes").textContent],
    ["state state-waiting", "●waiting: the Mac isn't on a trusted network now"]);
  await away.close();

  // Held and failed listeners stay listed beneath their service, with why; the State stays a word.
  const t = await openPage({ state: fixture("state/troubles.json") });
  assert.deepEqual([stateOf(t, "notes").textContent, stateOf(t, "build-logs").textContent], ["●live", "●no backend"],
    "Build Logs: nothing on 127.0.0.1:4290 in the scan");
  assert.deepEqual([...t.$("services").querySelectorAll("tr.issues-row .issue")].map((li) => li.textContent), [
    "Failed at 10.20.30.15:4280 Office Wi-Fi (en0 · Wi-Fi): the address is in use",
    "Held at 10.20.30.15:4290 Office Wi-Fi (en0 · Wi-Fi): another app listens on every address at port 4290: node (pid 4242)",
  ]);
  await t.close();
});

test("Live at: a row per address, the address a link to its home page, its interface, rule, subnet, certificate and CA", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  const p = await openPage({ state: s });
  assert.equal(p.$("live-at").getAttribute("aria-labelledby"), "live-at-title");
  assert.equal(p.text("live-at-title"), "Live at");
  assert.deepEqual(liveAt(p), {
    head: ["Address", "Interface", "Trusted", "Subnet", "Server certificate · CA"],
    rows: [
      ["10.20.30.15", "Office Wi-Fi (en0 · Wi-Fi)", "office-wifi", "10.20.30.0/23", "41F7 41F7 41F7 41F7 … · CA 1"],
      ["10.20.40.15", "Ethernet (en8 · USB 10/100/1000 LAN)", "office-ethernet", "10.20.40.0/23", "41F7 41F7 41F7 41F7 … · CA 1"],
    ],
  });
  const rows = [...p.$("live-at").querySelectorAll("tbody tr")];
  assert.deepEqual(rows.map((r) => r.getAttribute("data-address")), ["10.20.30.15", "10.20.40.15"]);
  // Address: the bare address, a link to the home page there, in a new tab.
  assert.deepEqual(rows.map((r) => link(r.children[0].querySelector("a"))), [
    ["10.20.30.15", "https://10.20.30.15:8443/", "_blank", "noopener noreferrer", "opens the home page at 10.20.30.15:8443"],
    ["10.20.40.15", "https://10.20.40.15:8443/", "_blank", "noopener noreferrer", "opens the home page at 10.20.40.15:8443"],
  ]);
  // Interface: the label with the badge of what it is, never the seal.
  assert.deepEqual(rows.map((r) => [r.children[1].firstChild.className, r.children[1].querySelector(".iface-badge").getAttribute("data-badge"),
    r.children[1].querySelector(".iface-badge").getAttribute("aria-label"), r.children[1].querySelectorAll("svg").length]),
  [["iface-label", "🛜", "Wi-Fi", 0], ["iface-label", "🔌", "Ethernet", 0]]);
  // Trusted: the rule's label, the seal and the bold id, as the interfaces table's Trusted has it.
  assert.deepEqual(rows.map((r) => [r.children[2].firstChild.className, r.children[2].querySelector(".rule-name").textContent,
    r.children[2].querySelector("svg").getAttribute("class"), r.children[2].querySelector(".rule-badge").getAttribute("title")]),
  [["rule-label", "office-wifi", "trusted-badge", "Passes now on en0"], ["rule-label", "office-ethernet", "trusted-badge", "Passes now on en8"]]);
  assert.equal(rows[0].children[2].innerHTML, p.$("interfaces").querySelector("[data-interface='en0']").children[2].innerHTML.replace(/<div.*$/, ""));
  // Server certificate · CA: the short fingerprint, a link to the server certificate's pop-up, then the CA's.
  for (const r of rows) {
    const [server, ca, ...more] = [...r.children[4].querySelectorAll("a")];
    assert.equal(more.length, 0);
    assert.deepEqual([server.textContent, server.getAttribute("href"), server.getAttribute("data-cert"), server.className,
      server.getAttribute("title"), server.parentElement.className],
    ["41F7 41F7 41F7 41F7 …", url(SERVER), SERVER, "cert-link", "Show CA 1's server certificate", "fp"]);
    assert.deepEqual([ca.textContent, ca.getAttribute("href"), ca.getAttribute("data-cert"), ca.getAttribute("title")],
      ["CA 1", url(CA), CA, "Show CA 1's certificate"]);
    assert.deepEqual([...r.children[4].firstChild.childNodes].map((n) => n.nodeType === 3 ? n.textContent : n.tagName), ["SPAN", " · ", "A"]);
  }
  await p.close();
});

test("Live at follows the home port, and every CA: the replaced CAs' third, its own server certificate", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.home.port = 9443;
  for (const l of s.listeners) if (l.kind === "home") l.port = 9443;
  const p = await openPage({ state: s });
  assert.deepEqual([...p.$("live-at").querySelectorAll("tbody tr td:first-child a")].map((a) => a.getAttribute("href")),
    ["https://10.20.30.15:9443/", "https://10.20.40.15:9443/"]);
  assert.deepEqual([...p.$("live-at").querySelectorAll("tbody tr td:first-child a")].map((a) => a.getAttribute("title")),
    ["opens the home page at 10.20.30.15:9443", "opens the home page at 10.20.40.15:9443"]);
  assert.equal(homeRow(p).children[3].textContent, ":9443", "the home page's row, on its port");
  await p.close();

  const r = fixture("state/replaced.json");
  const q = await openPage({ state: r });
  assert.deepEqual(liveAt(q).rows.map((x) => x[4]), ["5E3A 5E3A 5E3A 5E3A … · CA 3", "5E3A 5E3A 5E3A 5E3A … · CA 3"]);
  assert.deepEqual([...rowAt(q, "10.20.40.15").children[4].querySelectorAll("a")].map((a) => a.getAttribute("href")),
    [url(r.cas[2].server.certificate), url(r.cas[2].certificate)], "CA 3's, not the retired ones'");
  await q.close();
});

test("nothing live: one line says so, no header; the home page's state in its row; before it's ready, nothing to show", { skip: SKIP }, async () => {
  const away = await openPage({ state: fixture("state/away.json") });
  assert.deepEqual(liveAt(away), { head: [], rows: [["Not live at any address now."]] });
  assert.equal(away.$("live-at").querySelector("td").className, "dim");
  assert.deepEqual([homeRow(away).children[6].className, homeRow(away).children[6].textContent],
    ["state state-waiting", "●waiting: the Mac isn't on a trusted network now"]);
  await away.close();

  const fresh = await openPage({ state: fixture("state/first-install.json") });
  assert.deepEqual(liveAt(fresh).rows, [["Not live at any address now."]]);
  assert.equal(homeRow(fresh).children[6].textContent, "●waiting: no network is trusted yet");
  await fresh.close();

  for (const name of ["starting", "refused"]) {
    const p = await openPage({ state: fixture("state/" + name + ".json") });
    assert.deepEqual(liveAt(p).rows, [["Nothing to show until it's ready."]], name);
    await p.close();
  }

  // Only held or failed listeners at an address: not live there.
  const t = fixture("state/troubles.json");
  for (const l of t.listeners) if (l.kind === "home") { l.status = "held"; l.reason = "CA 1 has no server certificate: none issued yet"; }
  const q = await openPage({ state: t });
  assert.deepEqual(liveAt(q).rows, [["Not live at any address now."]]);
  const beneath = homeRow(q).nextElementSibling;
  assert.equal(beneath.className, "issues-row");
  assert.deepEqual([...beneath.querySelectorAll(".issue")].map((li) => li.textContent),
    ["Held at 10.20.30.15:8443 Office Wi-Fi (en0 · Wi-Fi): CA 1 has no server certificate: none issued yet"], "home's held listener beneath its row");
  await q.close();
});

test("the edges: an address on an untrusted interface, one no interface has, a rule the state doesn't list, a CA with no certificate", { skip: SKIP }, async () => {
  const s = fixture("state/troubles.json");
  // en8 trusted by a rule the state doesn't list; an address no interface has; one on an untrusted interface (en0 not
  // trusted now, its listener still open); and one under CA 2, which has no certificate loaded.
  s.interfaces[0] = { ...s.interfaces[0], trusted: false, network: undefined, reason: "SSID \"Office Wi-Fi\" isn't trusted" };
  s.interfaces[1] = { ...s.interfaces[1], network: "gone-ethernet", unusable: undefined };
  /** @param {string} address @param {string} bsd @param {number} ca */
  const open = (address, bsd, ca) => ({ address, ca, interface: bsd, kind: "home", port: 8443, service: "home", status: "open" });
  s.listeners.push(open("10.20.80.15", "en8", 1), open("10.20.50.15", "en9", 1), open("10.20.60.15", "en10", 2));
  const p = await openPage({ state: s });
  assert.deepEqual(liveAt(p).rows, [
    ["10.20.30.15", "Office Wi-Fi (en0 · Wi-Fi)", "", "", "41F7 41F7 41F7 41F7 … · CA 1"],
    ["10.20.80.15", "Ethernet (en8 · USB 10/100/1000 LAN)", "gone-ethernet", "", "41F7 41F7 41F7 41F7 … · CA 1"],
    ["10.20.50.15", "", "", "", "41F7 41F7 41F7 41F7 … · CA 1"],
    ["10.20.60.15", "", "", "", "no server certificate · CA 2"],
  ], "by the interfaces' order, then by address; blank where there's nothing to say");
  assert.deepEqual([...rowAt(p, "10.20.30.15").children].slice(2, 4).map((td) => td.childNodes.length), [0, 0], "blank: no node at all");
  assert.equal(rowAt(p, "10.20.50.15").children[1].childNodes.length, 0);
  assert.equal(rowAt(p, "10.20.50.15").querySelector("td a").getAttribute("href"), "https://10.20.50.15:8443/", "still a link to its home page");
  const ca2 = rowAt(p, "10.20.60.15").children[4];
  assert.deepEqual([ca2.querySelectorAll("a").length, ca2.querySelector(".dim").textContent], [0, "no server certificate"],
    "CA 2's certificate isn't loaded: its number, no link");
  await p.close();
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

test("nothing beneath Live at: no note on where the addresses lead, and no bookmark sentence, in any state", { skip: SKIP }, async () => {
  for (const name of STATES) {
    const q = await openPage({ state: fixture("state/" + name + ".json") });
    assert.equal(q.$("home"), null, name + ": no note's element");
    assert.doesNotMatch(q.text("page"), /bookmark|Each address opens|<address>/i, name);
    assert.equal(q.$("live-at").closest(".scroll").nextElementSibling, null, name + ": Live at ends the section");
    await q.close();
  }
});

test("Live at's links open the pop-ups: the CA's and the server certificate's; Esc gives focus back to that row's link", { skip: SKIP }, async () => {
  let s = fixture("state/desk.json");
  const p = await openPage({ state: () => s });
  /** @param {string} a @param {number} n */
  const linkOf = (a, n) => rowAt(p, a).children[4].querySelectorAll("a")[n];
  const ca = linkOf("10.20.40.15", 1);
  assert.ok(click(p.window, ca).defaultPrevented, "the pop-up, not the JSON");
  assert.deepEqual([p.$("cert-dialog").open, p.$("page").inert, p.text("cert-title"), p.text("cert-body")], [true, true, "CA 1", "Loading…"]);
  await p.quiet();
  assert.equal(p.requests.at(-1)?.url, url(CA));
  assert.equal(p.text("cert-title"), fixture("certificates/ca.json").certificate.common_name);
  // The poll redraws the table meanwhile: focus goes back to the new link in the same row, not the other row's.
  s = { ...s, generation: 43 };
  await p.load();
  const redrawn = linkOf("10.20.40.15", 1);
  assert.notEqual(redrawn, ca);
  press(p.window, p.$("cert-dialog"), "Escape");
  await p.quiet();
  assert.deepEqual([p.$("cert-dialog").open, p.$("page").inert], [false, false]);
  assert.equal(p.document.activeElement, redrawn);

  // The server certificate's link opens the server certificate.
  assert.ok(click(p.window, linkOf("10.20.30.15", 0)).defaultPrevented);
  assert.equal(p.text("cert-title"), "CA 1's server certificate");
  await p.quiet();
  assert.equal(p.requests.at(-1)?.url, url(SERVER));
  press(p.window, p.$("cert-dialog"), "Escape");
  await p.quiet();
  assert.equal(p.document.activeElement, linkOf("10.20.30.15", 0));
  await p.close();
});
