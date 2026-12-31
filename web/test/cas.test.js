// @ts-check
// Certificates in the DOM tier (docs/DESIGN.md 3, 4, 8): a card for each certificate authority: its subnets, each with
// the interfaces on it now as chips, or "Not in use"; until when; its short fingerprint, a link to its certificate; then a
// row for each server certificate it signed: the addresses it names, the same way; until when; its fingerprint.
// Green while it's in use, grey once retired, outlined in red with why when it can't be used. Remove only for one no rule
// uses. Replace the CA in the section's head. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { SKIP } from "./lib/dom-env.js";
import { fields, head, text } from "./lib/cards.js";
import { openPage } from "./lib/page.js";
import { fixture } from "./fixtures.js";

process.env.TZ = "UTC";

/** A CA's card. @param {any} p @param {number} n */
const card = (p, n) => p.$("cas").querySelector("[data-ca='" + n + "']");
/** A CA's server certificates' rows. @param {any} c */
const servers = (c) => [...c.querySelectorAll(".server-row")];
/** A row's small table: its heads, then each line's value and its chips, colour first. @param {any} e */
const where = (e) => { const t = e.querySelector("table.where"); return [[...t.querySelectorAll("th")].map(text).join(" | "),
  ...[...t.querySelectorAll("tbody tr")].map((r) => text(r.children[0]) + " | " + [...r.querySelectorAll(".chip")].map((c) =>
    c.className.replace("chip chip-", "") + " " + [...c.querySelectorAll(".chip-lead, .chip-name")].map(text).join(" ")).join(", "))]; };

test("one CA: green; its subnets and its server certificate's addresses, each with what's on it now; until when; no Remove while rules use it", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.cas[0].server.addresses.push("10.20.50.15");
  const p = await openPage({ state: s });
  const c = card(p, 1);
  assert.deepEqual(head(c), { title: "Certificate authority (CA 1)", good: true, badge: "green",
    line: "Installed on the enrolled devices" });
  assert.equal(c.querySelector(".card-title").getAttribute("title"), "Example MacBook Pro, SLL CA 1", "its certificate's name, in the tooltip");
  assert.deepEqual(where(c.querySelector(".card-head")), ["Subnets | Currently on",
    "10.20.30.0/23 | live 10.20.30.15 Office Wi-Fi", "10.20.40.0/23 | live 10.20.40.15 USB 10/100/1000 LAN"]);
  assert.deepEqual(fields(c.querySelector(".card-head")), { "Valid until": "21/12/2036", Fingerprint: "B8D2 B8D2 … B8D2 B8D2" });
  const [v, ...more] = servers(c);
  assert.equal(more.length, 0);
  assert.equal(text(v.querySelector(".row-title")), "Server certificate");
  assert.deepEqual([fields(v)["Valid until"], fields(v).Fingerprint], ["18/01/2028", "41F7 41F7 … 41F7 41F7"]);
  assert.deepEqual(where(v), ["Addresses | Currently on", "10.20.30.15 | live Office Wi-Fi", "10.20.40.15 | live USB 10/100/1000 LAN",
    "10.20.50.15 | idle Not in use"], "one a line; what has it now, whose address stands beside it, or nothing");
  assert.equal(v.querySelector(".chip-idle").getAttribute("title"), "No interface has this address now");
  assert.equal(c.querySelectorAll("button").length, 0, "no Remove while rules use it");
  assert.equal(p.$("replace").textContent, "Replace the CA");
  assert.ok(p.$("replace").closest("section").contains(c));
  await p.close();
});

test("a server certificate about to run out, or run out, is warned of; one naming nothing says so", { skip: SKIP }, async () => {
  const s = fixture("state/away.json");
  s.cas[0].server.addresses = [];
  s.cas[0].server.not_after = "2027-01-05T08:00:00Z";
  const p = await openPage({ state: s });
  const [v] = servers(card(p, 1));
  assert.deepEqual([fields(v).Addresses, fields(v)["Valid until"]], ["None yet", "05/01/2027, in 12 days"]);
  assert.ok(v.querySelector(".expiry-soon"));
  await p.close();
});

test("several CAs: the one in use green; retired ones grey; one that can't be used says why; Remove only where no rule uses it", { skip: SKIP }, async () => {
  const s = fixture("state/replaced.json");
  const p = await openPage({ state: s });
  assert.deepEqual([...p.$("cas").children].map((c) => [c.className, servers(c).length]),
    [["card plain retired", 0], ["card plain retired", 0], ["card good", 1]]);
  assert.equal(head(card(p, 1)).line, "Retired: a newer one took its place");
  assert.deepEqual(where(card(p, 1)).slice(1), ["10.20.30.0/23 | idle Not in use", "10.20.40.0/23 | idle Not in use"], "the newer one serves them");
  assert.deepEqual(where(card(p, 3)).slice(1), ["10.20.30.0/23 | live 10.20.30.15 Office Wi-Fi",
    "10.20.40.0/23 | live 10.20.40.15 USB 10/100/1000 LAN", "10.20.60.0/23 | idle Not in use"], "and one the Mac isn't on now");
  assert.deepEqual([fields(card(p, 2)).Fingerprint, fields(card(p, 2))["Valid until"]], ["Not loaded", "–"]);
  assert.equal(servers(card(p, 3))[0].querySelector("a.cert-link").getAttribute("data-cert"), s.cas[2].server.certificate);
  assert.equal(p.$("replace").textContent, "Replace the CA", "one in use");
  await p.close();

  const t = await openPage({ state: fixture("state/troubles.json") });
  const ca2 = card(t, 2), ca3 = card(t, 3);
  assert.deepEqual([ca2.className, head(ca2).badge, text(ca2.querySelector(".no"))],
    ["card troubled", "grey", "Can't be used: its key isn't in the keychain (account ca-2)"]);
  assert.deepEqual([...t.$("cas").querySelectorAll("button")].map(text), ["Remove CA 3"]);
  assert.ok(ca3.contains(t.$("cas").querySelector("button")));
  assert.equal(t.$("replace").textContent, "Replace the CAs", "two not retired");
  await t.close();

  const none = fixture("state/desk.json");
  delete none.cas[0].server;
  const q = await openPage({ state: none });
  assert.equal(text(card(q, 1).querySelector(".card-row")), "No server certificate now");
  await q.close();
});

test("a CA no rule uses any more: said, and removable", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.rules = [];
  s.cas[0].rules = [];
  const p = await openPage({ state: s });
  assert.equal(head(card(p, 1)).line, "Installed on the enrolled devices. No trust rule uses it");
  assert.deepEqual([...card(p, 1).querySelectorAll("button")].map(text), ["Remove CA 1"]);
  await p.close();
});

test("SLL switched off on the Ethernet: its chips grey here too; an interface no rule trusts, white", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/switched-off.json") });
  assert.equal(where(card(p, 1).querySelector(".card-head"))[2], "10.20.40.0/23 | off 10.20.40.15 USB 10/100/1000 LAN");
  assert.equal(where(servers(card(p, 1))[0])[2], "10.20.40.15 | off USB 10/100/1000 LAN");
  await p.close();
  const q = await openPage({ state: fixture("state/new-router.json") });
  assert.equal(where(card(q, 1).querySelector(".card-head"))[2], "10.20.40.0/23 | idle Not in use");
  assert.equal(where(servers(card(q, 1))[0])[2], "10.20.40.15 | idle USB 10/100/1000 LAN", "it has the address, but isn't trusted");
  await q.close();
});

test("no CA yet: said; nothing to replace", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/first-install.json") });
  assert.equal(p.text("cas"), "None yet. Trusting a network makes one, for its subnet.");
  assert.ok(p.$("replace").disabled);
  await p.close();
});
