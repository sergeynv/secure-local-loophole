// @ts-check
// Server certificates and CAs in the DOM tier (docs/DESIGN.md 3, 4, 8): the section is named for both, its intro says
// what a server certificate is. Each CA as before (its number and name, Names, SHA-256 a link, Used by, retired, its
// problem, "Remove its rules first…" or Remove), and beneath it, as a tree, each server certificate it issued: "server
// certificate <short fingerprint> until DD/MM/YYYY", the fingerprint a link to its pop-up, then "naming:" and a line
// for each address it names, "<address> <its interface's label> <that one's rule's label>", an address no interface
// has now left bare. Replace the CAs stays beneath. New in SLL.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { SKIP } from "./lib/dom-env.js";
import { openPage } from "./lib/page.js";
import { fixture, WEB } from "./fixtures.js";

process.env.TZ = "UTC";

/** An element's parts, one level down: each child element's tag and class, or a text node's text. @param {any} e */
const parts = (e) => [...e.childNodes].map((n) => (n.nodeType === 3 ? n.textContent : n.tagName + "." + n.className));

/** A CA's card. @param {any} p @param {number} n */
const card = (p, n) => p.$("cas").querySelector("[data-ca='" + n + "']");

/** A CA's tree: each server certificate's line, and its naming lines. @param {any} c */
const tree = (c) => [...c.querySelectorAll(":scope > ul.server-certs > li")].map((li) => ({
  line: (li.querySelector(".server-line") || li).textContent,
  naming: [...li.querySelectorAll(".server-naming ul.addresses > li")].map((x) => x.textContent),
}));

test("the section: Server certificates and CAs, its intro naming the server certificates", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/desk.json") });
  assert.equal(p.text("cas-title"), "Server certificates and CAs");
  const intro = p.$("cas-title").nextElementSibling;
  assert.match(intro.textContent.replace(/\s+/g, " "), /^Each device trusts these CAs\. .*server certificate.*names this Mac's addresses/);
  assert.ok(intro.textContent.includes("Nothing replaces or removes a CA unless you do it here."));
  assert.equal(p.$("replace").textContent, "Replace the CAs…");
  assert.equal(p.$("replace").closest("section"), p.$("cas").closest("section"), "Replace stays in the section");
  await p.close();
});

test("one CA: its server certificate nested beneath it, a line each address it names, with its interface and rule", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.cas[0].server.addresses.push("10.20.50.15");
  const p = await openPage({ state: s });
  const c = card(p, 1);
  assert.deepEqual(parts(c), ["H3.", "DL.kv", "UL.server-certs", "P.dim"], "the CA, its fields, its tree, then how to remove it");
  assert.deepEqual([...c.querySelectorAll("dl.kv dt")].map((e) => e.textContent), ["Names", "SHA-256", "Used by"],
    "the server certificate isn't one of its fields any more: it's beneath");
  assert.deepEqual([...c.querySelectorAll("dl.kv dd")].map((e) => e.textContent), ["10.20.30.0/23, 10.20.40.0/23",
    "B8D2 ".repeat(16).trim(), "office-wifi and office-ethernet"]);
  assert.equal(c.querySelector("ul.server-certs").getAttribute("aria-label"), "CA 1's server certificates");
  assert.deepEqual(tree(c), [{
    line: "server certificate 41F7 41F7 41F7 41F7 … until 18/01/2028",
    naming: ["10.20.30.15 Office Wi-Fi (en0 · Wi-Fi) office-wifi", "10.20.40.15 Ethernet (en8 · USB 10/100/1000 LAN) office-ethernet",
      "10.20.50.15"],
  }]);
  const li = c.querySelector("ul.server-certs > li");
  assert.deepEqual([li.className, li.getAttribute("data-server")], ["server-cert", s.cas[0].server.sha256]);
  const a = li.querySelector(".server-line a.cert-link");
  assert.deepEqual([a.textContent, a.getAttribute("href"), a.getAttribute("title"), a.parentElement.className],
    ["41F7 41F7 41F7 41F7 …", "/api/v1/certificates/" + s.cas[0].server.certificate, "Show CA 1's server certificate", "fp"]);
  assert.deepEqual(parts(li.querySelector(".server-naming")), ["SPAN.dim", "UL.plain addresses"], "naming:, then the lines");
  const items = [...li.querySelectorAll("ul.addresses > li")];
  assert.deepEqual(items.map(parts), [
    ["SPAN.value", " ", "SPAN.iface-label", " ", "SPAN.rule-label"],
    ["SPAN.value", " ", "SPAN.iface-label", " ", "SPAN.rule-label"],
    ["SPAN.value"],
  ], "an address no interface has now stays bare");
  assert.deepEqual(items.slice(0, 2).map((x) => [x.querySelector(".iface-badge").getAttribute("data-badge"),
    x.querySelectorAll(".iface-label svg").length, x.querySelector(".rule-label svg").getAttribute("class"),
    x.querySelector(".rule-label .rule-name").textContent]),
  [["🛜", 0, "trusted-badge", "office-wifi"], ["🔌", 0, "trusted-badge", "office-ethernet"]], "the type's badge, the seal only the rule's");
  assert.equal(c.querySelector("p.dim").textContent, "Remove its rules first to remove it.");
  await p.close();

  // An address on an interface that isn't trusted now: its label, and no rule's. None at all: said.
  const away = fixture("state/away.json");
  away.cas[0].server.addresses = ["192.168.1.20"];
  const q = await openPage({ state: away });
  const li2 = card(q, 1).querySelector("ul.addresses li");
  assert.deepEqual([li2.textContent, parts(li2)], ["192.168.1.20 Home Wi-Fi (en0 · Wi-Fi)", ["SPAN.value", " ", "SPAN.iface-label"]]);
  await q.close();
  const none = fixture("state/away.json");
  none.cas[0].server.addresses = [];
  const r = await openPage({ state: none });
  assert.deepEqual(tree(card(r, 1)).map((x) => x.line), ["server certificate 41F7 41F7 41F7 41F7 … until 18/01/2028"]);
  assert.equal(card(r, 1).querySelector(".server-naming").textContent, "naming:no address yet");
  await r.close();
});

test("several CAs: each one's own certificates beneath it; retired ones have none; one that can't be used says so", { skip: SKIP }, async () => {
  const s = fixture("state/replaced.json");
  const p = await openPage({ state: s });
  assert.deepEqual([...p.$("cas").querySelectorAll(".ca")].map((c) => [c.getAttribute("data-ca"), c.className,
    c.querySelectorAll("ul.server-certs > li").length]), [["1", "ca retired", 0], ["2", "ca retired", 0], ["3", "ca", 1]]);
  assert.deepEqual(tree(card(p, 3)), [{
    line: "server certificate 5E3A 5E3A 5E3A 5E3A … until 23/01/2028",
    naming: ["10.20.30.15 Office Wi-Fi (en0 · Wi-Fi) office-wifi", "10.20.40.15 Ethernet (en8 · USB 10/100/1000 LAN) office-ethernet"],
  }]);
  assert.equal(card(p, 3).querySelector("ul.server-certs a").getAttribute("href"), "/api/v1/certificates/" + s.cas[2].server.certificate);
  assert.equal(card(p, 1).querySelector("ul.server-certs"), null, "a retired CA's certificate no listener presents");
  assert.ok(card(p, 2).textContent.includes("not loaded"));
  await p.close();

  const t = await openPage({ state: fixture("state/troubles.json") });
  assert.deepEqual(tree(card(t, 1)).map((x) => x.line), ["server certificate 41F7 41F7 41F7 41F7 … until 18/01/2028"]);
  assert.deepEqual(tree(card(t, 2)), [{ line: "no server certificate now", naming: [] }], "CA 2 can't be used: none now");
  assert.equal(card(t, 2).querySelector("ul.server-certs > li").className, "server-cert dim");
  assert.deepEqual(parts(card(t, 2)).slice(-2), ["P.no", "P.dim"], "its problem, then how to remove it, beneath the tree");
  assert.equal(card(t, 3).querySelector("ul.server-certs"), null, "CA 3 is retired");
  assert.deepEqual([...card(t, 3).querySelectorAll("button")].map((b) => b.textContent), ["Remove CA 3"], "the action as before");
  await t.close();
});

test("the tree's guides: a line down the left past every certificate but the last, a stub to each one's line", () => {
  const css = readFileSync(join(WEB, "ui", "ui.css"), "utf8");
  assert.match(css, /ul\.server-certs > li::before \{[^}]*border-left: 1px solid var\(--guide\)/);
  assert.match(css, /ul\.server-certs > li:last-child::before \{[^}]*bottom: auto; height: 11px/);
  assert.match(css, /ul\.server-certs > li::after \{[^}]*top: 11px;[^}]*border-top: 1px solid var\(--guide\)/);
  assert.match(css, /\.server-naming \{[^}]*padding-left: 1\.6em/, "the naming lines indented beneath the certificate's");
});
