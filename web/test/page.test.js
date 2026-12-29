// @ts-check
// The page as a whole in the DOM tier (docs/DESIGN.md 8): it renders every state fixture with no exception and only the
// contract's requests, each showing what matters there (the refused reason, starting, the notices, the Trust networks
// offer on a fresh install, the services' states, where SLL is live, held and failed listeners, the CAs and their
// server certificates, the devices and their expiry, the setup's progress); it polls /api/v1/state every 3 s with the
// last ETag, and a 304 renders nothing (but on a new local day: devices.test.js); a daemon that doesn't answer is a
// banner, and the last state stays. Its days left are counted in UTC's calendar days, so they don't depend on this
// machine's time zone. Adapted from smgw's web/test/page.test.js.

import assert from "node:assert/strict";
import { test } from "node:test";
import { SKIP } from "./lib/dom-env.js";
import { NOW, openPage } from "./lib/page.js";
import { fixture, STATES } from "./fixtures.js";

process.env.TZ = "UTC";

/** The banners as drawn: each one's class and text. @param {any} p */
const banners = (p) => [...p.$("banners").children].map((b) => b.className + ": " + b.textContent);

test("the page renders every state fixture", { skip: SKIP }, async () => {
  assert.deepEqual(STATES, ["away", "desk", "first-install", "hidden-name", "location-denied", "new-router", "refused",
    "replaced", "setup-open", "setup-redeemed", "starting", "troubles"]);
  for (const name of STATES) {
    const p = await openPage({ state: fixture("state/" + name + ".json") });
    assert.equal(p.$("offline").hidden, true, name + ": " + p.text("offline"));
    assert.ok(p.text("version").includes("0.1.0"), name);
    assert.ok(p.$("services").children.length > 0, name + ": services");
    assert.ok(p.$("devices").children.length > 0, name + ": devices");
    assert.deepEqual(p.urls(), ["/api/v1/state", "/api/v1/sockets"], name + ": the state and the Process column's scan, nothing else");
    await p.close();
  }
});

test("refused: its reason, before everything; nothing can be changed", { skip: SKIP }, async () => {
  const s = fixture("state/refused.json");
  const p = await openPage({ state: s });
  const b = banners(p);
  assert.equal(b.length, 1);
  assert.equal(b[0], "banner refused: Nothing is open on the network. config.json can't be read: rules[0].subnet is invalid: "
    + "10.20.30.0/33 isn't a subnet.", "the reason as the daemon wrote it, a file's name left as it is");
  assert.equal(p.$("banners").children[0].getAttribute("role"), "alert");
  for (const id of ["trust", "add-service", "setup", "replace"]) assert.ok(p.$(id).disabled, id + " is disabled");
  assert.ok(p.$("trust-offer").hidden, "no offer while it's refused");
  await p.close();
});

test("starting: said; nothing can be changed yet", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/starting.json") });
  assert.deepEqual(banners(p), ["banner info: Secure Localhost Loophole is starting…"]);
  assert.ok(p.$("trust").disabled);
  await p.close();
});

test("a fresh install: the notice, and the Trust networks offer", { skip: SKIP }, async () => {
  const s = fixture("state/first-install.json");
  const p = await openPage({ state: s });
  assert.deepEqual(banners(p), ["banner notice: Trust a network to start: no network is trusted yet."]);
  assert.equal(p.$("trust-offer").hidden, false);
  assert.ok(p.text("trust-offer").startsWith("Trust a network to start."));
  assert.equal(p.$("trust").disabled, false, "Trust networks is offered");
  assert.equal(p.$("services-hint").hidden, false, "Services says nothing answers yet");
  assert.equal(p.$("rules").children.length, 0, "no rule");
  assert.ok(p.text("cas").startsWith("No CA yet"));
  assert.ok(p.$("setup").disabled, "no device can enroll before a CA");
  assert.equal(p.$("setup").title, "Trust a network first: enrolling needs its CA");
  assert.equal(p.$("services").querySelector("tr[data-home]").children[6].textContent, "●waiting: no network is trusted yet");
  // Each interface, by its label, its address if it has one, and no rule; why it isn't trusted is its row's tooltip.
  const rows = [...p.$("interfaces").querySelectorAll("tbody tr")];
  assert.deepEqual(rows.map((tr) => [...tr.children].map((td) => td.textContent)), [
    ["bridge (bridge0 · Thunderbolt Bridge)", "", ""],
    ["Home Wi-Fi (en0 · Wi-Fi)", "192.168.1.20/24", ""],
    ["Ethernet (en8 · USB 10/100/1000 LAN)", "", ""],
  ]);
  assert.deepEqual(rows.map((tr) => tr.getAttribute("title")), [
    "Not trusted: it's a bridge between this Mac's Thunderbolt ports",
    "Not trusted: no rule trusts wifi interfaces",
    "Not trusted: it has no IPv4 address",
  ]);
  assert.ok(p.text("signer").includes("SHA-256 9E63 9E63 9E63 9E63 …"), p.text("signer"));
  await p.close();
});

test("the desk: services and their states, where it's live, rules, the CA and its server certificate, devices", { skip: SKIP }, async () => {
  const p = await openPage();
  assert.deepEqual(banners(p), []);
  assert.equal(p.$("trust-offer").hidden, true);
  assert.equal(p.text("host"), "on Example MacBook Pro");
  const rows = [...p.$("services").querySelectorAll("tbody tr")].map((tr) => [...tr.children].map((td) => td.textContent));
  assert.deepEqual(rows.map((r) => [r[0], r.slice(1, 4).join(" "), r[6], r.slice(7, 10).join(" ")]), [
    ["Notes", ":4280 → :4280", "●live", "pid:2301 • node"],
    ["Build Logs", ":4290 → :4290", "●no backend", " -nothing listening "],
    ["Dashboard", ":5173 → :5173", "●off", "pid:12588 • my-dev-server-1.17.1.darwin-arm64"],
    ["Storybook", ":16006 → :16006", "●off", "pid:961 • storybook"],
    ["Home page", "  :8443", "●live", "  "],
  ]);
  const boxes = [...p.$("services").querySelectorAll("input[type=checkbox]")].map((b) => b.checked);
  assert.deepEqual(boxes, [true, false, true, true, false, false, false, false], "on and WebSocket, for each service");
  assert.deepEqual([...p.$("live-at").querySelectorAll("tbody tr")].map((tr) => [...tr.children].map((td) => td.textContent)), [
    ["10.20.30.15", "Office Wi-Fi (en0 · Wi-Fi)", "office-wifi", "10.20.30.0/23", "41F7 41F7 41F7 41F7 … · CA 1"],
    ["10.20.40.15", "Ethernet (en8 · USB 10/100/1000 LAN)", "office-ethernet", "10.20.40.0/23", "41F7 41F7 41F7 41F7 … · CA 1"],
  ]);
  const rules = [...p.$("rules").querySelectorAll("tbody tr")].map((tr) => [tr.children[0].textContent,
    [...tr.children[1].querySelectorAll("dt, dd.rule-value")].map((e) => e.textContent).join(" "), tr.children[2].textContent]);
  assert.deepEqual(rules, [
    ["office-wifi", "Wi-Fi: Subnet: 10.20.30.0/23 SSID: Office Wi-Fi Security: 802.1X", "Office Wi-Fi (en0 · Wi-Fi)"],
    ["office-ethernet", "Ethernet (IPv4): Subnet: 10.20.40.0/23 Router: IP address: 10.20.40.1 Hardware address: aa:bb:cc:dd:ee:ff "
      + "DHCP domain: office.example", "Ethernet (en8 · USB 10/100/1000 LAN)"],
  ]);
  const ca = p.$("cas").querySelector("[data-ca='1']");
  assert.ok(ca.textContent.includes("CA 1 · Example MacBook Pro, SLL CA 1"));
  assert.ok(ca.textContent.includes("10.20.30.0/23, 10.20.40.0/23"));
  assert.ok(ca.textContent.includes("B8D2 B8D2 B8D2 B8D2 B8D2 B8D2 B8D2 B8D2 B8D2 B8D2 B8D2 B8D2 B8D2 B8D2 B8D2 B8D2"), "the fingerprint, in fours");
  assert.equal(ca.querySelector(".server-line").textContent, "server certificate 41F7 41F7 41F7 41F7 … until 18/01/2028");
  assert.deepEqual([...ca.querySelectorAll("ul.server-certs ul.addresses li")].map((li) => li.textContent),
    ["10.20.30.15 Office Wi-Fi (en0 · Wi-Fi) office-wifi", "10.20.40.15 Ethernet (en8 · USB 10/100/1000 LAN) office-ethernet"],
    "each address its server certificate names, by its interface and that one's rule");
  assert.ok(ca.textContent.includes("Used byoffice-wifi and office-ethernet"));
  assert.ok(ca.textContent.includes("Remove its rules first to remove it."));
  assert.equal(ca.querySelectorAll("button").length, 0, "no Remove while rules use it");
  const devices = [...p.$("devices").querySelectorAll("tbody tr")].map((tr) => [...tr.children].map((td) => td.textContent));
  assert.deepEqual(devices.map((d) => [d[0], d[2]]), [["My iPad", "3C9E 3C9E 3C9E 3C9E"], ["My iPhone", "7A41 7A41 7A41 7A41"]]);
  assert.ok(devices[0][3].endsWith(", in 805 days"), devices[0][3]);
  assert.ok(devices[1][4] === "never", "the iPhone hasn't been seen");
  assert.equal(p.$("setup").disabled, false);
  assert.equal(p.text("setup-progress"), "");
  await p.close();
});

test("troubles: notices, held and failed listeners, an unusable interface, CA problems, an expired device, a closed setup", { skip: SKIP }, async () => {
  const s = fixture("state/troubles.json");
  const p = await openPage({ state: s });
  assert.deepEqual(banners(p), s.notices.map((/** @type {string} */ n) => "banner notice: " + n));
  const issues = [...p.$("services").querySelectorAll(".issue")].map((li) => li.textContent);
  assert.deepEqual(issues, [
    "Failed at 10.20.30.15:4280 Office Wi-Fi (en0 · Wi-Fi): the address is in use",
    "Held at 10.20.30.15:4290 Office Wi-Fi (en0 · Wi-Fi): another app listens on every address at port 4290: node (pid 4242)",
  ]);
  const en8 = p.$("interfaces").querySelector("[data-interface='en8']");
  assert.ok(en8.textContent.includes("Nothing opens here: no CA names 10.20.80.15: trust its network again, or replace the CAs"), en8.textContent);
  assert.deepEqual([...p.$("live-at").querySelectorAll("tbody tr")].map((tr) => tr.getAttribute("data-address")), ["10.20.30.15"],
    "live where home's listener is open; not on the unusable Ethernet");
  const ca2 = p.$("cas").querySelector("[data-ca='2']"), ca3 = p.$("cas").querySelector("[data-ca='3']");
  assert.ok(ca2.textContent.includes("Can't be used: its key isn't in the keychain (account ca-2)"));
  assert.ok(ca2.textContent.includes("not loaded"));
  assert.ok(ca2.classList.contains("troubled"));
  assert.ok(ca3.classList.contains("retired") && ca3.textContent.includes("retired"));
  assert.deepEqual([...ca3.querySelectorAll("button")].map((b) => b.textContent), ["Remove CA 3"], "a CA no rule uses can be removed");
  const old = p.$("devices").querySelector("[data-device='0b6f2e8d4a1c47b39e5d7a2c8f0b1e63']");
  const exp = old.querySelector(".expiry");
  assert.ok(exp.classList.contains("expiry-expired"));
  assert.ok(exp.textContent.endsWith(", expired 5 days ago"), exp.textContent);
  assert.equal(p.text("setup-progress"), "The last setup, on 10.20.30.15 Office Wi-Fi (en0 · Wi-Fi), closed: 5 wrong codes were tried.");
  assert.equal(p.$("setup").disabled, false, "a closed setup doesn't stop another");
  await p.close();
});

test("a certificate expiring within 30 days is warned of, worked out from the browser's clock", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  // The iPad's certificate runs out on 2029-03-08: 12 days after this clock.
  const p = await openPage({ state: s, now: Date.parse("2029-02-24T07:00:00Z") });
  const exp = [...p.$("devices").querySelectorAll(".expiry")];
  assert.ok(exp[0].classList.contains("expiry-soon"), exp[0].className);
  assert.ok(exp[0].textContent.endsWith(", in 12 days"), exp[0].textContent);
  assert.ok(exp[1].classList.contains("expiry-ok"), "the iPhone's, on 2029-03-26: 30 days and an hour");
  assert.ok(exp[1].textContent.endsWith(", in 30 days"), exp[1].textContent);
  await p.close();
  const later = await openPage({ state: s, now: NOW });
  assert.ok([...later.$("devices").querySelectorAll(".expiry")].every((e) => e.classList.contains("expiry-ok")));
  await later.close();
});

test("an open setup: where, until when, each step, Cancel; never a code", { skip: SKIP }, async () => {
  const s = fixture("state/setup-open.json");
  const p = await openPage({ state: s });
  const box = p.$("setup-progress");
  assert.ok(p.text("setup-progress").startsWith("A setup is open on 10.20.30.15 Office Wi-Fi (en0 · Wi-Fi), until "), p.text("setup-progress"));
  assert.deepEqual([...box.querySelectorAll("ol.steps li")].map((li) => li.className + " " + li.textContent), [
    "done The device downloaded the CA profile",
    "done The device trusts the CA",
    "todo The device redeemed the code",
    "todo Approved in the setup window on the Mac",
    "todo The device downloaded its certificate",
    "todo Its first request arrived: enrolled",
  ]);
  assert.deepEqual([...box.querySelectorAll("button")].map((b) => b.textContent), ["Cancel the setup"]);
  assert.ok(p.$("setup").disabled, "one setup at a time");
  assert.equal(p.$("setup").title, "A setup is open already");
  const issues = s.listeners.filter((/** @type {any} */ l) => l.kind === "setup");
  assert.equal(issues.length, 1, "the setup's listener is open: no issue drawn");
  assert.equal(box.querySelectorAll(".issue").length, 0);
  // Redeemed, with wrong codes on the way: who, and how many.
  s.setup = { ...s.setup, stage: "profile_fetched", redeemed_by: "My iPad (iPad) from 10.20.31.77", wrong_codes: 2 };
  s.generation++;
  await p.load();
  assert.deepEqual([...box.querySelectorAll("ol.steps li")].map((li) => li.className), ["done", "done", "done", "done", "done", "todo"]);
  assert.ok(box.textContent.includes("Redeemed by My iPad (iPad) from 10.20.31.77"));
  assert.ok(box.textContent.includes("2 wrong codes tried: 5 close the setup."));
  await p.close();
});

test("a service waiting, with why", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.services[0].state = { state: "waiting", reason: "no network is trusted now" };
  const p = await openPage({ state: s });
  const cell = p.$("services").querySelector("tbody tr").children[6];
  assert.equal(cell.textContent, "●waiting: no network is trusted now");
  assert.equal(cell.className, "state state-waiting");
  await p.close();
});

test("the poll: every 3 s with the last ETag, and a 304 renders nothing", { skip: SKIP }, async () => {
  let state = fixture("state/desk.json"), tag = "\"run-42\"";
  const p = await openPage({ state: () => state, etag: () => tag });
  assert.deepEqual(p.live(), [3000], "one timer: the state's poll");
  const states = () => p.requests.filter((r) => r.url === "/api/v1/state");
  assert.equal(states()[0].headers["if-none-match"], undefined, "the first has none to send");
  const first = p.$("services").querySelector("tbody tr");

  await p.tick(3000);
  assert.equal(states()[1].headers["if-none-match"], "\"run-42\"");
  assert.ok(p.$("services").querySelector("tbody tr") === first, "304: nothing redrawn");

  state = { ...state, version: "0.1.1", generation: 43 };
  tag = "\"run-43\"";
  await p.tick(3000);
  assert.ok(p.$("services").querySelector("tbody tr") !== first, "changed: redrawn");
  assert.ok(p.text("version").includes("0.1.1"));
  await p.tick(3000);
  assert.equal(states().at(-1)?.headers["if-none-match"], "\"run-43\"");
  await p.close();
});

test("a state that doesn't render keeps no ETag, so the next poll tries it again", { skip: SKIP }, async () => {
  /** @type {any} */
  let state = { version: "broken" };
  const p = await openPage({ state: () => state, etag: () => "\"same\"" });
  assert.ok(p.text("offline").startsWith("Secure Localhost Loophole isn't answering: "), p.text("offline"));
  state = fixture("state/desk.json");
  await p.load();
  const sent = p.requests.filter((r) => r.url === "/api/v1/state").map((r) => r.headers["if-none-match"]);
  assert.deepEqual(sent, [undefined, undefined]);
  assert.equal(p.$("offline").hidden, true);
  await p.close();
});

test("a daemon that doesn't answer, or answers something else, is a banner; the last state stays", { skip: SKIP }, async () => {
  /** @type {string} */
  let mode = "ok";
  const p = await openPage({ answer: (req) => {
    if (req.url !== "/api/v1/state" || mode === "ok") return undefined;
    if (mode === "down") throw new TypeError("Load failed");
    if (mode === "html") return { status: 502, raw: "<html>Bad gateway</html>" };
    return { status: 421, body: { error: "misdirected", message: "this is Secure Localhost Loophole's page: open http://localhost:9171/" } };
  } });
  const services = p.text("services");
  mode = "down";
  await p.load();
  assert.ok(p.text("offline").startsWith("Secure Localhost Loophole isn't answering: Load failed."), p.text("offline"));
  mode = "misdirected";
  await p.load();
  assert.ok(p.text("offline").includes("this is Secure Localhost Loophole's page"), p.text("offline"));
  mode = "html";
  await p.load();
  assert.ok(p.text("offline").includes("the answer isn't JSON (HTTP 502)"), p.text("offline"));
  assert.equal(p.text("services"), services, "the last state stays drawn");
  mode = "ok";
  await p.load();
  assert.equal(p.$("offline").hidden, true);
  await p.close();
});

test("a state that never comes is given up on at its deadline", { skip: SKIP }, async () => {
  let hold = false;
  const p = await openPage({ answer: (req) => (hold && req.url === "/api/v1/state" ? new Promise(() => {}) : undefined) });
  hold = true;
  const loading = p.page.load();
  await new Promise((done) => setImmediate(done));
  assert.ok(p.timeouts.some((t) => t.live && t.ms === 35000), "a 35 s deadline");
  p.expire();
  await loading;
  assert.ok(p.text("offline").includes("no answer within 35 s"), p.text("offline"));
  assert.ok(p.requests.at(-1)?.signal?.aborted, "the request is aborted");
  // The held request never settles: the page is closed without waiting for it.
  p.requests.length = 0;
  await p.window.happyDOM.close();
});

test("away from the trusted networks: every service that's on waits, and says why; a certificate running out", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/away.json") });
  const states = [...p.$("services").querySelectorAll("[data-service] .state-waiting")].map((e) => e.textContent);
  assert.deepEqual(states, ["●waiting: the Mac isn't on a trusted network now", "●waiting: the Mac isn't on a trusted network now"]);
  assert.equal(p.$("services").querySelector("tr[data-home] .state-waiting").textContent, "●waiting: the Mac isn't on a trusted network now",
    "and so does the home page");
  const exp = [...p.$("devices").querySelectorAll(".expiry")];
  assert.ok(exp[1].classList.contains("expiry-soon"), exp[1].className);
  assert.ok(exp[1].textContent.endsWith(", in 12 days"), exp[1].textContent);
  await p.close();
});

test("a setup a device redeemed: who, after how many wrong codes, waiting for the setup window's Approve", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/setup-redeemed.json") });
  const box = p.$("setup-progress");
  assert.deepEqual([...box.querySelectorAll("ol.steps li")].map((li) => li.className), ["done", "done", "done", "todo", "todo", "todo"]);
  assert.ok(box.textContent.includes("Redeemed by My iPhone (iPhone) from 10.20.31.80"), box.textContent);
  assert.ok(box.textContent.includes("Waiting for you: approve or reject it in the setup window on the Mac"), box.textContent);
  assert.equal(box.querySelectorAll("button").length, 1, "only Cancel: approving is the setup window's, never the page's");
  assert.ok(box.textContent.includes("1 wrong code tried"), box.textContent);
  await p.close();
});
