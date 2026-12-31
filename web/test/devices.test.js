// @ts-check
// Enrolled devices in the DOM tier (docs/DESIGN.md 6, 7, 8), and every date the admin page shows: DD/MM/YYYY and
// 24-hour times in this browser's time zone, whatever its locale (lib/format.js's local()), by the page's injected clock.
// One card, headed by the key that signed the devices' certificates; a row for each device: its name (its model and the
// day it enrolled in the tooltip), Rename, Last seen ("14 minutes ago" within the hour, "Today, 07:23", "Yesterday, 21:10", else
// its day and time, or Never), Valid until (how long it has left beside it only within 30 days), its fingerprint, Remove; a new local day
// redraws it with nothing new in the state. Then the CA's server certificate's day, the certificate pop-up's dates and a
// setup's time. This file reads in UTC (process.env.TZ, which Node applies at once), and one test in Berlin's time zone.
// New in SLL.

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fields, head, row, text, valueOf } from "./lib/cards.js";
import { click, SKIP } from "./lib/dom-env.js";
import { NOW, openPage } from "./lib/page.js";
import { fixture, WEB } from "./fixtures.js";

process.env.TZ = "UTC";

/** The devices' rows. @param {any} p */
const rows = (p) => [...p.$("devices").querySelectorAll(".device-row")];

/** The desk's devices, and more like its iPad: each its own id, name and dates. @param {Record<string, any>[]} more */
function deskWith(...more) {
  const s = fixture("state/desk.json"), [ipad] = s.devices;
  more.forEach((m, i) => {
    const hex = (i + 1).toString(16).padStart(2, "0");
    const d = { ...ipad, id: hex.repeat(16), certificate: "device-" + hex.repeat(32), sha256: hex.repeat(32), ...m };
    for (const [k, v] of Object.entries(m)) if (v === undefined) delete d[k];
    s.devices.push(d);
  });
  return s;
}

/** A device's Valid until, by its name. @param {any} p @param {string} name */
const until = (p, name) => valueOf(rows(p).find((r) => row(r).name === name), "Valid until").firstChild;

test("one card: the signing key heads it, a row for each device, every fingerprint one form; Rename, for this page, and Remove", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/desk.json"), now: NOW });
  const card = p.$("devices").firstElementChild;
  assert.equal(p.$("devices").children.length, 1);
  assert.deepEqual(head(card), { title: "Device certificate signing key", good: true, badge: "green",
    line: "Created by SLL on this Mac. It signed the certificate on each device below." });
  assert.equal(fields(card.querySelector(".card-head")).Fingerprint, "9E63 9E63 … 9E63 9E63");
  assert.equal(fields(card.querySelector(".card-head"))["Valid until"], "21/12/2036");
  assert.equal(valueOf(rows(p)[0], "Last seen").firstChild.getAttribute("title"), "24/12/2026, 07:45", "the time itself, in the tooltip");
  assert.deepEqual(rows(p).map(row), [
    { name: "My iPad", "Last seen": "14 minutes ago", "Valid until": "08/03/2029", Fingerprint: "3C9E 3C9E … 3C9E 3C9E" },
    { name: "My iPhone", "Last seen": "Never", "Valid until": "26/03/2029", Fingerprint: "7A41 7A41 … 7A41 7A41" }]);
  assert.deepEqual(rows(p).map((r) => r.querySelector(".row-title").getAttribute("title")), ["iPad, enrolled 04/12/2026", "iPhone, enrolled 22/12/2026"]);
  assert.deepEqual(rows(p).map((r) => [...r.querySelectorAll("button")].map((b) => b.getAttribute("aria-label") + "|" + text(b))),
    [["Rename My iPad|", "Remove My iPad|Remove"], ["Rename My iPhone|", "Remove My iPhone|Remove"]]);
  assert.equal(until(p, "My iPad").getAttribute("title"), "08/03/2029, 08:00, in 805 days", "its time, and how long, in the tooltip");
  await p.close();
});

test("no device yet: said beneath the key; before there's a key, said alone", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.devices = [];
  const p = await openPage({ state: s });
  assert.equal(text(p.$("devices").querySelector(".card-row")), "No device yet. Enroll a device adds your iPad or iPhone.");
  assert.ok(p.$("devices").querySelector(".card-head"));
  await p.close();
  const q = await openPage({ state: fixture("state/starting.json") });
  assert.equal(q.text("devices"), "No device yet. Enroll a device adds your iPad or iPhone.");
  await q.close();
});

test("Valid until: its day; how long it has left beside it within 30 days: in N days, in 1 day, today, expired; by local calendar days; the 30-day warning", { skip: SKIP }, async () => {
  const s = deskWith(
    { name: "Soon", not_after: "2027-01-23T07:00:00Z" },
    { name: "Not yet", not_after: "2027-01-23T09:00:00Z" },
    { name: "Tomorrow", not_after: "2026-12-25T07:00:00Z" },
    { name: "Tonight", not_after: "2026-12-24T23:59:59Z" },
    { name: "This morning", not_after: "2026-12-24T06:00:00Z" },
    { name: "Gone", not_after: "2026-12-21T08:00:00Z" },
    { name: "Gone yesterday", not_after: "2026-12-23T23:00:00Z" },
  );
  const p = await openPage({ state: s, now: NOW });
  /** @param {string} name */
  const cell = (name) => { const c = until(p, name); return [c.textContent, c.className.replace("expiry ", "")]; };
  assert.deepEqual(["Soon", "Not yet", "Tomorrow", "Tonight", "This morning", "Gone", "Gone yesterday"].map(cell), [
    ["23/01/2027, in 30 days", "expiry-soon"],
    ["23/01/2027", "expiry-ok"],
    ["25/12/2026, in 1 day", "expiry-soon"],
    ["24/12/2026, today", "expiry-soon"],
    ["24/12/2026, expired today", "expiry-expired"],
    ["21/12/2026, expired 3 days ago", "expiry-expired"],
    ["23/12/2026, expired 1 day ago", "expiry-expired"],
  ]);
  await p.close();
});

test("Last seen: Today and Yesterday by the local calendar day, midnight included; else its day and time; never", { skip: SKIP }, async () => {
  const s = deskWith(
    { name: "Since midnight", last_seen: "2027-01-01T00:00:00Z", enrolled: "2026-12-31T23:59:00Z" },
    { name: "Before midnight", last_seen: "2026-12-31T23:59:59Z" },
    { name: "Yesterday's first", last_seen: "2026-12-31T00:00:00Z" },
    { name: "Two days ago", last_seen: "2026-12-30T23:59:00Z" },
    { name: "Last year", last_seen: "2025-12-25T16:03:00Z" },
    { name: "Never", last_seen: undefined },
  );
  const p = await openPage({ state: s, now: Date.parse("2027-01-01T01:30:00Z") });
  const seen = Object.fromEntries(rows(p).map((r) => [row(r).name, [r.querySelector(".row-title").getAttribute("title").split("enrolled ")[1], row(r)["Last seen"]]]));
  assert.deepEqual(seen, {
    "My iPad": ["04/12/2026", "24/12/2026, 07:45"],
    "My iPhone": ["22/12/2026", "Never"],
    "Since midnight": ["31/12/2026", "Today, 00:00"],
    "Before midnight": ["04/12/2026", "Yesterday, 23:59"],
    "Yesterday's first": ["04/12/2026", "Yesterday, 00:00"],
    "Two days ago": ["04/12/2026", "30/12/2026, 23:59"],
    "Last year": ["04/12/2026", "25/12/2025, 16:03"],
    "Never": ["04/12/2026", "Never"],
  });
  await p.close();
});

test("a new local day, and each new minute of a device seen within the hour, redraws the table, though the state hasn't changed (a 304)", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.devices[0].last_seen = "2026-12-24T22:50:00Z";
  const p = await openPage({ state: s, etag: () => "\"run-42\"", now: Date.parse("2026-12-24T23:58:00Z") });
  const mine = () => rows(p)[0], seen = () => row(mine())["Last seen"], left = () => until(p, "My iPad").getAttribute("title").split(", ").at(-1);
  const first = mine();
  assert.deepEqual([left(), seen()], ["in 805 days", "Today, 22:50"]);
  p.setNow(Date.parse("2026-12-24T23:59:30Z"));
  await p.tick();
  assert.equal(p.requests.at(-1)?.headers["if-none-match"], "\"run-42\"");
  assert.equal(mine(), first, "the same day: nothing redrawn");
  p.setNow(Date.parse("2026-12-25T00:00:30Z"));
  await p.tick();
  assert.notEqual(mine(), first, "a new day: redrawn");
  assert.deepEqual([left(), seen()], ["in 804 days", "Yesterday, 22:50"]);
  const again = mine();
  await p.tick();
  assert.equal(mine(), again, "and only once");
  await p.close();

  s.devices[0].last_seen = "2026-12-25T10:00:10Z";
  const q = await openPage({ state: s, etag: () => "\"run-43\"", now: Date.parse("2026-12-25T10:59:00Z") });
  const chip = () => q.$("status").querySelector("[data-column='devices'] .chip").className, ago = () => row(rows(q)[0])["Last seen"];
  const drawn = rows(q)[0];
  assert.deepEqual([ago(), chip()], ["58 minutes ago", "chip chip-live"]);
  q.setNow(Date.parse("2026-12-25T10:59:05Z"));
  await q.tick();
  assert.equal(rows(q)[0], drawn, "the same minute: nothing redrawn");
  q.setNow(Date.parse("2026-12-25T10:59:12Z"));
  await q.tick();
  assert.equal(ago(), "59 minutes ago");
  q.setNow(Date.parse("2026-12-25T11:00:12Z"));
  await q.tick();
  assert.deepEqual([ago(), chip()], ["Today, 10:00", "chip chip-idle"], "an hour on: no longer green");
  await q.close();
});

test("in the browser's own time zone: the day and the hour it's at, and its Today", { skip: SKIP }, async () => {
  process.env.TZ = "Europe/Berlin";
  try {
    const p = await openPage({ state: fixture("state/desk.json"), now: Date.parse("2026-12-24T23:30:00Z") });
    assert.deepEqual(rows(p).map((r) => [row(r)["Last seen"], row(r)["Valid until"]]), [["Yesterday, 08:45", "08/03/2029"], ["Never", "26/03/2029"]],
      "00:30 on the 25th there: the iPad was seen yesterday, at 08:45");
    assert.equal(until(p, "My iPad").getAttribute("title"), "08/03/2029, 09:00, in 804 days");
    await p.close();
  } finally {
    process.env.TZ = "UTC";
  }
});

test("every other date on the page: the CA's server certificate, the certificate pop-up's validity, a setup's time", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/setup-open.json"), now: NOW });
  const ca = p.$("cas").querySelector("[data-ca='1']");
  assert.equal(fields(ca.querySelector(".server-row"))["Valid until"], "18/01/2028");
  assert.ok(p.text("setup-progress").startsWith("A setup is open on 10.20.30.15 Office Wi-Fi (en0 · Wi-Fi), until 08:09."),
    p.text("setup-progress"));
  click(p.window, ca.querySelector("a.cert-link"));
  await p.quiet();
  const body = p.$("cert-body");
  const dates = [...body.querySelectorAll("dl.summary dt")].find((e) => e.textContent === "Dates").nextElementSibling;
  assert.deepEqual([text(dates), dates.firstChild.getAttribute("title")],
    ["24/12/2026 to 21/12/2036", "24/12/2026, 07:55 to 21/12/2036, 08:00"]);
  const validity = [...body.querySelectorAll(".cert-section")].find((e) => e.querySelector("h3").textContent === "Validity");
  assert.deepEqual([...validity.querySelectorAll("dt, dd")].map((e) => e.textContent),
    ["Not valid before", "24/12/2026, 07:55", "Not valid after", "21/12/2036, 08:00 (3650 days left)"]);
  await p.close();
});

test("no page and no device page formats a date with the browser's locale", () => {
  /** @param {string} dir @returns {string[]} */
  const scripts = (dir) => readdirSync(join(WEB, dir), { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".js")).map((f) => join(dir, f));
  const files = [...scripts("ui"), ...scripts("device")];
  assert.ok(files.length > 20 && files.includes(join("ui", "lib", "format.js")) && files.includes(join("device", "enroll.js")));
  for (const f of files) {
    const code = readFileSync(join(WEB, f), "utf8");
    assert.doesNotMatch(code, /toLocale(Date|Time)?String|Intl\.(DateTimeFormat|RelativeTimeFormat)/, f + ": lib/format.js's local() writes dates");
  }
});
