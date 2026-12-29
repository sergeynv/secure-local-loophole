// @ts-check
// Devices in the DOM tier (docs/DESIGN.md 6, 7, 8), and every date the admin page shows: DD/MM/YYYY and 24-hour times
// in this browser's time zone, whatever its locale (lib/format.js's local()), by the page's injected clock. The table:
// Device (its model in its name's tooltip), Enrolled (the day), Certificate, Expires (its day and how long it has left,
// on one line, warned of within 30 days), Last seen ("Today, 07:23", "Yesterday, 21:10", else its day and time, or
// never); a new local day redraws it with nothing new in the state. Then the CA's server certificate's day, the
// certificate pop-up's validity and a setup's time. This file reads in UTC (process.env.TZ, which Node applies at once),
// and one test in Berlin's time zone. New in SLL.

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { click, SKIP } from "./lib/dom-env.js";
import { NOW, openPage } from "./lib/page.js";
import { fixture, WEB } from "./fixtures.js";

process.env.TZ = "UTC";

/** The devices table: its header, and each row's cells as text. @param {any} p */
function devices(p) {
  const t = p.$("devices");
  return {
    head: [...t.querySelectorAll("thead th")].map((th) => th.textContent),
    rows: [...t.querySelectorAll("tbody tr")].map((tr) => [...tr.children].map((td) => td.textContent)),
  };
}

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

/** A device's Expires cell, by its name. @param {any} p @param {string} name */
const expires = (p, name) => [...p.$("devices").querySelectorAll("tbody tr")].find((tr) => tr.children[0].textContent === name).children[3];

test("the table: Device, Enrolled, Certificate, Expires, Last seen; the model in the name's tooltip, no column of its own", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/desk.json"), now: NOW });
  assert.deepEqual(devices(p), {
    head: ["Device", "Enrolled", "Certificate", "Expires", "Last seen", ""],
    rows: [
      ["My iPad", "04/12/2026", "3C9E 3C9E 3C9E 3C9E", "08/03/2029, in 805 days", "Today, 07:45", "Rename Remove"],
      ["My iPhone", "22/12/2026", "7A41 7A41 7A41 7A41", "26/03/2029, in 823 days", "never", "Rename Remove"],
    ],
  });
  const rows = [...p.$("devices").querySelectorAll("tbody tr")];
  assert.deepEqual(rows.map((r) => [r.querySelector(".dev-name").textContent, r.querySelector(".dev-name").getAttribute("title")]),
    [["My iPad", "iPad"], ["My iPhone", "iPhone"]], "the model, in the name's tooltip");
  assert.deepEqual(rows.map((r) => [...r.children].slice(1, 5).map((td) => td.className)), [
    ["nowrap", "fp", "nowrap expiry expiry-ok", "nowrap"], ["nowrap", "fp", "nowrap expiry expiry-ok", "nowrap"],
  ], "each date on one line");
  assert.deepEqual(rows.map((r) => [r.children[3].getAttribute("title"), r.children[3].querySelector("br")]),
    [["08/03/2029, 08:00", null], ["26/03/2029, 08:00", null]], "its time in the tooltip; no line break");
  assert.equal(rows[1].children[4].firstChild.className, "dim", "never, dim");
  await p.close();
});

test("Expires: in N days, in 1 day, today, expired; by local calendar days; the 30-day warning", { skip: SKIP }, async () => {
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
  const cell = (name) => { const c = expires(p, name); return [c.textContent, c.className.replace("nowrap expiry ", "")]; };
  assert.deepEqual(["Soon", "Not yet", "Tomorrow", "Tonight", "This morning", "Gone", "Gone yesterday"].map(cell), [
    ["23/01/2027, in 30 days", "expiry-soon"],
    ["23/01/2027, in 30 days", "expiry-ok"],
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
  const p = await openPage({ state: s, now: Date.parse("2027-01-01T00:30:00Z") });
  const seen = Object.fromEntries(devices(p).rows.map((r) => [r[0], [r[1], r[4]]]));
  assert.deepEqual(seen, {
    "My iPad": ["04/12/2026", "24/12/2026, 07:45"],
    "My iPhone": ["22/12/2026", "never"],
    "Since midnight": ["31/12/2026", "Today, 00:00"],
    "Before midnight": ["04/12/2026", "Yesterday, 23:59"],
    "Yesterday's first": ["04/12/2026", "Yesterday, 00:00"],
    "Two days ago": ["04/12/2026", "30/12/2026, 23:59"],
    "Last year": ["04/12/2026", "25/12/2025, 16:03"],
    "Never": ["04/12/2026", "never"],
  });
  await p.close();
});

test("a new local day redraws the table, though the state hasn't changed (a 304)", { skip: SKIP }, async () => {
  const s = fixture("state/desk.json");
  s.devices[0].last_seen = "2026-12-24T23:50:00Z";
  const p = await openPage({ state: s, etag: () => "\"run-42\"", now: Date.parse("2026-12-24T23:58:00Z") });
  const row = () => p.$("devices").querySelector("tbody tr");
  const first = row();
  assert.deepEqual([first.children[3].textContent, first.children[4].textContent], ["08/03/2029, in 805 days", "Today, 23:50"]);
  p.setNow(Date.parse("2026-12-24T23:59:30Z"));
  await p.tick();
  assert.equal(p.requests.at(-1)?.headers["if-none-match"], "\"run-42\"");
  assert.equal(row(), first, "the same day: nothing redrawn");
  p.setNow(Date.parse("2026-12-25T00:00:30Z"));
  await p.tick();
  assert.notEqual(row(), first, "a new day: redrawn");
  assert.deepEqual([row().children[3].textContent, row().children[4].textContent], ["08/03/2029, in 804 days", "Yesterday, 23:50"]);
  const again = row();
  await p.tick();
  assert.equal(row(), again, "and only once");
  await p.close();
});

test("in the browser's own time zone: the day and the hour it's at, and its Today", { skip: SKIP }, async () => {
  process.env.TZ = "Europe/Berlin";
  try {
    const p = await openPage({ state: fixture("state/desk.json"), now: Date.parse("2026-12-24T23:30:00Z") });
    assert.deepEqual(devices(p).rows.map((r) => r.slice(0, 5)), [
      ["My iPad", "04/12/2026", "3C9E 3C9E 3C9E 3C9E", "08/03/2029, in 804 days", "Yesterday, 08:45"],
      ["My iPhone", "22/12/2026", "7A41 7A41 7A41 7A41", "26/03/2029, in 822 days", "never"],
    ], "00:30 on the 25th there: the iPad was seen yesterday, at 08:45");
    assert.equal(expires(p, "My iPad").getAttribute("title"), "08/03/2029, 09:00");
    await p.close();
  } finally {
    process.env.TZ = "UTC";
  }
});

test("every other date on the page: the CA's server certificate, the certificate pop-up's validity, a setup's time", { skip: SKIP }, async () => {
  const p = await openPage({ state: fixture("state/setup-open.json"), now: NOW });
  const ca = p.$("cas").querySelector("[data-ca='1']");
  assert.equal(ca.querySelector(".server-line").textContent, "server certificate 41F7 41F7 41F7 41F7 … until 18/01/2028");
  assert.ok(p.text("setup-progress").startsWith("A setup is open on 10.20.30.15 Office Wi-Fi (en0 · Wi-Fi), until 08:09."),
    p.text("setup-progress"));
  click(p.window, ca.querySelector("a.cert-link"));
  await p.quiet();
  const body = p.$("cert-body");
  assert.ok(body.querySelector(".cert-sub").textContent.endsWith(" · expires 21/12/2036, 08:00"), body.querySelector(".cert-sub").textContent);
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
