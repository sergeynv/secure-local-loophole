// @ts-check
// How the page words what the daemon sends (ui/lib/format.js, ui/model/devices.js): fingerprints in fours, a clause as
// a sentence without capitalising a name, dates DD/MM/YYYY and times 24-hour in this browser's time zone whatever its
// locale, how long a device's certificate has left and when it was last seen by this browser's clock, a refusal and
// its issues, a request with no answer, a setup's steps and why it closed, why a Wi-Fi's name is hidden. The model
// tier, no DOM. Each date test sets the time zone it reads in (process.env.TZ, which Node applies at once), so none
// depends on this machine's. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { clock, day, daysBetween, expiry, explain, grouped, list, local, noAnswer, pairs, recent, seen, sentence, shortSHA, untilText, when }
  from "../ui/lib/format.js";
import { closedText, setupOpen, setupSteps } from "../ui/model/devices.js";
import { hiddenName, LOCATION_SETTINGS } from "../ui/model/networks.js";
import { fixture } from "./fixtures.js";

test("fingerprints, lists, sentences", () => {
  assert.equal(grouped("b8d2".repeat(4)), "B8D2 B8D2 B8D2 B8D2");
  assert.equal(shortSHA("f638ccc8" + "0".repeat(48) + "ed8ac73f"), "F638 CCC8 … ED8A C73F", "two groups, then two: one short form everywhere");
  assert.deepEqual([shortSHA("b8d2".repeat(4)), shortSHA(""), shortSHA(null)], ["B8D2 B8D2 B8D2 B8D2", "", ""], "nothing left out: no dots");
  assert.equal(pairs("5e503e"), "5E 50 3E");
  assert.deepEqual([list([]), list(["a"]), list(["a", "b"]), list(["a", "b", "c"])], ["", "a", "a and b", "a, b and c"]);
  assert.equal(sentence("the page's token is missing or wrong: reload the page"), "The page's token is missing or wrong: reload the page.");
  assert.equal(sentence("config.json can't be read"), "config.json can't be read.", "a file's name keeps its case");
  assert.equal(sentence("office-wifi is gone."), "office-wifi is gone.", "so does a rule's id");
  assert.equal(sentence("10.20.28.0/22 holds CA 1's range"), "10.20.28.0/22 holds CA 1's range.");
  assert.equal(sentence("not confirmed: Touch ID was cancelled"), "Not confirmed: Touch ID was cancelled.");
  assert.equal(sentence(""), "");
});

/** Runs `f` with this browser's time zone `zone`, and puts the one before back. @param {string} zone @param {() => void} f */
function inZone(zone, f) {
  const was = process.env.TZ;
  process.env.TZ = zone;
  try { f(); } finally { if (was === undefined) delete process.env.TZ; else process.env.TZ = was; }
}

test("dates DD/MM/YYYY and times 24-hour, no seconds, in the browser's time zone, whatever its locale", () => {
  inZone("UTC", () => {
    assert.equal(day("2026-12-25T16:03:59Z"), "25/12/2026");
    assert.equal(clock("2026-12-25T16:03:59Z"), "16:03", "no seconds, not rounded");
    assert.equal(when("2026-12-25T16:03:59Z"), "25/12/2026, 16:03");
    assert.equal(when("2026-03-05T07:08:00Z"), "05/03/2026, 07:08", "two digits each");
    assert.equal(when("2026-12-24T00:00:00Z"), "24/12/2026, 00:00", "midnight starts its day");
    assert.equal(when("2026-12-23T23:59:59Z"), "23/12/2026, 23:59");
    assert.equal(when("2026-12-31T12:00:00Z"), "31/12/2026, 12:00", "noon, not 12 PM");
    assert.equal(when(Date.parse("2027-01-01T00:30:00Z")), "01/01/2027, 00:30", "the page's clock, in ms");
    assert.equal(when(new Date(Date.UTC(2028, 1, 29, 9))), "29/02/2028, 09:00", "a Date; a leap day");
    assert.deepEqual([day(""), day(null), day(undefined), day("not a date"), when("not a date"), clock(null)], ["", "", "", "", "", ""]);
    assert.equal(local("0999-01-02T03:04:00Z")?.date, "02/01/0999", "four digits of year");
  });
  // The same instants read where the browser is: the calendar day and the hours are its own.
  const newYear = "2026-12-31T23:30:00Z";
  inZone("Europe/Berlin", () => assert.equal(when(newYear), "01/01/2027, 00:30", "east of UTC: the next year"));
  inZone("America/Los_Angeles", () => assert.equal(when(newYear), "31/12/2026, 15:30"));
  inZone("Pacific/Auckland", () => assert.equal(when("2026-06-30T12:00:00Z"), "01/07/2026, 00:00", "midnight, a new month"));
  inZone("Asia/Kolkata", () => assert.equal(when("2026-12-25T10:33:00Z"), "25/12/2026, 16:03", "a half-hour zone"));
});

test("calendar days between two times, by the local calendar, across months, years and a clock change", () => {
  inZone("UTC", () => {
    assert.equal(daysBetween("2026-12-24T23:59:00Z", "2026-12-25T00:01:00Z"), 1, "two minutes, one day apart");
    assert.equal(daysBetween("2026-12-24T00:01:00Z", "2026-12-24T23:59:00Z"), 0);
    assert.equal(daysBetween("2026-12-31T12:00:00Z", "2027-01-01T12:00:00Z"), 1);
    assert.equal(daysBetween("2027-01-01T08:00:00Z", "2026-12-31T08:00:00Z"), -1);
    assert.equal(daysBetween("2026-12-24T08:00:00Z", "2029-03-08T08:00:00Z"), 805, "2028's leap day counted");
    assert.ok(Number.isNaN(daysBetween("2026-12-24T08:00:00Z", "")));
  });
  inZone("Europe/Berlin", () => {
    // 29 March 2026: Berlin's clocks go forward an hour, so that day has 23 hours.
    assert.equal(daysBetween("2026-03-28T23:30:00Z", "2026-03-29T22:30:00Z"), 1, "00:30 on the 29th to 00:30 on the 30th");
    assert.equal(daysBetween("2026-12-31T22:30:00Z", "2026-12-31T23:30:00Z"), 1, "23:30 and 00:30 the next year, an hour apart");
  });
});

test("when a device was last seen: minutes ago within the hour; then Today, Yesterday, by the local calendar day, else its day and time", () => {
  inZone("UTC", () => {
    const now = Date.parse("2026-12-25T09:00:00Z");
    assert.equal(seen("2026-12-25T07:23:41Z", now), "Today, 07:23");
    assert.deepEqual(["08:59:30", "08:59:00", "08:58:01", "08:46:00", "08:00:01", "08:00:00", "09:00:30"].map((t) => seen("2026-12-25T" + t + "Z", now)),
      ["Just now", "1 minute ago", "1 minute ago", "14 minutes ago", "59 minutes ago", "Today, 08:00", "Just now"]);
    assert.deepEqual(["08:00:01", "08:00:00", "09:00:30", "09:02:00"].map((t) => recent("2026-12-25T" + t + "Z", now)), [true, false, true, false]);
    assert.equal(recent(undefined, now), false);
    assert.equal(seen("2026-12-25T00:00:00Z", now), "Today, 00:00", "since midnight: today");
    assert.equal(seen("2026-12-24T23:59:59Z", now), "Yesterday, 23:59", "a minute before midnight: yesterday");
    assert.equal(seen("2026-12-24T00:00:00Z", now), "Yesterday, 00:00");
    assert.equal(seen("2026-12-23T23:59:59Z", now), "23/12/2026, 23:59", "two calendar days ago, though under 34 hours");
    assert.equal(seen("2026-12-25T16:03:00Z", now), "Today, 16:03", "later today, by a device's clock ahead of this one");
    assert.equal(seen("2025-12-25T16:03:00Z", now), "25/12/2025, 16:03");
    assert.equal(seen("2026-12-31T21:10:00Z", Date.parse("2027-01-01T08:00:00Z")), "Yesterday, 21:10", "across the new year");
    assert.equal(seen("2026-12-30T21:10:00Z", Date.parse("2027-01-01T08:00:00Z")), "30/12/2026, 21:10");
    assert.equal(seen("", now), "");
  });
  // 23:30 UTC on the 24th is the 25th in Berlin: today there, yesterday in UTC.
  inZone("Europe/Berlin", () => assert.equal(seen("2026-12-24T23:30:00Z", Date.parse("2026-12-25T09:00:00Z")), "Today, 00:30"));
  inZone("America/Los_Angeles", () => assert.equal(seen("2026-12-25T07:30:00Z", Date.parse("2026-12-25T09:00:00Z")), "Yesterday, 23:30"));
});

test("how long a device's certificate has left, by this browser's clock and its local calendar days", () => {
  inZone("UTC", () => {
    const now = Date.parse("2026-12-24T08:00:00Z");
    assert.deepEqual(expiry("2029-03-08T08:00:00Z", now), { days: 805, level: "ok", text: "in 805 days" });
    assert.deepEqual(expiry("2027-01-23T07:00:00Z", now), { days: 30, level: "soon", text: "in 30 days" }, "just under 30 days: soon");
    assert.deepEqual(expiry("2027-01-23T09:00:00Z", now), { days: 30, level: "ok", text: "in 30 days" }, "just over: not yet");
    assert.deepEqual(expiry("2026-12-25T07:00:00Z", now), { days: 1, level: "soon", text: "in 1 day" }, "23 hours, but tomorrow");
    assert.deepEqual(expiry("2026-12-25T23:59:00Z", now), { days: 1, level: "soon", text: "in 1 day" });
    assert.deepEqual(expiry("2026-12-24T20:00:00Z", now), { days: 0, level: "soon", text: "today" }, "its last day");
    assert.deepEqual(expiry("2026-12-24T23:59:59Z", now), { days: 0, level: "soon", text: "today" });
    assert.deepEqual(expiry("2026-12-24T08:00:00Z", now), { days: 0, level: "expired", text: "expired today" }, "at its moment");
    assert.deepEqual(expiry("2026-12-24T00:00:00Z", now), { days: 0, level: "expired", text: "expired today" });
    assert.deepEqual(expiry("2026-12-23T23:00:00Z", now), { days: -1, level: "expired", text: "expired 1 day ago" }, "9 hours ago, yesterday");
    assert.deepEqual(expiry("2026-12-21T08:00:00Z", now), { days: -3, level: "expired", text: "expired 3 days ago" });
    assert.deepEqual(expiry("2027-01-01T00:30:00Z", Date.parse("2026-12-31T23:00:00Z")), { days: 1, level: "soon", text: "in 1 day" },
      "across the new year");
  });
  // An hour before midnight in UTC is an hour after it in Berlin: tomorrow here is today there.
  inZone("Europe/Berlin", () => assert.equal(expiry("2026-12-25T00:30:00Z", Date.parse("2026-12-24T23:30:00Z")).text, "today"));
  assert.equal(untilText({ validity: { state: "valid", days_left: 1 } }), "1 day left");
  assert.equal(untilText({ validity: { state: "expired", days_left: -2 } }), "expired 2 days ago");
});

test("a refusal, and no answer", () => {
  assert.deepEqual(explain({ status: 422, body: fixture("errors/invalid.json") }),
    { text: "That would make config.json invalid.", issues: fixture("errors/invalid.json").issues });
  assert.deepEqual(explain({ status: 502, body: {} }), { text: "Refused (HTTP 502).", issues: [] });
  const timeout = new Error("no answer within 160 s");
  timeout.name = "TimeoutError";
  assert.ok(noAnswer(timeout).startsWith("Secure Localhost Loophole didn't answer (no answer in time)."));
  assert.ok(noAnswer(new TypeError("Load failed")).includes("(Load failed)"));
});

test("a setup's steps, and why it closed", () => {
  const open = fixture("state/setup-open.json").setup, closed = fixture("state/troubles.json").setup;
  assert.ok(setupOpen(open) && !setupOpen(closed) && !setupOpen(undefined));
  assert.deepEqual(setupSteps(open).map((s) => s.done), [true, true, false, false, false, false]);
  const redeemed = setupSteps({ ...open, stage: "redeemed", redeemed_by: "My iPad (iPad) from 10.20.31.77" });
  assert.equal(redeemed[2].text, "Redeemed by My iPad (iPad) from 10.20.31.77");
  assert.deepEqual(redeemed.map((s) => s.done), [true, true, true, false, false, false]);
  assert.equal(redeemed[3].text, "Waiting for you: approve or reject it in the setup window on the Mac");
  const approved = setupSteps({ ...open, stage: "approved", redeemed_by: "My iPad (iPad) from 10.20.31.77" });
  assert.deepEqual(approved.map((s) => s.done), [true, true, true, true, false, false]);
  assert.equal(approved[3].text, "Approved in the setup window on the Mac");
  assert.equal(closedText("rejected"), "the device was rejected in the setup window");
  assert.equal(closedText("not_approved"), "nobody approved the device in the setup window within 5 minutes");
  assert.equal(closedText("too_many_wrong_codes"), "5 wrong codes were tried");
  assert.equal(closedText("some_new_reason"), "some new reason", "a reason this page doesn't know, as it came");
});

test("a hidden Wi-Fi name, by what macOS says of Location: a button only while asking can show its prompt", () => {
  const words = (/** @type {string} */ status, asking = false) => hiddenName({ needed: true, status, asked: asking, asking });
  const why = "macOS hides this Wi-Fi's name until Secure Localhost Loophole may use Location.";
  const asking = { text: why + " macOS is asking on this Mac's screen: choose Allow there.", ask: false };
  assert.deepEqual(words("not_determined"), { text: why + " It hasn't been allowed or refused yet.", ask: true });
  assert.deepEqual(words("not_determined", true), asking, "no second request while one runs");
  assert.deepEqual(words("unknown"), { text: why + " macOS hasn't said yet whether it may.", ask: true }, "unknown isn't refused");
  assert.deepEqual(words("unknown", true), asking);
  assert.deepEqual(hiddenName(undefined), words("unknown"));
  assert.deepEqual(words("denied"), { text: why + " It's turned off: turn it on in " + LOCATION_SETTINGS + ".", ask: false });
  assert.deepEqual(words("restricted"),
    { text: why + " It's restricted on this Mac, by a configuration profile or parental controls.", ask: false });
  assert.deepEqual(words("off"), { text: why + " Location Services are off: turn them on in " + LOCATION_SETTINGS + ".", ask: false });
  assert.deepEqual(words("authorized"),
    { text: "macOS hides this Wi-Fi's name, even though Secure Localhost Loophole may use Location.", ask: false });
  assert.equal(LOCATION_SETTINGS, "System Settings › Privacy & Security › Location Services");
});
