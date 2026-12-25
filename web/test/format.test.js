// @ts-check
// How the page words what the daemon sends (ui/lib/format.js, ui/model/devices.js): fingerprints in fours, a clause as
// a sentence without capitalising a name, how long a device's certificate has left by this browser's clock, a refusal
// and its issues, a request with no answer, a setup's steps and why it closed. The model tier, no DOM. New in SLL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { expiry, explain, grouped, list, noAnswer, pairs, sentence, untilText } from "../ui/lib/format.js";
import { closedText, setupOpen, setupSteps } from "../ui/model/devices.js";
import { fixture } from "./fixtures.js";

test("fingerprints, lists, sentences", () => {
  assert.equal(grouped("b8d2".repeat(4)), "B8D2 B8D2 B8D2 B8D2");
  assert.equal(pairs("5e503e"), "5E 50 3E");
  assert.deepEqual([list([]), list(["a"]), list(["a", "b"]), list(["a", "b", "c"])], ["", "a", "a and b", "a, b and c"]);
  assert.equal(sentence("the page's token is missing or wrong: reload the page"), "The page's token is missing or wrong: reload the page.");
  assert.equal(sentence("config.json can't be read"), "config.json can't be read.", "a file's name keeps its case");
  assert.equal(sentence("office-wifi is gone."), "office-wifi is gone.", "so does a rule's id");
  assert.equal(sentence("10.20.28.0/22 holds CA 1's range"), "10.20.28.0/22 holds CA 1's range.");
  assert.equal(sentence("not confirmed: Touch ID was cancelled"), "Not confirmed: Touch ID was cancelled.");
  assert.equal(sentence(""), "");
});

test("how long a device's certificate has left, by this browser's clock", () => {
  const now = Date.parse("2026-12-24T08:00:00Z");
  assert.deepEqual(expiry("2029-03-08T08:00:00Z", now), { days: 805, level: "ok", text: "expires in 805 days" });
  assert.deepEqual(expiry("2027-01-23T07:00:00Z", now), { days: 29, level: "soon", text: "expires in 29 days" });
  assert.deepEqual(expiry("2026-12-24T20:00:00Z", now), { days: 0, level: "soon", text: "expires today" });
  assert.deepEqual(expiry("2026-12-24T08:00:00Z", now), { days: 0, level: "expired", text: "expired today" });
  assert.deepEqual(expiry("2026-12-19T08:00:00Z", now), { days: -5, level: "expired", text: "expired 5 days ago" });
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
