// @ts-check
// The device's enroll page (docs/DESIGN.md 6) in the DOM tier: web/device/enroll.html, rendered as the setup listener
// renders it, and web/device/enroll.js run over a fake fetch and fake timers. A redemption issues nothing: the page asks
// the user to approve the device in the Mac's setup window, and shows the Download link only once the Mac has approved
// and made the profile; a rejection, or no answer in time, is said as such. In a browser that names itself and isn't
// Safari, Continue in Safari alone, which carries the code there unspent. New in SLL.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { openWindow, settle, SKIP } from "./lib/dom-env.js";
import { WEB } from "./fixtures.js";

const CODE = "AAAAAAAAAAAAAAAAAAAAAA";
const TICKET = "BBBBBBBBBBBBBBBBBBBBBB";

/** enroll.html as the responder renders it, with no other CA, and no old profile unless `old`. @param {boolean} [old] */
function page(old = false) {
  const values = {
    css: "", csrf: "SETUP-TOKEN", hostLabel: "Example MacBook Pro", oldHidden: old ? "" : " hidden", oldAs: "",
    oldProfileName: "Example MacBook Pro, SLL device (…)", profileName: "Example MacBook Pro, SLL device (…)",
    homeURL: "https://10.20.30.15:8443/", otherCAs: "",
  };
  return readFileSync(join(WEB, "device/enroll.html"), "utf8")
    .replace(/\{\{(\w+)\}\}/g, (_, k) => /** @type {Record<string, string>} */ (values)[k]);
}

/** The page at `hash`, its script run in a browser with user agent `ua` (an iPad's, by default), with the answers
 * `answer` gives; the old profile's card shown when `old`. @param {string} hash
 * @param {(url: string, init: any) => {status: number, body: any}} answer @param {string} [ua] @param {boolean} [old] */
async function open(hash, answer, ua = "Mozilla/5.0 (iPad)", old = false) {
  /** @type {{url: string, init: any}[]} */
  const requests = [];
  /** @type {(() => void)[]} */
  const timers = [];
  const w = openWindow("https://10.20.30.15:9171/enroll/" + hash, page(old));
  const fetch = async (/** @type {string} */ url, /** @type {any} */ init) => {
    requests.push({ url, init });
    const a = answer(url, init);
    return { status: a.status, ok: a.status >= 200 && a.status < 300, json: async () => a.body };
  };
  const setTimeout = (/** @type {() => void} */ f) => { timers.push(f); return timers.length; };
  const run = new Function("document", "location", "history", "navigator", "fetch", "setTimeout",
    readFileSync(join(WEB, "device/enroll.js"), "utf8"));
  run(w.document, w.window.location, w.window.history, { userAgent: ua }, fetch, setTimeout);
  await settle();
  const $ = (/** @type {string} */ id) => w.document.getElementById(id);
  return {
    w, $, requests,
    shown: (/** @type {string} */ id) => !$(id).hidden,
    /** Runs the timers due now (the next poll). */
    async tick() {
      const due = timers.splice(0);
      due.forEach((f) => f());
      await settle();
    },
    close: () => w.close(),
  };
}

/** The status answers, one per poll, then the last again. @param {any[]} answers */
function statuses(answers) {
  let i = 0;
  return (/** @type {string} */ url, /** @type {any} */ init) => {
    if (url === "/enroll/redeem") {
      return { status: 200, body: { ticket: TICKET, profile: "/enroll/profile?t=" + TICKET, status: "/enroll/status?t=" + TICKET,
        profile_name: "Example MacBook Pro, SLL device (iPad)" } };
    }
    assert.equal(url, "/enroll/status?t=" + TICKET);
    assert.equal(init.credentials, "same-origin");
    return answers[Math.min(i++, answers.length - 1)];
  };
}

const waiting = { status: 200, body: { approved: false, ready: false, fetched: false, installed: false } };
const approved = { status: 200, body: { approved: true, ready: false, fetched: false, installed: false } };
const ready = { status: 200, body: { approved: true, ready: true, fetched: false, installed: false } };

test("redeemed: the page asks for the Mac's Approve, and offers the Download only once the profile is ready", { skip: SKIP }, async () => {
  const p = await open("#c=" + CODE, statuses([waiting, approved, ready]));
  assert.equal(p.w.window.location.hash, "", "the code leaves the address bar at once");
  assert.ok(p.shown("form"));
  p.w.document.getElementById("form").dispatchEvent(new p.w.window.Event("submit", { cancelable: true }));
  await settle();
  const post = p.requests[0];
  assert.equal(post.url, "/enroll/redeem");
  assert.deepEqual(JSON.parse(post.init.body), { code: CODE, name: "iPad", model: "iPad" });
  assert.equal(post.init.headers["X-SLL-CSRF"], "SETUP-TOKEN");
  assert.equal(p.w.window.location.hash, "#t=" + TICKET, "the ticket, for a reload");

  // Waiting for the Mac: no Download yet.
  assert.ok(p.shown("approval"));
  assert.ok(!p.shown("download"));
  assert.ok(!p.shown("form"));
  assert.equal(p.$("approvalText").textContent, "Waiting for the Mac…");
  assert.equal(p.$("profileName").textContent, "Example MacBook Pro, SLL device (iPad)");

  // Approved, the profile still being made.
  await p.tick();
  assert.ok(p.shown("approval"));
  assert.equal(p.$("approvalText").textContent, "Approved on the Mac. Making this device's certificate…");
  assert.ok(!p.shown("download"));

  // Ready: the Download link, to this ticket.
  await p.tick();
  assert.ok(!p.shown("approval"));
  assert.ok(p.shown("download"));
  assert.equal(p.$("profile").getAttribute("href"), "/enroll/profile?t=" + TICKET);
  assert.equal(p.requests.filter((r) => r.url.startsWith("/enroll/status")).length, 3);
  await p.close();
});

test("rejected on the Mac, or not approved in time: said as such, and no Download", { skip: SKIP }, async () => {
  for (const [why, text] of [["rejected", "The Mac rejected this device."], ["not_approved", "within 5 minutes"]]) {
    const p = await open("#t=" + TICKET, statuses([waiting, { status: 410, body: { error: why } }]));
    assert.ok(p.shown("approval"), why);
    await p.tick();
    assert.ok(!p.shown("approval"), why);
    assert.ok(!p.shown("download"), why);
    assert.ok(p.shown("err-" + why), why);
    assert.ok(p.$("err-" + why).textContent.includes(text), why);
    assert.ok(!p.shown("err-closed"), why);
    await p.tick();
    assert.equal(p.requests.length, 2, why + ": no more polls");
    await p.close();
  }
});

test("a setup that ended otherwise: closed, as before", { skip: SKIP }, async () => {
  const p = await open("#t=" + TICKET, statuses([{ status: 404, body: { error: "closed" } }]));
  assert.ok(p.shown("err-closed"));
  assert.ok(!p.shown("approval"));
  await p.close();
});

// User agents as each browser sends them on an iPad (Safari's a Mac's) and an iPhone.
const UA = {
  safariPad: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.4 Safari/605.1.15",
  safariPhone: "Mozilla/5.0 (iPhone; CPU iPhone OS 27_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.4 Mobile/15E148 Safari/604.1",
  chromePad: "Mozilla/5.0 (iPad; CPU OS 27_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/160.0.8195.43 Mobile/15E148 Safari/604.1",
  chromeDesktopMode: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/160.0.8195.43 Safari/605.1.15",
  firefox: "Mozilla/5.0 (iPhone; CPU iPhone OS 27_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/150.0 Mobile/15E148 Safari/605.1.15",
  edge: "Mozilla/5.0 (iPad; CPU OS 27_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 EdgiOS/150.0.0.0 Mobile/15E148 Safari/605.1.15",
};

/** Nothing may be asked of the Mac in a browser that isn't Safari. */
const never = () => { throw new Error("nothing is fetched in a browser that isn't Safari"); };

test("Chrome: Continue in Safari alone, the code carried there unspent; nothing redeemed, nothing fetched", { skip: SKIP }, async () => {
  for (const ua of [UA.chromePad, UA.chromeDesktopMode]) {
    const p = await open("#c=" + CODE, never, ua, true);
    assert.ok(p.shown("safari"), ua);
    assert.equal(p.$("browser").textContent, "Chrome");
    assert.equal(p.$("toSafari").getAttribute("href"), "x-safari-https://10.20.30.15:9171/enroll/#c=" + CODE, "this page, in Safari");
    assert.equal(p.w.window.location.hash, "", "the code leaves the address bar all the same");
    for (const id of ["old", "form", "working", "approval", "download", "done", "nocode"]) assert.ok(!p.shown(id), id + " hidden");
    assert.deepEqual(p.requests, []);
    await p.close();
  }
  // A ticket, as a reload after a redemption leaves it: carried the same way, and nothing polled.
  const t = await open("#t=" + TICKET, never, UA.chromePad);
  assert.equal(t.$("toSafari").getAttribute("href"), "x-safari-https://10.20.30.15:9171/enroll/#t=" + TICKET);
  assert.ok(!t.shown("approval"));
  assert.deepEqual(t.requests, []);
  await t.close();
  // No code at all: Safari is where the QR code's link should be opened again.
  const none = await open("", never, UA.chromePad);
  assert.equal(none.$("toSafari").getAttribute("href"), "x-safari-https://10.20.30.15:9171/enroll/");
  assert.ok(!none.shown("nocode"));
  await none.close();
});

test("each browser that names itself is named; Safari, on an iPad or an iPhone, goes on as before", { skip: SKIP }, async () => {
  for (const [ua, name] of [[UA.firefox, "Firefox"], [UA.edge, "Edge"]]) {
    const p = await open("#c=" + CODE, never, ua);
    assert.ok(p.shown("safari") && !p.shown("form"), name);
    assert.equal(p.$("browser").textContent, name);
    await p.close();
  }
  for (const ua of [UA.safariPad, UA.safariPhone]) {
    const p = await open("#c=" + CODE, statuses([waiting]), ua);
    assert.ok(!p.shown("safari"), ua);
    assert.ok(p.shown("form"), ua);
    await p.close();
  }
});
