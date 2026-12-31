// @ts-check
// The admin page in the DOM tier (docs/DESIGN.md 8): web/ui/index.html in happy-dom, booted by app.js on a fake
// transport that answers as the daemon would, from the contract's fixtures, and on fake timers and a fixed clock. Every
// request the page makes is checked against the contract: a route of routes.json (method and path), its query's keys,
// the CSRF token and a JSON body on every POST, the body valid against the route's `request` definition in schema.json,
// If-None-Match only where the route has an ETag, no body on a GET. What doesn't hold is a problem; `close()` fails the
// test on any. Adapted from smgw's web/test/lib/page.js: SLL's routes and answers; timers that stop, deadlines, a clock.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach } from "node:test";
import { SchemaCheck } from "./schema-check.js";
import { openWindow, settle } from "./dom-env.js";
import { fixture, readJSON, WEB } from "../fixtures.js";

export const CSRF = "PAGE-TOKEN";
/** The clock the page reads: the fixtures' sample time, 2026-12-24T08:00:00Z. */
export const NOW = Date.parse("2026-12-24T08:00:00Z");

// A page a test left open, failing before its close(): closed after it, so its window doesn't keep node running.
/** @type {Set<{close: () => Promise<void>}>} */
const left = new Set();
afterEach(async () => {
  for (const w of left) await w.close();
  left.clear();
});

export const ROUTES = readJSON("api/v1/routes.json").routes;
export const SCHEMA = new SchemaCheck(readJSON("api/v1/schema.json"));

/** The route a request is, by method and path (no query), or undefined. @param {string} method @param {string} url */
export function routeOf(method, url) {
  const path = url.split("?")[0];
  return ROUTES.find((/** @type {any} */ r) =>
    r.method === method && new RegExp("^" + r.path.replace(/\{[a-z]+\}/g, "[^/?#]+") + "$").test(path));
}

/** What's wrong with a request, by the contract. @param {Req} req @returns {string[]} */
export function contractProblems(req) {
  const at = req.method + " " + req.url;
  const route = routeOf(req.method, req.url);
  if (!route) return [at + ": no such route in routes.json"];
  const out = [];
  const query = req.url.includes("?") ? req.url.slice(req.url.indexOf("?") + 1) : "";
  for (const pair of query ? query.split("&") : []) {
    const k = decodeURIComponent(pair.split("=")[0]);
    if (!route.query || !(k in route.query)) out.push(at + ": " + k + " isn't in the route's query");
  }
  if (!route.etag && "if-none-match" in req.headers) out.push(at + ": If-None-Match on a route with no ETag");
  if (req.method === "POST") {
    if (req.headers["x-sll-csrf"] !== CSRF) out.push(at + ": no CSRF token");
    if (!/^application\/json\b/.test(req.headers["content-type"] || "")) out.push(at + ": its body isn't JSON");
    let value;
    try { value = JSON.parse(req.body || ""); } catch (_) { out.push(at + ": its body doesn't parse"); return out; }
    for (const p of SCHEMA.check(value, route.request)) out.push(at + ": " + route.request + p);
  } else if (req.body !== null && req.body !== undefined) {
    out.push(at + ": a body on a GET");
  }
  return out;
}

/** The page's markup, its token filled in as the daemon does. */
export function pageHTML() {
  return readFileSync(join(WEB, "ui", "index.html"), "utf8").replace("{{csrf}}", CSRF);
}

/** A certificate fixture for a certificate id, by its kind: `ca-…` is certificates/ca.json. @param {string} id */
export const certificateFor = (id) => fixture("certificates/" + id.slice(0, id.indexOf("-")) + ".json");

/**
 * @typedef {{url: string, method: string, headers: Record<string, string>, body: string | null, signal: AbortSignal | null}} Req
 * @typedef {{status: number, body?: any, raw?: string, headers?: Record<string, string>}} Answer
 * @typedef {{
 *   state?: any,
 *   etag?: (state: any) => string | null,
 *   sockets?: any,
 *   proposal?: any,
 *   now?: number,
 *   answer?: (req: Req, json: any) => Answer | undefined | Promise<Answer | undefined>,
 * }} Options
 * @typedef {{ms: number, task: () => void, live: boolean}} Timer
 */

/** What the daemon would answer, from the fixtures: the state (with `etag`'s ETag, and 304 for a match), the scan, the
 * proposal, a certificate by its kind, the log; each action's answer fixture. `options.answer` comes first.
 * @param {Options} options @param {() => any} stateOf @param {Req} req @returns {Promise<Answer>} */
async function daemon(options, stateOf, req) {
  const json = req.body ? JSON.parse(req.body) : null;
  const own = options.answer ? await options.answer(req, json) : undefined;
  if (own) return own;
  const path = req.url.split("?")[0], s = stateOf();
  if (req.method === "GET") {
    if (path === "/api/v1/state") {
      const tag = options.etag ? options.etag(s) : null;
      if (tag && req.headers["if-none-match"] === tag) return { status: 304, headers: { ETag: tag } };
      return { status: 200, body: s, headers: tag ? { ETag: tag } : {} };
    }
    if (path === "/api/v1/sockets") return { status: 200, body: options.sockets ?? fixture("sockets/desk.json") };
    if (path === "/api/v1/networks/proposal") return { status: 200, body: options.proposal ?? fixture("proposal/new-ca.json") };
    if (path === "/api/v1/log") return { status: 200, body: fixture("log.json") };
    const cert = /^\/api\/v1\/certificates\/((ca|server|signer|device)-[0-9a-f]{64})$/.exec(path);
    if (cert) return { status: 200, body: certificateFor(cert[1]) };
    return { status: 404, body: { error: "not-found", message: "there's nothing here" } };
  }
  /** @param {string} id */
  const service = (id) => s.services.find((/** @type {any} */ v) => v.id === id);
  /** @param {any} v */
  const record = (v) => ({ id: v.id, name: v.name, port: v.port, enabled: v.enabled, websocket: v.websocket });
  let m;
  if (path === "/api/v1/networks/trust") return { status: 200, body: fixture("actions/trusted.json") };
  if (/^\/api\/v1\/networks\/[^/]+\/remove$/.test(path)) return { status: 200, body: fixture("actions/rule-removed.json") };
  if ((m = /^\/api\/v1\/networks\/([^/]+)\/rename$/.exec(path))) {
    const a = fixture("actions/rule-renamed.json"), rule = s.rules.find((/** @type {any} */ r) => r.id === m[1]) || a.rule;
    return { status: 200, body: { rule: { ...rule, id: json.id }, message: m[1] + " is " + json.id + " now: nothing else changes, and no listener closes." } };
  }
  if ((m = /^\/api\/v1\/networks\/([^/]+)\/sll$/.exec(path))) {
    const { switched_off: was = [], ...rule } = s.rules.find((/** @type {any} */ r) => r.id === m[1]) || fixture("actions/sll-switched.json").rule;
    const off = json.on ? was.filter((/** @type {string} */ x) => x !== json.interface) : [...new Set([...was, json.interface])].sort();
    return { status: 200, body: { rule: off.length ? { ...rule, switched_off: off } : rule, message: "SLL is " + (json.on ? "on again" : "off") + " on " + json.interface + "." } };
  }
  if (path === "/api/v1/cas/replace") return { status: 200, body: fixture("actions/replaced.json") };
  if (/^\/api\/v1\/cas\/\d+\/remove$/.test(path)) return { status: 200, body: fixture("actions/ca-removed.json") };
  if (path === "/api/v1/services") {
    return { status: 200, body: { ...fixture("services/added.json"), name: json.name, port: json.port, websocket: !!json.websocket } };
  }
  if ((m = /^\/api\/v1\/services\/([^/]+)\/remove$/.exec(path))) return { status: 200, body: record(service(m[1])) };
  if ((m = /^\/api\/v1\/services\/([^/]+)$/.exec(path))) return { status: 200, body: { ...record(service(m[1])), ...json } };
  if (path === "/api/v1/setup") return { status: 200, body: fixture("setup/started.json") };
  if (path === "/api/v1/setup/cancel") return { status: 200, body: fixture("setup/cancelled.json") };
  if (path === "/api/v1/location/request") return { status: 200, body: fixture("location/asked.json") };
  if ((m = /^\/api\/v1\/devices\/([^/]+)\/(remove|name)$/.exec(path))) {
    const d = s.devices.find((/** @type {any} */ x) => x.id === m[1]);
    return { status: 200, body: m[2] === "name" ? { ...d, name: json.name } : d };
  }
  return { status: 404, body: { error: "not-found", message: "there's nothing here" } };
}

/** The page, booted on `state` (a value, or a function for each GET), answering as the daemon would.
 * @param {Options} [options] */
export async function openPage(options = {}) {
  const stateOf = typeof options.state === "function" ? options.state : () => options.state ?? fixture("state/desk.json");
  /** @type {Req[]} */
  const requests = [];
  /** @type {string[]} */
  const problems = [];
  /** @type {Timer[]} */
  const intervals = [];
  /** @type {Timer[]} */
  const timeouts = [];
  /** @type {string[]} */
  const copied = [];
  let inflight = 0;

  /** @param {Answer} a */
  const reply = (a) => {
    const headers = { "Content-Type": "application/json", ...(a.headers || {}) };
    const body = a.status === 304 ? null : a.raw !== undefined ? a.raw : JSON.stringify(a.body ?? {});
    return new Response(body, { status: a.status, headers });
  };

  /** @param {string} url @param {RequestInit} [init] */
  async function transport(url, init = {}) {
    /** @type {Record<string, string>} */
    const headers = {};
    new Headers(init.headers || {}).forEach((v, k) => { headers[k] = v; });
    /** @type {Req} */
    const req = { url, method: init.method || "GET", headers, body: typeof init.body === "string" ? init.body : null,
      signal: init.signal || null };
    requests.push(req);
    problems.push(...contractProblems(req));
    inflight++;
    try {
      return reply(await daemon(options, stateOf, req));
    } finally {
      inflight--;
    }
  }

  const navigator = { clipboard: { writeText: async (/** @type {string} */ t) => { copied.push(t); } } };
  const win = openWindow("http://localhost:9171/", pageHTML(), { navigator });
  left.add(win);
  let now = options.now ?? NOW;
  const { boot } = await import("../../ui/app.js");
  const page = boot({
    transport,
    every: (ms, task) => { const t = { ms, task, live: true }; intervals.push(t); return () => { t.live = false; }; },
    after: (ms, task) => { const t = { ms, task, live: true }; timeouts.push(t); return () => { t.live = false; }; },
    now: () => now,
  });

  /** Waits until nothing is in flight, but `held` requests a test holds on purpose. @param {number} [held] */
  async function quiet(held = 0) {
    for (let i = 0; i < 50; i++) {
      await settle(4);
      if (inflight <= held) return;
    }
    throw new Error("the page's requests never settled");
  }
  await quiet();

  const document = win.document;
  return {
    window: win.window, document, page, requests, problems, intervals, timeouts, copied,
    /** @param {string} id */
    $: (id) => document.getElementById(id),
    /** An element's text, spaces folded. @param {string} id */
    text: (id) => (document.getElementById(id).textContent || "").replace(/\s+/g, " ").trim(),
    /** The poll, once, as the 3-second timer runs it; then everything it set off. @param {number} [held] */
    async load(held = 0) { await page.load(); await quiet(held); },
    /** Every live repeating timer of `ms`, run once, as that many milliseconds passing would; then what it set off.
     * @param {number} [ms] @param {number} [held] */
    async tick(ms = 3000, held = 0) {
      for (const t of intervals.filter((x) => x.live && x.ms === ms)) t.task();
      await quiet(held);
    },
    /** The live repeating timers, by their period. */
    live: () => intervals.filter((t) => t.live).map((t) => t.ms),
    /** Every live deadline, run, as if it passed. */
    expire() { for (const t of timeouts.filter((x) => x.live)) { t.live = false; t.task(); } },
    /** @param {number} ms */
    setNow(ms) { now = ms; },
    quiet,
    /** The POSTs made, each as its path and its body. @returns {{path: string, body: any}[]} */
    posts: () => requests.filter((r) => r.method === "POST").map((r) => ({ path: r.url, body: JSON.parse(r.body || "null") })),
    /** The URLs fetched, in order. */
    urls: () => requests.map((r) => r.url),
    async close() {
      await quiet();
      left.delete(win);
      await win.close();
      assert.deepEqual(problems, [], "every request the page made is in the contract");
    },
  };
}

/** @typedef {Awaited<ReturnType<typeof openPage>>} OpenPage */
