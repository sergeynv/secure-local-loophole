// @ts-check
// The contract, from the JS side (docs/DESIGN.md 8): the profile's triples, which Swift runs too; every fixture valid
// against its definition (fixtures/v1/fixtures.json); every schema property seen in some fixture or listed in
// test/uncovered.json with a reason; types.d.ts current; routes.json's API version the page's, and every route the page
// calls in routes.json. Adapted from smgw's web/test/contract.test.js: no web.json; the page's version is api.js's.

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { SchemaCheck } from "./lib/schema-check.js";
import { allFixtures, readJSON, WEB } from "./fixtures.js";
import { generate } from "../tools/gen-types.mjs";
import { API, certificateURL, createAPI, pemURL, V1 } from "../ui/lib/api.js";
import { contractProblems, CSRF, routeOf } from "./lib/page.js";

const schema = new SchemaCheck(readJSON("api/v1/schema.json"));

test("the profile's triples", () => {
  const { tests } = readJSON("api/v1/profile-tests.json");
  assert.ok(tests.length > 25);
  for (const t of tests) assert.equal(new SchemaCheck(t.schema).check(t.instance).length === 0, t.valid, t.why);
  assert.throws(() => new SchemaCheck({ type: "string", patternProperties: {} }), /isn't in the profile/);
  assert.throws(() => new SchemaCheck({ $ref: "https://elsewhere/schema" }), /local refs only/);
});

test("every fixture is valid against its definition", () => {
  const all = allFixtures();
  assert.ok(all.length >= 40, `${all.length} fixtures`);
  for (const f of all) {
    assert.ok(f.definition, `${f.path} maps to a definition in fixtures.json`);
    assert.deepEqual(schema.check(f.value, f.definition), [], f.path);
  }
  // Each state fixture the page's tests render is there.
  const states = all.filter((f) => f.definition === "State").map((f) => f.path).sort();
  assert.deepEqual(states, ["state/away.json", "state/desk.json", "state/first-install.json", "state/hidden-name.json",
    "state/location-denied.json", "state/new-router.json", "state/refused.json", "state/replaced.json",
    "state/setup-open.json", "state/setup-redeemed.json", "state/starting.json", "state/switched-off.json", "state/troubles.json"]);
});

test("every schema property is seen in a fixture, or listed as uncovered with a reason", () => {
  const seen = new Set();
  for (const f of allFixtures()) for (const p of schema.seen(f.value, /** @type {string} */ (f.definition))) seen.add(p);
  const uncovered = JSON.parse(readFileSync(join(WEB, "test", "uncovered.json"), "utf8")).uncovered;
  const all = schema.propertyPaths();
  assert.ok(all.length > 150);
  const missing = all.filter((p) => !seen.has(p) && !(p in uncovered));
  assert.deepEqual(missing, [], "add a fixture that shows these, or list them in test/uncovered.json with why");
  const stale = Object.keys(uncovered).filter((p) => seen.has(p) || !all.includes(p));
  assert.deepEqual(stale, [], "test/uncovered.json lists paths a fixture shows now, or the schema no longer has");
  for (const [p, why] of Object.entries(uncovered)) assert.ok(typeof why === "string" && why.length > 20, `${p}: a reason`);
});

test("types.d.ts is current", () => {
  assert.equal(readFileSync(join(WEB, "api/v1/types.d.ts"), "utf8"), generate(), "run npm run types in web/");
});

test("the page speaks the API routes.json serves: every call of its client is a route's, by the contract", async () => {
  const routes = readJSON("api/v1/routes.json");
  assert.equal(API.major, routes.api.major);
  assert.ok(API.minor <= routes.api.minor);
  assert.equal(V1, "/api/v" + routes.api.major);
  /** @type {any[]} */
  const sent = [];
  const api = createAPI({ csrf: CSRF, after: () => () => {}, transport: async (url, init = {}) => {
    /** @type {Record<string, string>} */
    const headers = {};
    new Headers(init.headers || {}).forEach((v, k) => { headers[k] = v; });
    sent.push({ url, method: init.method || "GET", headers, body: typeof init.body === "string" ? init.body : null });
    return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
  } });
  const id = "4f1c2a9be07d43a18c5e6b2d90a7f3c1", cert = "ca-" + "b8d2".repeat(16);
  await api.state(null); await api.state("\"run-1\""); await api.log(200); await api.sockets(); await api.proposal(null);
  await api.proposal(["en0", "en8"]); await api.certificate(cert);
  await api.trust(["en0"], ["10.20.30.0/23"]); await api.removeRule("office-wifi"); await api.renameRule("office-wifi", "floor-3-wifi");
  await api.switchInterface("office-wifi", "en0", false);
  await api.replaceCAs(["10.20.30.0/23"]);
  await api.removeCA(2); await api.addService({ name: "Dashboard", port: 5173 }); await api.changeService("notes", { enabled: false });
  await api.removeService("notes"); await api.setup(); await api.cancelSetup(); await api.removeDevice(id); await api.renameDevice(id, "Kitchen iPad");
  await api.requestLocation();
  assert.equal(sent.length, 21);
  for (const r of sent) assert.deepEqual(contractProblems(r), [], r.method + " " + r.url);
  assert.ok(routeOf("GET", pemURL(cert)), "the PEM download is a route");
  assert.equal(certificateURL(cert), "/api/v1/certificates/" + cert);
  // Every POST route is one the client calls.
  const posted = new Set(sent.filter((r) => r.method === "POST").map((r) => routeOf("POST", r.url).path));
  assert.deepEqual([...posted].sort(), routes.routes.filter((/** @type {any} */ r) => r.method === "POST").map((/** @type {any} */ r) => r.path).sort());
});

test("the page's files are the kinds the daemon serves, and its markup loads only the stylesheet and main.js", () => {
  /** @param {string} dir @returns {string[]} */
  const files = (dir) => readdirSync(join(WEB, dir), { withFileTypes: true })
    .flatMap((e) => (e.isDirectory() ? files(dir + "/" + e.name) : [dir + "/" + e.name]));
  const all = files("ui").map((f) => f.slice(3));
  assert.ok(all.includes("index.html") && all.includes("main.js") && all.includes("ui.css"));
  assert.deepEqual(all.filter((f) => f !== "index.html" && !/\.(js|css|svg)$/.test(f)), [], "only .js, .css and .svg are served");
  const html = readFileSync(join(WEB, "ui/index.html"), "utf8");
  const loads = [...html.matchAll(/<(?:script|link)\b[^>]*>/g)].map((m) => m[0]);
  assert.deepEqual(loads, ['<link rel="stylesheet" href="/ui/ui.css">', '<script type="module" src="/ui/main.js"></script>'.replace("</script>", "")]);
  assert.ok(html.includes('<meta name="sll-csrf" content="{{csrf}}">'));
  // The CSP allows no inline script or style: no style attribute, no style element, no handler attribute, no
  // script body.
  assert.doesNotMatch(html, /\sstyle=|<style|\son[a-z]+=|<script[^>]*>[^<]/i);
  for (const f of all.filter((x) => x.endsWith(".js"))) {
    const js = readFileSync(join(WEB, "ui", f), "utf8");
    assert.doesNotMatch(js, /\.style\b|"style"|innerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/, f);
  }
});
