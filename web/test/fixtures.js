// @ts-check
// The contract's fixtures (docs/DESIGN.md 8), written by the Swift FixtureTests (labels.json by hand), and the
// definition each one is: fixtures/v1/fixtures.json maps the longest prefix of a fixture's path to its definition.
// Adapted from smgw's web/test/fixtures.js: the map is the contract's own file, not a table here.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const WEB = join(dirname(fileURLToPath(import.meta.url)), "..");
export const FIXTURES = join(WEB, "fixtures", "v1");

/** @param {string} path under web/ */
export const readJSON = (path) => JSON.parse(readFileSync(join(WEB, path), "utf8"));

/** Not API bodies: the map, and the label rule's shared cases (iface-label.test.js checks those). */
export const NOT_BODIES = new Set(["fixtures.json", "labels.json"]);

/** The definition a fixture file is, by the longest prefix of its path in fixtures.json. @param {string} path */
export function definitionOf(path) {
  /** @type {Record<string, string>} */
  const map = readJSON("fixtures/v1/fixtures.json").definitions;
  const keys = Object.keys(map).filter((k) => path.startsWith(k)).sort((a, b) => b.length - a.length);
  return keys.length ? map[keys[0]] : undefined;
}

/** Every fixture file under fixtures/v1 that's an API body, by its path there. @param {string} [dir] @returns {string[]} */
export function fixturePaths(dir = "") {
  const out = [];
  for (const name of readdirSync(join(FIXTURES, dir)).sort()) {
    const path = dir ? dir + "/" + name : name;
    if (statSync(join(FIXTURES, path)).isDirectory()) out.push(...fixturePaths(path));
    else if (name.endsWith(".json") && !NOT_BODIES.has(path)) out.push(path);
  }
  return out;
}

/** Every fixture: its path, its definition, its value. @returns {{path: string, definition: string | undefined, value: any}[]} */
export function allFixtures() {
  return fixturePaths().map((path) => ({ path, definition: definitionOf(path), value: fixture(path) }));
}

/** A fixture's value, a fresh copy each time, so a test may change it. @param {string} path under fixtures/v1 */
export function fixture(path) { return JSON.parse(readFileSync(join(FIXTURES, path), "utf8")); }

/** The state fixtures' names: starting, refused, first-install, desk, setup-open, troubles, new-router, ... */
export const STATES = readdirSync(join(FIXTURES, "state")).filter((n) => n.endsWith(".json")).map((n) => n.slice(0, -5)).sort();
