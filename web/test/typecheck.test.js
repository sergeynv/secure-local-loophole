// @ts-check
// The page's modules are type-checked: tsc runs with checkJs off, so a file is checked only if it says // @ts-check,
// and each one under ui/ must; then `tsc --noEmit -p jsconfig.json` (npm run check) over them, the tests, the tools
// and the API's types must pass. Adapted from smgw's web/test/typecheck.test.js, which only checked the headers.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { test } from "node:test";
import { WEB } from "./fixtures.js";

/** @param {string} dir @returns {string[]} */
function scripts(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? scripts(join(dir, e.name)) : e.name.endsWith(".js") ? [join(dir, e.name)] : []);
}

test("every page module and test says // @ts-check", () => {
  const all = [...scripts(join(WEB, "ui")), ...scripts(join(WEB, "test"))];
  assert.ok(all.length > 30, "the page's modules and the tests");
  const unchecked = all.filter((f) => !readFileSync(f, "utf8").startsWith("// @ts-check\n")).map((f) => relative(WEB, f));
  assert.deepEqual(unchecked, []);
});

const TSC = join(WEB, "node_modules", "typescript", "bin", "tsc");

test("tsc --noEmit -p jsconfig.json passes", { skip: existsSync(TSC) ? false : "typescript isn't installed: run npm ci --ignore-scripts in web/" }, () => {
  try {
    execFileSync(process.execPath, [TSC, "--noEmit", "-p", "jsconfig.json"], { cwd: WEB, encoding: "utf8", stdio: "pipe" });
  } catch (e) {
    const x = /** @type {any} */ (e);
    assert.fail("tsc found problems:\n" + (x.stdout || "") + (x.stderr || ""));
  }
});
