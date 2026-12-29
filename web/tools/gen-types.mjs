// @ts-check
// api/v1/types.d.ts from api/v1/schema.json (docs/DESIGN.md 8): a TypeScript declaration per definition, for the
// modules' JSDoc types. Zero dependencies. `node tools/gen-types.mjs --write` writes it; without --write it prints it,
// and the contract test checks the file is current. Copied from smgw's web/tools/gen-types.mjs.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const api = join(here, "..", "api", "v1");

/** @param {Record<string, any>} s @param {string} indent @returns {string} */
function type(s, indent) {
  if (s.$ref) return s.$ref.slice("#/$defs/".length);
  if ("const" in s) return JSON.stringify(s.const);
  if (s.enum) return s.enum.map((/** @type {any} */ e) => JSON.stringify(e)).join(" | ");
  if (s.oneOf) return s.oneOf.map((/** @type {any} */ b) => type(b, indent)).join(" | ");
  const types = Array.isArray(s.type) ? s.type : s.type ? [s.type] : [];
  if (!types.length) return s.properties ? object(s, indent) : "unknown";
  return types.map((/** @type {string} */ t) => {
    switch (t) {
      case "integer": case "number": return "number";
      case "string": return "string";
      case "boolean": return "boolean";
      case "null": return "null";
      case "array": return s.items && Object.keys(s.items).length ? `Array<${type(s.items, indent)}>` : "unknown[]";
      case "object": return object(s, indent);
      default: return "unknown";
    }
  }).join(" | ");
}

/** @param {Record<string, any>} s @param {string} indent */
function object(s, indent) {
  const props = Object.entries(s.properties || {});
  const extra = s.additionalProperties && typeof s.additionalProperties === "object" ? type(s.additionalProperties, indent) : null;
  if (!props.length) return extra ? `Record<string, ${extra}>` : "Record<string, never>";
  const req = new Set(s.required || []);
  const inner = indent + "  ";
  return "{\n" + props.map(([k, v]) => `${inner}${/^[a-z_][a-z0-9_]*$/i.test(k) ? k : JSON.stringify(k)}${req.has(k) ? "" : "?"}: ${type(v, inner)};`).join("\n") + `\n${indent}}`;
}

export function generate() {
  const schema = JSON.parse(readFileSync(join(api, "schema.json"), "utf8"));
  const lines = [
    "// Generated from schema.json by web/tools/gen-types.mjs: don't edit; run npm run types in web/.",
    "// The admin API's bodies, v1 (docs/DESIGN.md 8), for the page's JSDoc types.",
    "",
  ];
  for (const [name, def] of Object.entries(schema.$defs).sort(([a], [b]) => (a < b ? -1 : 1))) {
    lines.push(`export type ${name} = ${type(def, "")};`, "");
  }
  return lines.join("\n");
}

if (process.argv.includes("--write")) writeFileSync(join(api, "types.d.ts"), generate());
else if (process.argv[1] === fileURLToPath(import.meta.url)) process.stdout.write(generate());
