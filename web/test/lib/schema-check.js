// @ts-check
// The schema check (docs/DESIGN.md 8): exactly the profile of JSON Schema 2020-12 that api/v1/schema.json may use,
// nothing more; a schema with any other keyword is refused when it's loaded. Its twin is the Swift test-only
// SchemaCheck (Tests/SLLSchemaCheck), and both run api/v1/profile-tests.json. Copied from smgw's
// web/test/lib/schema-check.js.

export const KEYWORDS = new Set([
  "$schema", "$id", "$defs", "$ref", "type", "properties", "required", "additionalProperties", "items", "minItems",
  "maxItems", "enum", "const", "oneOf", "minimum", "maximum", "minLength", "maxLength", "pattern", "format",
  "description", "title", "deprecated",
]);

const DATE_TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/;

/** @param {any} v */
function typeName(v) {
  if (v === null) return "null";
  if (typeof v === "boolean") return "boolean";
  if (typeof v === "number") return Number.isInteger(v) ? "integer" : "number";
  if (typeof v === "string") return "string";
  if (Array.isArray(v)) return "array";
  return "object";
}

/** @param {any} a @param {any} b */
function equal(a, b) { return JSON.stringify(a) === JSON.stringify(b); }

/** @param {Record<string, any>} s @param {string} at */
function metaCheck(s, at) {
  for (const [k, v] of Object.entries(s)) {
    if (!KEYWORDS.has(k)) throw new Error(`${at}: ${k} isn't in the profile`);
    if (k === "properties" || k === "$defs") for (const [n, sub] of Object.entries(v)) metaCheck(sub, `${at}/${k}/${n}`);
    if ((k === "items" || k === "additionalProperties") && typeof v === "object") metaCheck(v, `${at}/${k}`);
    if (k === "oneOf") v.forEach((/** @type {any} */ sub, /** @type {number} */ i) => metaCheck(sub, `${at}/oneOf/${i}`));
    if (k === "$ref" && !String(v).startsWith("#/$defs/")) throw new Error(`${at}: local refs only`);
    if (k === "format" && v !== "date-time") throw new Error(`${at}: format date-time only`);
  }
}

export class SchemaCheck {
  /** @param {Record<string, any>} schema */
  constructor(schema) {
    this.root = schema;
    metaCheck(schema, "#");
  }

  /** @param {Record<string, any>} s @returns {Record<string, any>} */
  resolve(s) {
    if (!s.$ref) return s;
    return this.resolve((this.root.$defs || {})[s.$ref.slice("#/$defs/".length)] || {});
  }

  /** Problems with `value` against `#/$defs/<definition>` (the root if none), as `<pointer>: <why>`.
   * @param {any} value @param {string} [definition] @returns {string[]} */
  check(value, definition) {
    const defs = this.root.$defs || {};
    if (definition && !defs[definition]) return [`no definition ${definition}`];
    const out = /** @type {string[]} */ ([]);
    this.validate(value, definition ? defs[definition] : this.root, "", out);
    return out;
  }

  /** @param {any} v @param {Record<string, any>} raw @param {string} at @param {string[]} out */
  validate(v, raw, at, out) {
    const s = this.resolve(raw);
    const here = at || "/";
    if (s.type !== undefined) {
      const allowed = Array.isArray(s.type) ? s.type : [s.type];
      const actual = typeName(v);
      if (!allowed.includes(actual) && !(actual === "integer" && allowed.includes("number"))) {
        out.push(`${here}: is ${actual}, not ${allowed.join(" or ")}`);
        return;
      }
    }
    if ("const" in s && !equal(v, s.const)) out.push(`${here}: isn't ${JSON.stringify(s.const)}`);
    if (s.enum && !s.enum.some((/** @type {any} */ e) => equal(v, e))) out.push(`${here}: ${JSON.stringify(v)} isn't one of the enum`);
    if (s.oneOf) {
      let ok = 0;
      for (const b of s.oneOf) { const sub = /** @type {string[]} */ ([]); this.validate(v, b, at, sub); if (!sub.length) ok++; }
      if (ok !== 1) out.push(`${here}: matches ${ok} of oneOf's ${s.oneOf.length}`);
    }
    if (typeof v === "number") {
      if (s.minimum !== undefined && v < s.minimum) out.push(`${here}: below ${s.minimum}`);
      if (s.maximum !== undefined && v > s.maximum) out.push(`${here}: above ${s.maximum}`);
    }
    if (typeof v === "string") {
      const n = [...v].length;
      if (s.minLength !== undefined && n < s.minLength) out.push(`${here}: shorter than ${s.minLength}`);
      if (s.maxLength !== undefined && n > s.maxLength) out.push(`${here}: longer than ${s.maxLength}`);
      if (s.pattern !== undefined && !new RegExp(s.pattern, "u").test(v)) out.push(`${here}: doesn't match ${s.pattern}`);
      if (s.format === "date-time" && !DATE_TIME.test(v)) out.push(`${here}: isn't an RFC 3339 date-time`);
    }
    if (Array.isArray(v)) {
      if (s.minItems !== undefined && v.length < s.minItems) out.push(`${here}: fewer than ${s.minItems} items`);
      if (s.maxItems !== undefined && v.length > s.maxItems) out.push(`${here}: more than ${s.maxItems} items`);
      if (s.items) v.forEach((x, i) => this.validate(x, s.items, `${at}/${i}`, out));
    }
    if (typeName(v) === "object") {
      const props = s.properties || {};
      for (const r of s.required || []) if (!(r in v)) out.push(`${here}: ${r} is required`);
      for (const [k, x] of Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) {
        if (props[k]) this.validate(x, props[k], `${at}/${k}`, out);
        else if (s.additionalProperties && typeof s.additionalProperties === "object") this.validate(x, s.additionalProperties, `${at}/${k}`, out);
        else if (s.additionalProperties === false) out.push(`${here}: ${k} isn't in the schema`);
      }
    }
  }

  /** Every property path the value touches, as `Definition.a.b`, `[]` for array items: for the coverage check.
   * @param {any} v @param {string} definition @returns {Set<string>} */
  seen(v, definition) {
    const out = new Set();
    /** @param {any} x @param {Record<string, any>} raw @param {string} prefix */
    const walk = (x, raw, prefix) => {
      // A definition reached by $ref counts under its own name too: it's covered wherever it's used.
      if (raw.$ref && !prefix.startsWith(raw.$ref.slice("#/$defs/".length) + ".")) walk(x, this.resolve(raw), raw.$ref.slice("#/$defs/".length));
      const s = this.resolve(raw);
      if (s.oneOf) for (const b of s.oneOf) { const sub = /** @type {string[]} */ ([]); this.validate(x, b, "", sub); if (!sub.length) walk(x, b, prefix); }
      if (Array.isArray(x) && s.items) for (const i of x) walk(i, s.items, prefix + "[]");
      if (x && typeof x === "object" && !Array.isArray(x)) {
        for (const [k, y] of Object.entries(x)) {
          if (!(s.properties || {})[k]) continue;
          out.add(prefix + "." + k);
          walk(y, s.properties[k], prefix + "." + k);
        }
      }
    };
    walk(v, (this.root.$defs || {})[definition] || {}, definition);
    return out;
  }

  /** Every property path the schema defines, as `Definition.a.b`. @returns {string[]} */
  propertyPaths() {
    const out = /** @type {string[]} */ ([]);
    /** @param {Record<string, any>} raw @param {string} prefix @param {Set<string>} seen */
    const walk = (raw, prefix, seen) => {
      if (raw.$ref) {
        const name = raw.$ref.slice("#/$defs/".length);
        if (seen.has(name)) return;
        walk(this.root.$defs[name], prefix, new Set([...seen, name]));
        return;
      }
      for (const [k, sub] of Object.entries(raw.properties || {}).sort(([a], [b]) => (a < b ? -1 : 1))) {
        out.push(prefix + "." + k);
        walk(sub, prefix + "." + k, seen);
      }
      if (raw.items) walk(raw.items, prefix + "[]", seen);
      for (const b of raw.oneOf || []) walk(b, prefix, seen);
    };
    for (const [name, def] of Object.entries(this.root.$defs || {}).sort(([a], [b]) => (a < b ? -1 : 1))) walk(def, name, new Set([name]));
    return [...new Set(out)];
  }
}
