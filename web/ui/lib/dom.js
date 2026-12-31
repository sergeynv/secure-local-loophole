// @ts-check
// The page's DOM helpers (docs/DESIGN.md 8): el and $, the icons drawn as SVG, an interface's label, and the
// parts the cards are built of: a head with its badge, a row's name, a labelled value, a pill, a chip, a switch.
// Copied from smgw's web/ui/lib/dom.js. Everything shown is set with textContent or as text nodes, never as markup:
// names come from devices, the config, the certificates and the sockets. Nothing sets a style attribute: the CSP allows
// none.

/** An element: `class`, listeners as `on<event>`, `true` for a bare attribute, children (strings become text).
 * @param {string} tag @param {Record<string, any> | null} [attrs] @param {...any} children @returns {any} */
export function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v !== null && v !== undefined) e.setAttribute(k, v);
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

/** The page's element with this id. @param {string} id @returns {any} */
export const $ = (id) => document.getElementById(id);

export const SVG_NS = "http://www.w3.org/2000/svg";

/** @param {string} tag @param {Record<string, string>} attrs @param {...Node} children @returns {any} */
export function svg(tag, attrs, ...children) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  e.append(...children);
  return e;
}

/** An interface's label, drawn (model/iface.js has the parts): the badge, an emoji for what the interface is, with
 * what it means as its tooltip and its accessible name; the title; in parentheses, each BSD name and
 * name, or why there's none. ui.css draws the emoji from `data-badge`, so the label's text is its plain text, `l.text`,
 * to the character. `compact`: the badge and the BSD name alone, for a list of many (the idle line), whose place gives
 * it its tooltip. Every place that names an interface draws it with this.
 * @param {import("../model/iface.js").Label} l @param {boolean} [compact] @returns {any} */
export function labelNode(l, compact) {
  const badge = el("span", { class: "iface-badge", role: "img", "aria-label": l.badgeName, title: l.badgeTip, "data-badge": l.badge });
  if (compact) return el("span", { class: "iface-label compact" }, badge, el("span", { class: "iface-bsd" }, l.places[0].bsd || ""));
  /** @type {any[]} */
  const inside = [];
  l.places.forEach((p, j) => {
    if (j) inside.push(", ");
    inside.push(p.bsd ? el("span", { class: "iface-bsd" }, p.bsd) : el("span", { class: "iface-none" }, p.none || ""));
    if (p.name) inside.push(" · ", el("span", { class: "iface-name" }, p.name));
  });
  return el("span", { class: "iface-label", title: l.tip || null }, badge, el("span", { class: "iface-title" }, l.title), " (", ...inside, ")");
}

// The markers of a socket's binding, outlined in the binding's colour (ui.css): every address (*), pinned to one
// interface. And the caret, turned by ui.css when its node is open; the arrow of Scan again.
export const MARKS = {
  star: "M12 4.5v15M5.5 8.25l13 7.5M5.5 15.75l13-7.5",
  pin: "M9 3.5h6M10 3.5v6l-3 3.5h10l-3-3.5v-6M12 13v7.5",
};
const CHEVRON = "M9 6l6 6-6 6";
const AGAIN = "M19.5 12a7.5 7.5 0 1 1-2.2-5.3L19.5 9M19.5 4.5V9H15";

/** @param {string} cls @param {string} d */
export function mark(cls, d) {
  return svg("svg", { class: "mark " + cls, viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d }));
}

export function chevron() {
  return svg("svg", { class: "chevron", viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: CHEVRON }));
}

/** A circular arrow, for a control that asks again (the Program column's Scan again): its button holds the name. */
export function againArrow() {
  return svg("svg", { class: "again-arrow", viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: AGAIN }));
}

// The pencil of a device's Rename, drawn on the same 24-unit grid as the arrow above, in currentColor, round caps and
// joins (ui.css strokes it to the arrow's weight).
export const ICONS = {
  rename: "M3.5 20.5h17M5 19l.9-3.6L15.8 5.5a1.77 1.77 0 0 1 2.5 0l.2.2a1.77 1.77 0 0 1 0 2.5L8.6 18.1Z",
};

/** A square button with an icon and no visible text (a device's Rename): the icon drawn, hidden from a screen reader;
 * `name` what one says for the button, "Rename My iPad"; `tip` its tooltip, a word.
 * @param {keyof typeof ICONS} kind @param {string} name @param {string} tip @returns {any} */
export function iconButton(kind, name, tip) {
  return el("button", { type: "button", class: "icon " + kind, title: tip, "aria-label": name },
    svg("svg", { class: "button-icon", viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: ICONS[kind] })));
}

// The cards' line icons, on a 16-unit grid, in currentColor: what an interface or a device is, a certificate, and the
// marks in a card's badge. Decorative: the words beside each say the same.
const SHIELD = "M8 1.5L13.5 3.5V7.5Q13.5 12 8 14.5Q2.5 12 2.5 7.5V3.5Z";
export const GLYPHS = {
  wifi: "M1.5 6Q8 .5 14.5 6M4 9Q8 5.5 12 9M8 12.4V12.5",
  ethernet: "M5 1.5V5M11 1.5V5M3 5H13V8Q13 11 8 11Q3 11 3 8ZM8 11V14.5",
  other: "M2 5.5H14M2 10.5H14M5 3L2 5.5L5 8M11 8L14 10.5L11 13",
  shield: SHIELD + "M5.6 7.9L7.4 9.7L10.6 6.3",
  "shield-x": SHIELD + "M6.1 5.9L9.9 9.7M9.9 5.9L6.1 9.7",
  key: "M8.2 11A3.2 3.2 0 1 1 1.8 11A3.2 3.2 0 1 1 8.2 11M7.3 8.7L13.5 2.5M11 5L13 7",
  seal: "M12.5 6A4.5 4.5 0 1 1 3.5 6A4.5 4.5 0 1 1 12.5 6M5 9.5L4 14.5L8 12.4L12 14.5L11 9.5M6.2 6L7.5 7.3L9.9 4.8",
  certificate: "M3 1.5H9.5L13 5V14.5H3ZM9.5 1.5V5H13M5.5 8.5H10.5M5.5 11.5H10.5",
  iPad: "M4 1.5H12A1.5 1.5 0 0 1 13.5 3V13A1.5 1.5 0 0 1 12 14.5H4A1.5 1.5 0 0 1 2.5 13V3A1.5 1.5 0 0 1 4 1.5M7 12.3H9",
  iPhone: "M6 1.5H10A1.5 1.5 0 0 1 11.5 3V13A1.5 1.5 0 0 1 10 14.5H6A1.5 1.5 0 0 1 4.5 13V3A1.5 1.5 0 0 1 6 1.5M7.3 12.3H8.7",
  warning: "M8 2L14.5 13.5H1.5ZM8 6.5V9.5M8 11.6V11.7",
};

/** One of them. @param {string} name one of GLYPHS, else `other` @param {string} [cls] */
export function glyph(name, cls = "glyph") {
  const d = /** @type {Record<string, string>} */ (GLYPHS)[name] || GLYPHS.other;
  return svg("svg", { class: cls, viewBox: "0 0 16 16", "aria-hidden": "true" }, svg("path", { d }));
}

/** A state as a pill: a dot (a triangle for a warning), then its words. `tone` is its colour:
 * ok, wait, bad, idle. @param {"ok" | "wait" | "bad" | "idle"} tone @param {string} words @param {string | null} [title] */
export function pill(tone, words, title = null) {
  return el("span", { class: "pill pill-" + tone, title },
    tone === "wait" || tone === "bad" ? glyph("warning", "pill-mark") : el("span", { class: "pill-dot", "aria-hidden": "true" }), words);
}

/** A chip: what something is, by its icon; its address before it, when it has one; its name; its colour how it is
 * (model/status.js), which its tooltip and a screen reader get in words. @param {import("../model/status.js").Chip} c */
export function chip(c) {
  return el("span", { class: "chip chip-" + c.tone, "data-chip": c.key, title: (c.name ? c.name + ": " : "") + c.says },
    c.lead ? el("span", { class: "chip-lead num-text" }, c.lead) : null, c.icon ? glyph(c.icon) : null,
    el("span", { class: "chip-name" }, c.name), el("span", { class: "sr-only" }, ", " + c.says));
}

/** The chip for a subnet or an address nothing has now. @param {string} why */
export const notInUse = (why) => el("span", { class: "chip chip-idle", title: why }, el("span", { class: "chip-name" }, "Not in use"));

/** What a certificate covers, and what's on each now: a small table of two headed columns. @param {string} what
 * @param {[string, any][]} rows a subnet or an address, and its chip or chips */
export function whereTable(what, rows) {
  return el("table", { class: "where" }, el("thead", {}, el("tr", {}, el("th", { scope: "col" }, what), el("th", { scope: "col" }, "Currently on"))),
    el("tbody", {}, ...rows.map(([value, on]) => el("tr", {}, el("td", { class: "num-text" }, value), el("td", {}, ...[on].flat())))));
}

/** A switch: a checkbox drawn as one, named for a screen reader. @param {string} name @param {boolean} on */
export function switchBox(name, on) {
  const box = el("input", { type: "checkbox", role: "switch", class: "sw", "aria-label": name });
  box.checked = on;
  return box;
}

/** A labelled value in a card's row: its label, small, above it. No value: a dash, so the columns stay in step.
 * @param {string} label @param {any} value a string, a node, or several nodes @param {string} [cls] */
export function field(label, value, cls = "") {
  const given = Array.isArray(value) ? value : [value], empty = given.every((v) => v === null || v === undefined || v === "");
  return el("div", { class: "field" + (cls ? " " + cls : "") }, el("div", { class: "field-label" }, label),
    el("div", { class: "field-value" }, ...(empty ? [el("span", { class: "dim" }, "–")] : given)));
}

/** A card's head: its badge (a white mark on green, or on grey when idle), its title with a line beneath it, and what
 * stands at its right end. @param {{mark: string, idle?: boolean, title: any, line?: any[], titleTip?: string | null}} o
 * @param {...any} right */
export function cardHead({ mark: name, idle = false, title, line = [], titleTip = null }, ...right) {
  return el("div", { class: "card-head" },
    el("div", { class: "card-lead" }, el("span", { class: "badge" + (idle ? " idle" : ""), "aria-hidden": "true" }, glyph(name)),
      el("div", { class: "card-words" }, el("h3", { class: "card-title", title: titleTip }, title),
        line.length ? el("div", { class: "card-line" }, ...line) : null)),
    ...right);
}

/** The name that heads a card's row: its icon, then the name, bold. @param {string} icon @param {string} name
 * @param {string | null} [title] @param {...any} more */
export function rowName(icon, name, title = null, ...more) {
  return el("div", { class: "row-name" }, glyph(icon), el("span", { class: "row-title", title }, name), ...more);
}
