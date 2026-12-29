// @ts-check
// The page's DOM helpers (docs/DESIGN.md 8): el and $, the glyphs drawn as SVG, an interface's label and a rule's.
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

// The trusted badge: a green seal with its check cut out (ui.css colours it for light and dark), drawn here rather
// than an emoji so it looks the same whatever the fonts. No <title>: ruleLabel's badge holds the tooltip.
const SEAL = "M14.41 3.02A2.65 2.65 0 0 1 18.58 5.42A2.65 2.65 0 0 1 20.98 9.59A2.65 2.65 0 0 1 20.98 14.41" +
  "A2.65 2.65 0 0 1 18.58 18.58A2.65 2.65 0 0 1 14.41 20.98A2.65 2.65 0 0 1 9.59 20.98A2.65 2.65 0 0 1 5.42 18.58" +
  "A2.65 2.65 0 0 1 3.02 14.41A2.65 2.65 0 0 1 3.02 9.59A2.65 2.65 0 0 1 5.42 5.42A2.65 2.65 0 0 1 9.59 3.02" +
  "A2.65 2.65 0 0 1 14.41 3.02Z";

/** @param {string} [name] what a screen reader says for it */
export function trustedBadge(name = "trusted") {
  return svg("svg", { class: "trusted-badge", viewBox: "0 0 24 24", role: "img", "aria-label": name },
    svg("path", { class: "seal", d: SEAL }), svg("path", { class: "check", d: "M7.7 12.3l2.9 2.9 5.7-6" }));
}

/** The trusted badge's dim counterpart: the seal's outline, no check, where the seal would be but isn't earned (a rule
 * no interface passes now). @param {string} name what a screen reader says for it */
export function idleSeal(name) {
  return svg("svg", { class: "idle-seal", viewBox: "0 0 24 24", role: "img", "aria-label": name }, svg("path", { class: "seal", d: SEAL }));
}

/** A rule's label: the trusted seal while an interface passes the rule now, else the seal's dim outline, then the
 * rule's id, bold. The badge's tooltip and accessible name say which (model/networks.js's passWords). The rules table's
 * Rule, and after a trusted interface's label wherever the page names the rule it's on: one element, drawn here.
 * @param {string} id @param {{name: string, tip: string, passes: boolean}} w @returns {any} */
export function ruleLabel(id, w) {
  return el("span", { class: "rule-label" },
    el("span", { class: "rule-badge" + (w.passes ? "" : " idle"), title: w.tip }, w.passes ? trustedBadge(w.name) : idleSeal(w.name)),
    el("span", { class: "rule-name" }, id));
}

/** An interface's label, drawn (model/iface.js has the parts): the badge, an emoji for what the interface is, never
 * the seal, with what it means as its tooltip and its accessible name; the title; in parentheses, each BSD name and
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

/** A circular arrow, for a control that asks again (the Process column's Scan again): its button holds the name. */
export function againArrow() {
  return svg("svg", { class: "again-arrow", viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: AGAIN }));
}

// The icons of Rename and Remove, drawn on the same 24-unit grid as the arrow above, in currentColor, round caps and
// joins (ui.css strokes them to the arrow's weight): a pencil writing on a line, and a bin with its lid and two slats.
export const ICONS = {
  rename: "M3.5 20.5h17M5 19l.9-3.6L15.8 5.5a1.77 1.77 0 0 1 2.5 0l.2.2a1.77 1.77 0 0 1 0 2.5L8.6 18.1Z",
  remove: "M4 6.5h16M9.5 6.5V4.5h5v2M6.5 6.5l.9 12.6a1.5 1.5 0 0 0 1.5 1.4h6.2a1.5 1.5 0 0 0 1.5-1.4l.9-12.6M10.25 10.5v6M13.75 10.5v6",
};

/** A square button with an icon and no visible text (the Rename and Remove of the Services, the rules and the
 * devices): the icon drawn, hidden from a screen reader; `name` what one says for the button, "Rename Notes"; `tip` its
 * tooltip, a word (a device's Remove says more: it doesn't ask).
 * @param {keyof typeof ICONS} kind @param {string} name @param {string} tip @returns {any} */
export function iconButton(kind, name, tip) {
  return el("button", { type: "button", class: "icon " + kind, title: tip, "aria-label": name },
    svg("svg", { class: "button-icon", viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: ICONS[kind] })));
}
