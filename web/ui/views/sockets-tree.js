// @ts-check
// The sockets pop-up's tree (docs/DESIGN.md 5, 8): every listening socket once, by where it's bound, as a tree
// (WAI-ARIA's tree pattern), three levels deep: a group (any address, or an interface with its facts inline; the idle
// interfaces last, in one dim node), an address or a family in it, the sockets there. Folds stay as they were across
// scans, by each node's key; a click on its line or the arrow keys unfold it. On a loopback TCP line, what the page
// offers: Expose, the service that forwards there already, or why not. Adapted from smgw's
// web/ui/views/sockets-tree.js: drawn in the pop-up from /api/v1/sockets, not on the page from the state.

import { $, chevron, el, labelNode, mark, MARKS } from "../lib/dom.js";
import { countText, countWords, plural } from "../lib/format.js";
import { bsdLabel, interfaceLabel } from "../model/iface.js";
import { exposeOffer } from "../model/expose.js";
import {
  binding, FAMILY, GROUP, idleFacts, ifaceFacts, ifaceLabel, ifaceTitle, reachSentence, reachText, socketKeys, socketLabel, socketWhat,
  treeOrder,
} from "../model/sockets-tree.js";
import { control } from "./ask.js";
import { openExpose } from "./expose-dialog.js";
import { showService } from "./sockets-dialog.js";

/** @typedef {import("../lib/store.js").Page} Page */
/** @typedef {import("../lib/store.js").TreeNode} TreeNode */

/** The tree's keys (WAI-ARIA's tree pattern): Up and Down move between the nodes shown, Home and End to the first and
 * the last; Right opens a node, or moves into it when open; Left closes it, or moves to its parent; Enter and Space
 * toggle it. A button on a line keeps its own keys. @param {Page} page */
export function mountTree(page) {
  const t = page.store.sockets.tree, open = page.store.sockets.openKeys;
  $("sockets-tree").addEventListener("keydown", (/** @type {KeyboardEvent} */ e) => {
    const n = t.byItem.get(/** @type {Element} */ (e.target));
    if (!n || e.altKey || e.ctrlKey || e.metaKey) return;
    const seen = t.nodes.filter((x) => shown(page, x)), i = seen.indexOf(n);
    /** @type {TreeNode | null | undefined} */
    let to = null;
    switch (e.key) {
      case "ArrowDown": to = seen[i + 1]; break;
      case "ArrowUp": to = seen[i - 1]; break;
      case "Home": to = seen[0]; break;
      case "End": to = seen[seen.length - 1]; break;
      case "ArrowRight":
        if (n.group && !open.has(n.key)) setOpen(page, n, true);
        else if (n.group) to = t.nodes[t.nodes.indexOf(n) + 1];
        break;
      case "ArrowLeft":
        if (n.group && open.has(n.key)) setOpen(page, n, false); else to = n.parent;
        break;
      case "Enter": case " ":
        if (n.group) setOpen(page, n, !open.has(n.key));
        break;
      default: return;
    }
    if (e.preventDefault) e.preventDefault();
    if (to) focusNode(page, to);
  });
  $("sockets-tree").addEventListener("focusin", (/** @type {FocusEvent} */ e) => {
    const n = t.byItem.get(/** @type {Element} */ (e.target));
    if (n) makeCurrent(page, n);
  });
}

/** The interfaces the scan knows besides the state's: loopback, the ones the watcher doesn't list. @param {Page} page */
const scanned = (page) => ((page.store.sockets.data && page.store.sockets.data.groups) || []).map((/** @type {any} */ g) => g.interface).filter(Boolean);

/** What a socket's line offers, drawn: a note, Expose, or the button that shows the service there, kept by its line
 * so the next scan and the dialog's close find it again. @param {Page} page @param {any} p */
export function exposeAction(page, p) {
  const x = exposeOffer(p, page.store.state);
  if (!x) return null;
  if (x.kind === "none") return el("span", { class: "dim expose-note", title: x.title, tabindex: "0" }, x.note);
  const key = x.key;
  const b = el("button", { type: "button", class: "expose", title: x.title }, x.text);
  b.addEventListener("click", (/** @type {Event} */ e) => {
    if (e && e.stopPropagation) e.stopPropagation();
    if (x.kind === "add") openExpose(page, p, { key, el: b });
    else showService(page, /** @type {string} */ (x.service));
  });
  return control(page, key, b, x.disabled);
}

// An interface's facts on its line: its label (the badge, the title, the BSD name and the port's; whole in its tooltip
// when it's too long for its column), the address with its prefix length (the subnet in its tooltip), the count, and
// the wildcards that reach it.
/** @param {any} g */
function ifaceCells(g) {
  const l = interfaceLabel(g.interface), f = ifaceFacts(g);
  return [
    el("span", { class: "iface", title: l.text.length > 40 ? l.text : null }, labelNode(l)),
    el("span", { class: "addr", title: f.addressTitle || null }, f.address),
    el("span", { class: "n" }, countText(g.count, g.own)),
    el("span", { class: "reach", title: reachSentence(g.reach, l.text) || null }, reachText(g.reach)),
  ];
}

// An address in a group, or a family of `*`: its name bold, then the address and a dim note; its count.
/** @param {any} g @param {any} sub */
function subCells(g, sub) {
  const i = g.interface || {}, family = FAMILY[sub.kind];
  const main = family
    ? [el("span", { class: "label" }, family[0] + (g.kind === "interface" ? " (pinned here)" : "")),
      el("span", { class: "addr" }, sub.address), el("span", { class: "desc" }, family[1])]
    : [el("span", { class: "label value", title: sub.address }, sub.address),
      el("span", { class: "desc" }, sub.address === i.address ? "its address" : /^fe80:/i.test(sub.address) ? "link-local" : "")];
  return [el("span", { class: "main" }, ...main), el("span", { class: "n" }, countText(sub.count, sub.own)), el("span", { class: "reach" })];
}

// A socket's line: port, proto, the binding's marker, process and pid, SLL's badge and what it serves (or what it
// forwards there), ×count, and on loopback what the page offers, right-aligned.
/** @param {Page} page @param {any} p */
function socketCells(page, p) {
  const b = binding(p, (bsd) => bsdLabel(bsd, page.store.state, scanned(page)).text);
  const what = p.own ? [el("span", { class: "own-badge" }, "SLL"), p.service || ""]
    : p.upstream_of ? ["SLL forwards " + p.upstream_of + " here"] : [];
  const whatText = socketWhat(p);
  return [
    el("span", { class: "port" }, String(p.port)),
    el("span", { class: "proto" }, p.proto + p.family),
    el("span", { class: "bind bind-" + p.binding, title: b.title }, b.mark ? mark(b.mark, MARKS[b.mark]) : null, b.text),
    el("span", { class: "proc", title: p.process + ", pid " + p.pid }, el("span", { class: "pname" }, p.process), " ",
      el("span", { class: "pid" }, String(p.pid))),
    el("span", { class: "what" + (p.own ? "" : " dim"), title: whatText || null }, ...what),
    el("span", { class: "times" }, p.count > 1 ? "×" + p.count : ""),
    el("span", { class: "act" }, exposeAction(page, p)),
  ];
}

// One node: an <li role="treeitem"> holding its line and, when it has children, a <ul role="group"> of them, hidden
// while it's folded. A click anywhere on the line toggles it, but not one that ends a text selection (copying an
// address).
/** @param {Page} page @param {any} container @param {TreeNode | null} parent @param {string} key @param {boolean} hasKids
 * @param {{label: string, cls: string, title?: string | null, caret?: boolean, cells: any[]}} o @returns {TreeNode} */
function treeNode(page, container, parent, key, hasKids, o) {
  const t = page.store.sockets.tree, openKeys = page.store.sockets.openKeys;
  const level = parent ? parent.level + 1 : 1, open = hasKids && openKeys.has(key);
  const li = el("li", { role: "treeitem", "data-row": key, "aria-level": String(level), "aria-label": o.label,
    "aria-expanded": hasKids ? String(open) : null, tabindex: "-1" });
  const line = el("div", { class: "tl " + o.cls + (hasKids ? " can" : ""), title: o.title || null },
    o.caret === false ? null : el("span", { class: "caret" }, hasKids ? chevron() : null), ...o.cells);
  li.append(line);
  /** @type {TreeNode} */
  const n = { key, li, line, parent, level, group: null };
  if (hasKids) {
    n.group = el("ul", { role: "group" });
    n.group.hidden = !open;
    li.append(n.group);
  }
  container.append(li);
  t.nodes.push(n);
  t.byKey.set(key, n);
  t.byItem.set(li, n);
  line.addEventListener("click", (/** @type {MouseEvent} */ e) => {
    if (e && e.detail > 0 && window.getSelection && String(window.getSelection())) return;
    focusNode(page, n);
    if (n.group) setOpen(page, n, !openKeys.has(key));
  });
  return n;
}

/** @param {Page} page @param {TreeNode} n @param {boolean} open */
function setOpen(page, n, open) {
  if (open) page.store.sockets.openKeys.add(n.key); else page.store.sockets.openKeys.delete(n.key);
  n.li.setAttribute("aria-expanded", String(open));
  n.group.hidden = !open;
}

/** Shown: every node above it open. @param {Page} page @param {TreeNode} n */
function shown(page, n) {
  for (let p = n.parent; p; p = p.parent) if (!page.store.sockets.openKeys.has(p.key)) return false;
  return true;
}

/** @param {Page} page @param {TreeNode} n */
function makeCurrent(page, n) {
  const t = page.store.sockets.tree;
  const was = t.current === null ? undefined : t.byKey.get(t.current);
  if (was && was !== n) was.li.setAttribute("tabindex", "-1");
  n.li.setAttribute("tabindex", "0");
  t.current = n.key;
}

/** @param {Page} page @param {TreeNode} n @param {boolean} [quiet] */
function focusNode(page, n, quiet) {
  makeCurrent(page, n);
  n.li.focus(quiet ? { preventScroll: true } : undefined);
}

// A group and what's under it: an interface (or a wildcard group) on the first level, its addresses (or families) on
// the second, their sockets on the third.
/** @param {Page} page @param {any} container @param {TreeNode | null} parent @param {any} g @param {boolean} idle */
function addGroup(page, container, parent, g, idle) {
  const subs = g.subgroups || [];
  let n;
  if (g.interface) {
    const i = g.interface;
    n = treeNode(page, container, parent, g.key, subs.length > 0, { cls: "top iface" + (i.trusted ? " trusted" : "") + (idle ? " idle" : ""),
      title: ifaceTitle(i), label: ifaceLabel(g), cells: ifaceCells(g) });
  } else {
    const [label, why] = GROUP[g.kind] || [g.kind, ""];
    const unread = g.unreadable ? ". For " + plural(g.unreadable, "socket", "sockets") + ", whether pinned couldn't be read" : "";
    n = treeNode(page, container, parent, g.key, subs.length > 0, { cls: "top group", title: why + unread,
      label: label + ", " + countWords(g.count, g.own),
      cells: [el("span", { class: "glabel" }, label), el("span", { class: "n" }, countText(g.count, g.own)), el("span", { class: "reach" })] });
  }
  for (const sub of subs) {
    const key = g.key + "|" + sub.key, family = FAMILY[sub.kind];
    const s = treeNode(page, n.group, n, key, sub.sockets.length > 0, { cls: "sub", title: family ? family[2] : null,
      label: (family ? family[0] + " " + sub.address : sub.address) + ", " + countWords(sub.count, sub.own), cells: subCells(g, sub) });
    const bare = !sub.sockets.some((/** @type {any} */ p) => p.expose), keys = socketKeys(key, sub.sockets);
    sub.sockets.forEach((/** @type {any} */ p, /** @type {number} */ j) => {
      treeNode(page, s.group, s, keys[j], false, { cls: "sock" + (bare ? " bare" : "") + (p.own ? " own" : ""), caret: false,
        label: socketLabel(p), cells: socketCells(page, p) });
    });
  }
}

/** The last scan as a tree: the groups in treeOrder's order; last, one dim "idle" node for the interfaces with nothing
 * bound. Focus, Tab's node and what's open stay as they were. @param {Page} page */
export function renderTree(page) {
  const data = page.store.sockets.data, t = page.store.sockets.tree;
  const tree = $("sockets-tree");
  const focused = /** @type {any} */ (document.activeElement);
  const active = focused && focused.getAttribute && tree.contains(focused) ? focused : null;
  const focusRow = active ? active.getAttribute("data-row") : null;
  const focusKey = active ? active.getAttribute("data-key") : null;
  t.nodes = [];
  t.byKey.clear();
  t.byItem.clear();
  tree.replaceChildren();

  const { order, idle, total, own } = treeOrder(data.groups || []);
  $("sockets-head").replaceChildren(el("span", { class: "caret" }), el("span", { class: "glabel" }, "Listening sockets"),
    el("span", { class: "n" }, countText(total, own)), el("span", { class: "reach" }));

  for (const g of order) addGroup(page, tree, null, g, false);
  if (idle.length) {
    // Each one by its badge and BSD name (its label and facts as the tooltip), so they fit on one line.
    /** @type {any[]} */
    const names = [];
    idle.forEach((g, j) => {
      if (j) names.push(" · ");
      names.push(el("span", { class: "idle-name", title: idleFacts(g) }, labelNode(interfaceLabel(g.interface), true)));
    });
    const n = treeNode(page, tree, null, "idle", true, { cls: "top idle",
      title: "Interfaces with nothing bound to their addresses: what's on any address may still reach those with one",
      label: "idle: " + plural(idle.length, "interface", "interfaces") + " with nothing bound: "
        + idle.map((g) => interfaceLabel(g.interface).text).join("; "),
      cells: [el("span", { class: "idle-list" }, el("span", { class: "idle-word" }, "idle"), ...names), el("span", { class: "n" }), el("span", { class: "reach" })] });
    for (const g of idle) addGroup(page, n.group, n, g, true);
  }

  // Tab lands where it did before the scan, if that's still shown; focus stays on the node or button it was on.
  if (t.nodes.length) {
    const current = t.current === null ? undefined : t.byKey.get(t.current);
    makeCurrent(page, current && shown(page, current) ? current : t.nodes[0]);
  }
  let back = focusRow ? t.byKey.get(focusRow) : null;
  while (back && !shown(page, back)) back = back.parent;
  if (back) focusNode(page, back, true);
  else if (focusKey && page.store.controls.has(focusKey)) page.store.controls.get(focusKey).focus();

  const notes = (data.problems || []).slice();
  if (!data.pinned_readable) notes.push("Whether another process's socket is pinned can't be read.");
  const note = $("sockets-note");
  note.textContent = notes.join(" ");
  note.hidden = !notes.length;
}
