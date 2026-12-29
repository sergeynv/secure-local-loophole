// @ts-check
// Services (docs/DESIGN.md 5, 8): each by its name (its id in the name's tooltip and the Rename dialog); its ports
// under "localhost → SLL", ":4280 → :4280", the "→" in one place on every row, the head's too: its port on this Mac
// right-aligned, a link to http://localhost:4280 in a new tab, the "→" centred in a column of its own, SLL's own port
// for it left-aligned, plain; both in the page's font, upright, their digits one width. Then simply on or off, with its
// WebSocket switch (WS); its state, a coloured dot and a word or two (live; no backend; waiting and why; off), the same
// for every address (model/service-state.js); the app listening on its port (Process: views/processes.js); renamed or
// removed here, by two square buttons with an icon each, a pencil and a bin, each named for a screen reader ("Rename
// Notes"); its listeners that are held or failed, with why, beneath it. Every row on one line: when the table doesn't
// fit its card, the command alone is cut short, with an ellipsis (ui.css). The home page's row last: ":8443" alone
// under SLL, nothing to its left and no arrow, its state (the daemon serves it itself, so never "no backend") and its
// listeners' issues, nothing to switch, rename or remove. Then Live at: a row for each address SLL is live at now, the
// address a link to the home page there, its interface, the rule that trusts it and that one's subnet, and the server
// certificate presented there with the CA that issued it, each a link to its pop-up. Add a service opens the sockets
// pop-up. Each change is one request, through ask(), and a fresh scan for Process once it went through. New in SLL,
// from the service parts of smgw's web/ui/views/options.js and listeners.js: no grid, flags or staging.

import { $, el, iconButton, labelNode, ruleLabel } from "../lib/dom.js";
import { shortSHA } from "../lib/format.js";
import { bsdLabel, kindLabel } from "../model/iface.js";
import { liveAddresses, passWordsOf } from "../model/networks.js";
import { serviceState, stateWords } from "../model/service-state.js";
import { ask, control } from "./ask.js";
import { certLink } from "./certificates.js";
import { nameProblem, openRename } from "./rename-dialog.js";
import { blankProcessCells, processCells, processHead, scanProcesses } from "./processes.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** A State cell: the state's dot, its colour (decorative: the word carries the meaning), then the word or two, never
 * apart (no space between them: ui.css sets them apart); why, in its tooltip, when there's more to say.
 * @param {import("../model/service-state.js").StateBadge} b */
export function stateCell(b) {
  return el("td", { class: "state " + b.cls, title: b.title }, el("span", { class: "dot", "aria-hidden": "true" }, "●"), b.word);
}

/** A service's ports, "localhost → SLL": its port on this Mac (null: none, the home page's row), right-aligned, a link
 * to it in a new tab; the arrow, when there's a left side; SLL's port for it, left-aligned, plain. Two ports, never
 * assumed equal. @param {number | null} local @param {number} sll */
export function portCells(local, sll) {
  return [
    el("td", { class: "port-l" }, local === null ? null : el("a", { href: "http://localhost:" + local, target: "_blank",
      rel: "noopener noreferrer", title: "Open localhost:" + local + ", the service on this Mac" }, ":" + local)),
    el("td", { class: "port-arrow" }, local === null ? null : el("span", { "aria-hidden": "true" }, "→")),
    el("td", { class: "port-r" }, ":" + sll),
  ];
}

/** The listeners of `which` that are held or failed, each with its interface and why. @param {Page} page
 * @param {(l: any) => boolean} which @returns {any | null} */
export function listenerIssues(page, which) {
  const s = page.store.state;
  const bad = s.listeners.filter((/** @type {any} */ l) => l.status !== "open" && which(l));
  if (!bad.length) return null;
  return el("ul", { class: "plain issues" }, ...bad.map((/** @type {any} */ l) =>
    el("li", { class: "issue issue-" + l.status },
      el("span", { class: "issue-what" }, (l.status === "held" ? "Held" : "Failed") + " at "),
      el("span", { class: "value" }, l.address + ":" + l.port), " ", labelNode(bsdLabel(l.interface, s)),
      l.reason ? ": " + l.reason : "")));
}

/** The Services table's columns: Service; localhost, →, SLL; On, WS, State; Process's three (pid, •, command); and the
 * buttons. */
const COLUMNS = 11;

/** @param {Page} page */
export function renderServices(page) {
  const s = page.store.state, ready = s.health.state === "ready", scan = page.store.processes;
  const t = $("services");
  t.replaceChildren(el("thead", {}, el("tr", {}, el("th", { class: "tight" }, "Service"),
    el("th", { class: "port-l", title: "The service on this Mac" }, "localhost"),
    el("th", { class: "port-arrow" }, el("span", { "aria-hidden": "true" }, "→")),
    el("th", { class: "port-r", title: "SLL's port for it, at every address on a trusted network" }, "SLL"),
    el("th", { class: "tight switch" }, "On"), el("th", { class: "tight switch", title: "WebSocket", "aria-label": "WebSocket" }, "WS"),
    el("th", {}, "State"), ...processHead(page), el("th", {}))));
  const body = el("tbody", {});
  if (!s.services.length) {
    body.append(el("tr", {}, el("td", { class: "dim note", colspan: String(COLUMNS) },
      "No service yet. Add a service lists the apps listening on this Mac: expose one on 127.0.0.1.")));
  }
  for (const v of s.services) {
    // Its port on this Mac and SLL's for it: one port in the state today, kept apart here all the same.
    body.append(el("tr", { "data-service": v.id },
      el("td", { class: "tight svc" }, el("span", { class: "svc-name", title: "id: " + v.id }, v.name)),
      ...portCells(v.port, v.port),
      el("td", { class: "tight switch" }, toggle(page, v, "enabled", "On", ready)),
      el("td", { class: "tight switch" }, toggle(page, v, "websocket", "WebSocket", ready)),
      stateCell(serviceState(v, scan)),
      ...processCells(page, v),
      el("td", { class: "actions" }, renameButton(page, v, ready), removeButton(page, v, ready))));
    const issues = listenerIssues(page, (l) => l.kind === "service" && l.service === v.id);
    if (issues) body.append(el("tr", { class: "issues-row" }, el("td", { colspan: String(COLUMNS) }, issues)));
  }
  // The home page: on whenever the Mac is on a trusted network, with no switch, so its row has none, and no buttons.
  body.append(el("tr", { "data-home": true },
    el("td", { class: "tight svc" }, el("span", { class: "svc-name" }, "Home page")),
    ...portCells(null, s.home.port),
    el("td", { class: "tight switch" }), el("td", { class: "tight switch" }),
    stateCell(stateWords(s.home.state)),
    ...blankProcessCells(),
    el("td", {})));
  const homeIssues = listenerIssues(page, (l) => l.kind === "home");
  if (homeIssues) body.append(el("tr", { class: "issues-row" }, el("td", { colspan: String(COLUMNS) }, homeIssues)));
  t.append(body);

  renderLiveAt(page);
  $("services-hint").hidden = s.rules.length > 0 || !ready;
  control(page, "add-service", $("add-service"), !ready);
}

/** Live at: a row for each address SLL is live at now (model/networks.js's liveAddresses). Address: the address, a link
 * to the home page there that opens in a new tab, "opens the home page at <address>:<port>" its tooltip. Interface: its
 * label, with the badge of what it is, or blank for an address no interface has now. Trusted: the label of the rule
 * that trusts it, or blank. Subnet: that rule's subnet, or blank. Server certificate · CA: the short fingerprint of the
 * server certificate its listeners present, a link to its pop-up, then the CA that issued it, a link to its own (its
 * number alone while its certificate isn't loaded); a line for each, should the state ever name several. With no such
 * address, a line that says so. @param {Page} page */
export function renderLiveAt(page) {
  const s = page.store.state, t = $("live-at"), rows = liveAddresses(s);
  t.replaceChildren();
  if (!rows.length) {
    t.append(el("tbody", {}, el("tr", {}, el("td", { class: "dim" },
      s.health.state === "ready" ? "Not live at any address now." : "Nothing to show until it's ready."))));
    return;
  }
  t.append(el("thead", {}, el("tr", {}, ...["Address", "Interface", "Trusted", "Subnet", "Server certificate · CA"].map((h) => el("th", {}, h)))),
    el("tbody", {}, ...rows.map((x) => {
      const home = "https://" + x.address + ":" + s.home.port + "/";
      return el("tr", { "data-address": x.address },
        el("td", {}, el("a", { href: home, class: "value", target: "_blank", rel: "noopener noreferrer",
          title: "opens the home page at " + x.address + ":" + s.home.port }, x.address)),
        el("td", {}, x.iface ? labelNode(kindLabel(x.iface)) : null),
        el("td", {}, x.iface && x.iface.trusted ? (x.iface.network ? ruleLabel(x.iface.network, passWordsOf(x.iface.network, s)) : "a rule") : null),
        el("td", {}, x.rule ? el("span", { class: "value" }, x.rule.subnet) : null),
        el("td", {}, ...x.cas.map((n) => certAndCA(page, x.address, n))));
    })));
}

/** The server certificate CA `n` presents at `address`, a link to its pop-up, " · ", then the CA, a link to its own.
 * @param {Page} page @param {string} address @param {number} n */
function certAndCA(page, address, n) {
  const c = page.store.state.cas.find((/** @type {any} */ x) => x.number === n), label = "CA " + n, where = "live|" + address;
  const server = c && c.server
    ? el("span", { class: "fp" }, certLink(page, c.server.certificate, shortSHA(c.server.sha256), where, label + "'s server certificate"))
    : el("span", { class: "dim" }, "no server certificate");
  const ca = c && c.certificate ? certLink(page, c.certificate, label, where, label, "Show " + label + "'s certificate") : el("span", {}, label);
  return el("div", { class: "cert-and-ca" }, server, " · ", ca);
}

/** A service's switch: on, or WebSocket. A refusal puts it back as it was. @param {Page} page @param {any} v
 * @param {"enabled" | "websocket"} field @param {string} label @param {boolean} ready */
function toggle(page, v, field, label, ready) {
  const box = el("input", { type: "checkbox", "aria-label": label + ": " + v.name });
  box.checked = !!v[field];
  control(page, "service-" + field + "|" + v.id, box, !ready);
  box.addEventListener("change", async () => {
    const on = box.checked;
    const r = await ask(page, {
      key: "service-" + field + "|" + v.id, control: box,
      waiting: field === "enabled" ? (on ? "Switching on " : "Switching off ") + v.name + "…" : (on ? "Allowing" : "Refusing") + " WebSockets on " + v.name + "…",
      call: () => page.api.changeService(v.id, field === "enabled" ? { enabled: on } : { websocket: on }),
      done: () => field === "enabled"
        ? v.name + (on ? " is on: it answers at every address on a trusted network." : " is off: its listeners close.")
        : v.name + (on ? " accepts WebSocket upgrades now, from its own pages only." : " refuses WebSocket upgrades now."),
    });
    if (!r || !r.ok) box.checked = !on;
    else scanProcesses(page);
  });
  return box;
}

/** Rename: a square button with a pencil, "Rename <name>" to a screen reader: the Rename dialog, for its name (its id
 * stays). @param {Page} page @param {any} v @param {boolean} ready */
function renameButton(page, v, ready) {
  const b = iconButton("rename", "Rename " + v.name, "Rename");
  const key = "service-rename|" + v.id;
  control(page, key, b, !ready);
  b.addEventListener("click", () => openRename(page, {
    key, title: "Rename " + v.name, label: "Name", value: v.name,
    hint: "Its id, " + v.id + ", stays. At most 64 characters.", problem: nameProblem,
    waiting: () => "Renaming " + v.name + "…", call: (name) => page.api.changeService(v.id, { name }),
    done: (x) => "Renamed to " + x.body.name + ".", after: () => scanProcesses(page),
  }));
  return b;
}

/** Remove: a square red button with a bin, "Remove <name>" to a screen reader. @param {Page} page @param {any} v
 * @param {boolean} ready */
function removeButton(page, v, ready) {
  const b = iconButton("remove", "Remove " + v.name, "Remove");
  control(page, "service-remove|" + v.id, b, !ready);
  b.addEventListener("click", async () => {
    if (!window.confirm("Remove " + v.name + "? Its listeners close at once. The app on 127.0.0.1:" + v.port + " keeps running.")) return;
    const r = await ask(page, { key: "service-remove|" + v.id, control: b, waiting: "Removing " + v.name + "…",
      call: () => page.api.removeService(v.id), done: () => v.name + " is removed: its listeners close." });
    if (r && r.ok) scanProcesses(page);
  });
  return b;
}
