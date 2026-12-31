// @ts-check
// Services (docs/DESIGN.md 5, 8): each on or off by its switch, first; its name; its ports under "localhost → SLL",
// ":4280 → :4280", the "→" in one place on every row, the head's too: its port on this Mac right-aligned, a link to
// http://localhost:4280 in a new tab, SLL's own port for it left-aligned, plain; its state, a pill with a few words, the
// same for every address (model/service-state.js); the app listening on its port (Program: views/processes.js); and
// Edit, which holds the rest: its name, WebSockets, the whole command and pid, Remove (views/service-dialog.js). Its
// listeners that are held or failed, with why, beneath it. The home page's row last: ":8443" alone under SLL, its state
// (the daemon serves it itself, so its app is never missing), nothing to switch or edit. Where SLL is live is the status
// bar's and the Network section's. Add a service opens the sockets pop-up. Each change is one request, through ask(),
// and a fresh scan for Program once it went through. New in SLL, from the service parts of smgw's
// web/ui/views/options.js and listeners.js: no grid, flags or staging.

import { $, el, labelNode, pill, switchBox } from "../lib/dom.js";
import { bsdLabel } from "../model/iface.js";
import { serviceState, stateWords } from "../model/service-state.js";
import { ask, control } from "./ask.js";
import { programCell, programHead, scanProcesses } from "./processes.js";
import { openService } from "./service-dialog.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** A State cell: a pill, green, amber or grey; plain and dim when it's off; why, in its tooltip, when there's more to
 * say. @param {import("../model/service-state.js").StateBadge} b */
export function stateCell(b) {
  const tone = b.cls === "state-live" ? "ok" : b.cls === "state-nobackend" ? "wait" : "idle";
  return el("td", { class: "state " + b.cls }, b.cls === "state-off" ? el("span", { class: "dim", title: b.title }, b.word) : pill(tone, b.word, b.title));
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
      el("span", { class: "num-text" }, l.address + ":" + l.port), " ", labelNode(bsdLabel(l.interface, s)),
      l.reason ? ": " + l.reason : "")));
}

/** The Services table's columns: On; Name; localhost, →, SLL; State; Program; Edit. */
const COLUMNS = 8;

/** @param {Page} page */
export function renderServices(page) {
  const s = page.store.state, ready = s.health.state === "ready", scan = page.store.processes;
  const t = $("services");
  t.replaceChildren(el("thead", {}, el("tr", {}, el("th", { class: "tight" }, "On"), el("th", {}, "Name"),
    el("th", { class: "port-l", title: "The service on this Mac" }, "localhost"),
    el("th", { class: "port-arrow" }, el("span", { "aria-hidden": "true" }, "→")),
    el("th", { class: "port-r", title: "SLL's port for it, at every trusted address where SLL is on" }, "SLL"),
    el("th", {}, "State"), programHead(page), el("th", { class: "actions" }, el("span", { class: "sr-only" }, "Edit")))));
  const body = el("tbody", {});
  if (!s.services.length) {
    body.append(el("tr", {}, el("td", { class: "dim note", colspan: String(COLUMNS) },
      "No service yet. Add a service lists the apps listening on this Mac: expose one on 127.0.0.1.")));
  }
  for (const v of s.services) {
    // Its port on this Mac and SLL's for it: one port in the state today, kept apart here all the same.
    body.append(el("tr", { "data-service": v.id, class: v.enabled ? null : "off" },
      el("td", { class: "tight" }, onSwitch(page, v, ready)),
      el("td", {}, el("span", { class: "svc-name", title: "id: " + v.id }, v.name)),
      ...portCells(v.port, v.port),
      stateCell(serviceState(v, scan)),
      programCell(page, v),
      el("td", { class: "actions" }, editButton(page, v, ready))));
    const issues = listenerIssues(page, (l) => l.kind === "service" && l.service === v.id);
    if (issues) body.append(el("tr", { class: "issues-row" }, el("td", {}), el("td", { colspan: String(COLUMNS - 1) }, issues)));
  }
  // The home page: on whenever SLL is live somewhere, with no switch, so its row has none, and nothing to edit.
  body.append(el("tr", { "data-home": true },
    el("td", { class: "tight" }), el("td", {}, el("span", { class: "svc-name" }, "Home page")),
    ...portCells(null, s.home.port),
    stateCell(stateWords(s.home.state)),
    el("td", { class: "program" }, el("span", { class: "dim" }, "Built into SLL")),
    el("td", { class: "actions" })));
  const homeIssues = listenerIssues(page, (l) => l.kind === "home");
  if (homeIssues) body.append(el("tr", { class: "issues-row" }, el("td", {}), el("td", { colspan: String(COLUMNS - 1) }, homeIssues)));
  t.append(body);
  control(page, "add-service", $("add-service"), !ready);
}

/** A service's switch. A refusal puts it back as it was. @param {Page} page @param {any} v @param {boolean} ready */
function onSwitch(page, v, ready) {
  const key = "service-enabled|" + v.id, box = switchBox(v.name + " on", !!v.enabled);
  control(page, key, box, !ready);
  box.addEventListener("change", async () => {
    const on = box.checked;
    const r = await ask(page, { key, control: box, waiting: (on ? "Switching on " : "Switching off ") + v.name + "…",
      call: () => page.api.changeService(v.id, { enabled: on }),
      done: () => v.name + (on ? " is on: it answers at every trusted address where SLL is on." : " is off: its listeners close.") });
    if (!r || !r.ok) box.checked = !on;
    else scanProcesses(page);
  });
  return box;
}

/** @param {Page} page @param {any} v @param {boolean} ready */
function editButton(page, v, ready) {
  const key = "service-edit|" + v.id, b = control(page, key, el("button", { type: "button", "aria-label": "Edit " + v.name }, "Edit"), !ready);
  b.addEventListener("click", () => openService(page, v.id, { key, el: b }));
  return b;
}
