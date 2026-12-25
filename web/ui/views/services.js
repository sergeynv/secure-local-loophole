// @ts-check
// Services (docs/DESIGN.md 5): each simply on or off, with its WebSocket switch, renamed or removed here; its state
// (live at its addresses, waiting and why, off) and its listeners that are held or failed, with why; the home page's
// port and state. Add a service opens the sockets pop-up. Each change is one request, through ask(). New in SLL, from
// the service parts of smgw's web/ui/views/options.js and listeners.js: no grid, flags or staging.

import { $, el, labelNode } from "../lib/dom.js";
import { list } from "../lib/format.js";
import { bsdLabel } from "../model/iface.js";
import { ask, control } from "./ask.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** A service's or home's state in words, and its class. @param {any} st @returns {[string, string]} */
export function stateText(st) {
  switch (st.state) {
    case "live": return ["live at " + list(st.addresses || []), "state-live"];
    case "waiting": return ["waiting: " + (st.reason || "why isn't known"), "state-waiting"];
    default: return ["off", "state-off"];
  }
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
      el("span", { class: "mono" }, l.address + ":" + l.port), " ", labelNode(bsdLabel(l.interface, s)),
      l.reason ? ": " + l.reason : "")));
}

/** @param {Page} page */
export function renderServices(page) {
  const s = page.store.state, ready = s.health.state === "ready";
  const t = $("services");
  t.replaceChildren();
  if (!s.services.length) {
    t.append(el("tbody", {}, el("tr", {}, el("td", { class: "dim" },
      "No service yet. Add a service lists the apps listening on this Mac: expose one on 127.0.0.1."))));
  } else {
    t.append(el("thead", {}, el("tr", {}, ...["Service", "Port", "On", "WebSocket", "State", ""].map((h) => el("th", {}, h)))));
    const body = el("tbody", {});
    for (const v of s.services) {
      const [words, cls] = stateText(v.state);
      body.append(el("tr", { "data-service": v.id },
        el("td", {}, el("span", { class: "svc-name" }, v.name), " ", el("span", { class: "dim mono" }, v.id)),
        el("td", { class: "mono" }, String(v.port)),
        el("td", {}, toggle(page, v, "enabled", "On", ready)),
        el("td", {}, toggle(page, v, "websocket", "WebSocket", ready)),
        el("td", { class: cls }, words),
        el("td", { class: "actions" }, renameButton(page, v, ready), " ", removeButton(page, v, ready))));
      const issues = listenerIssues(page, (l) => l.kind === "service" && l.service === v.id);
      if (issues) body.append(el("tr", { class: "issues-row" }, el("td", { colspan: "6" }, issues)));
    }
    t.append(body);
  }

  const [homeWords, homeCls] = stateText(s.home.state);
  $("home").replaceChildren(el("span", {}, "The home page, on port ", el("span", { class: "mono" }, String(s.home.port)), ": "),
    el("span", { class: homeCls }, homeWords),
    el("span", { class: "dim" }, ". Each device bookmarks https://<address>:" + s.home.port + "/, which lists the services that are on."));
  const homeIssues = listenerIssues(page, (l) => l.kind === "home");
  if (homeIssues) $("home").append(homeIssues);

  $("services-hint").hidden = s.rules.length > 0 || !ready;
  control(page, "add-service", $("add-service"), !ready);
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
  });
  return box;
}

/** @param {Page} page @param {any} v @param {boolean} ready */
function renameButton(page, v, ready) {
  const b = el("button", { type: "button" }, "Rename");
  control(page, "service-rename|" + v.id, b, !ready);
  b.addEventListener("click", async () => {
    const name = window.prompt("A new name for " + v.name + ":", v.name);
    if (name === null || !name.trim() || name.trim() === v.name) return;
    await ask(page, { key: "service-rename|" + v.id, control: b, waiting: "Renaming " + v.name + "…",
      call: () => page.api.changeService(v.id, { name: name.trim() }), done: (r) => "Renamed to " + r.body.name + "." });
  });
  return b;
}

/** @param {Page} page @param {any} v @param {boolean} ready */
function removeButton(page, v, ready) {
  const b = el("button", { type: "button", class: "danger" }, "Remove");
  control(page, "service-remove|" + v.id, b, !ready);
  b.addEventListener("click", async () => {
    if (!window.confirm("Remove " + v.name + "? Its listeners close at once. The app on 127.0.0.1:" + v.port + " keeps running.")) return;
    await ask(page, { key: "service-remove|" + v.id, control: b, waiting: "Removing " + v.name + "…",
      call: () => page.api.removeService(v.id), done: () => v.name + " is removed: its listeners close." });
  });
  return b;
}
