// @ts-check
// Expose (docs/DESIGN.md 5, 8): an app on 127.0.0.1, from its line in the sockets pop-up, made a service. A modal
// dialog over the pop-up: its name (from the process's, to change), its port (the app's own, fixed), its WebSocket
// switch, where it will answer (each trusted address, from the scan's `exposure`) and what's in the way there, then one
// request, POST /api/v1/services {name, port, websocket?}: on at once, its id made by the daemon; then a fresh scan for
// the pop-up and one for the Services' Program column. Adapted from smgw's
// web/ui/views/expose-dialog.js: no id, listen port, cells, options or staging, and no Touch ID.

import { $, el, labelNode } from "../lib/dom.js";
import { interfaceLabel, bsdLabel } from "../model/iface.js";
import { exposeCheck, nameProblem, NAME_MAX, suggestName } from "../model/expose.js";
import { ask } from "./ask.js";
import { closeDialog, mountDialog, openDialog } from "./dialogs.js";
import { scanProcesses } from "./processes.js";
import { scanNow } from "./sockets-dialog.js";

/** @typedef {import("../lib/store.js").Page} Page */
/** @typedef {import("../lib/store.js").Opener} Opener */

/** @param {Page} page */
export function mountExposeDialog(page) {
  mountDialog(page, "expose-dialog");
}

/** The dialog's message line. @param {string} [text] @param {boolean} [isError] @param {string[]} [issues] */
function say(text, isError, issues) {
  const m = $("expose-message");
  m.hidden = !text;
  m.className = "dialog-message" + (isError ? " err" : "");
  m.replaceChildren(text || "", ...(issues && issues.length ? [el("ul", {}, ...issues.map((i) => el("li", {}, i)))] : []));
}

/** Opens Expose for socket `p` (a loopback TCP line whose offer is `add`). @param {Page} page @param {any} p @param {Opener} opener */
export function openExpose(page, p, opener) {
  const state = page.store.state, scan = page.store.sockets.data;
  if (!scan) return;
  const port = p.port, check = exposeCheck(port, scan.exposure);
  $("expose-title").textContent = "Expose 127.0.0.1:" + port;
  $("expose-sub").textContent = p.process + " · pid " + p.pid;
  say();

  const names = new Set(((state && state.services) || []).map((/** @type {any} */ v) => v.name));
  const name = el("input", { name: "name", required: true, maxlength: String(NAME_MAX), size: "30", autocomplete: "off" });
  name.value = suggestName(p.process, port, names);
  const ws = el("input", { type: "checkbox", name: "websocket" });

  const targets = check.targets.map(({ target, held }) => {
    const l = target.interface ? interfaceLabel(target.interface) : bsdLabel(target.bsd, state);
    return el("li", { class: "expose-target" }, labelNode(l), " ", el("span", { class: "value" }, target.address + ":" + port), " ",
      held ? el("span", { class: "avail avail-no" }, "held: " + held + " listens there")
        : el("span", { class: "avail avail-free" }, "free"));
  });
  const where = el("div", { class: "expose-where" }, el("h3", {}, "It will answer at"),
    targets.length ? el("ul", { class: "plain" }, ...targets)
      : el("p", { class: "dim" }, "No address yet: no network is trusted now. It answers once one is."));

  const submit = el("button", { type: "submit", class: "primary" }, "Expose");
  submit.disabled = !!check.refusal;
  const cancel = el("button", { type: "button" }, "Cancel");
  cancel.addEventListener("click", () => closeDialog(page, "expose-dialog"));
  const form = el("form", { class: "expose-form" },
    el("p", { class: "expose-warning" }, "This app may have no login of its own. Exposed, every enrolled device can use it "
      + "as fully as you can on this Mac. Expose only tools you trust: browsers share cookies between ports on one address."),
    el("p", { class: "expose-fields row" }, el("label", {}, "Name ", name)),
    el("p", {}, "Port ", el("b", { class: "value" }, String(port)), el("span", { class: "dim" },
      ": the app's own. Devices open https://<address>:" + port + "/, forwarded to 127.0.0.1:" + port + ".")),
    el("p", {}, el("label", {}, ws, " Allow WebSocket upgrades, from the service's own pages only")),
    where,
    check.refusal ? el("p", { class: "no" }, check.refusal) : null,
    ...check.warnings.map((w) => el("p", { class: "warn" }, w)),
    el("p", { class: "expose-actions" }, cancel, submit));
  form.addEventListener("submit", async (/** @type {Event} */ e) => {
    if (e && e.preventDefault) e.preventDefault();
    const problem = nameProblem(name.value);
    if (problem) { say(problem, true); name.focus(); return; }
    /** @type {{name: string, port: number, websocket?: boolean}} */
    const body = { name: name.value.trim(), port };
    if (ws.checked) body.websocket = true;
    let words = "";
    const r = await ask(page, {
      key: "expose-submit", control: submit, say,
      waiting: "Exposing " + body.name + "…",
      call: () => page.api.addService(body),
      done: (x) => (words = x.body.name + " is on: it answers on port " + x.body.port + " at every address on a trusted network."),
    });
    if (r && r.ok) {
      closeDialog(page, "expose-dialog");
      page.say(words);
      scanNow(page);
      scanProcesses(page);
    }
  });
  $("expose-body").replaceChildren(form);
  openDialog(page, "expose-dialog", opener);
  name.focus();
}
