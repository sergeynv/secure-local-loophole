// @ts-check
// Edit a service (docs/DESIGN.md 5, 8): what its row in the Services table leaves out. Its name, saved with Save; its
// WebSocket switch, which acts at once; the app on its port, whole: the command, the pid, where it listens and when that
// was read; its id; and Remove. A modal dialog like the page's others: its messages show inside it, but one that ends it
// (Save, Remove) shows on the page. While it's open, a poll or a scan that changed something updates it, never the name
// being typed; it closes if its service goes. New in SLL.

import { $, el, switchBox } from "../lib/dom.js";
import { clock } from "../lib/format.js";
import { nameProblem, NAME_MAX } from "../model/expose.js";
import { listenerAt, listenerTitle } from "../model/sockets-tree.js";
import { ask, control } from "./ask.js";
import { closeDialog, dialogSay, isOpen, mountDialog, openDialog } from "./dialogs.js";
import { scanProcesses } from "./processes.js";

/** @typedef {import("../lib/store.js").Page} Page */

const ID = "service-dialog";
const say = dialogSay("service-message");

/** @param {Page} page */
export function mountServiceDialog(page) {
  mountDialog(page, ID, () => { page.store.editing.service = null; });
}

/** @param {Page} page @param {string} id */
const find = (page, id) => page.store.state.services.find((/** @type {any} */ v) => v.id === id);

/** @param {Page} page @param {string} id @param {import("../lib/store.js").Opener} opener */
export function openService(page, id, opener) {
  const v = find(page, id);
  if (!v) return;
  page.store.editing.service = id;
  say();
  $("service-title").textContent = "Edit " + v.name;
  const name = el("input", { name: "name", required: true, maxlength: String(NAME_MAX), size: "30", autocomplete: "off" });
  name.value = v.name;
  const save = el("button", { type: "submit", class: "primary" }, "Save");
  const form = el("form", { class: "edit-form" }, el("label", { class: "edit-name" }, el("span", { class: "field-label" }, "Name"), name), save);
  form.addEventListener("submit", async (/** @type {Event} */ e) => {
    e.preventDefault();
    const given = name.value.trim(), problem = nameProblem(name.value);
    if (problem) { say(problem, true); name.focus(); return; }
    if (given === find(page, id)?.name) { closeDialog(page, ID); return; }
    let words = "";
    const r = await ask(page, { key: "service-rename|" + id, control: save, say, waiting: "Renaming " + v.name + "…",
      call: () => page.api.changeService(id, { name: given }), done: (x) => (words = "Renamed to " + x.body.name + ".") });
    if (r && r.ok) { closeDialog(page, ID); page.say(words); scanProcesses(page); }
  });

  const ws = switchBox("WebSockets: " + v.name, !!v.websocket);
  control(page, "service-websocket|" + id, ws);
  ws.addEventListener("change", async () => {
    const on = ws.checked;
    const r = await ask(page, { key: "service-websocket|" + id, control: ws, say, waiting: (on ? "Allowing" : "Refusing") + " WebSockets on " + v.name + "…",
      call: () => page.api.changeService(id, { websocket: on }),
      done: () => v.name + (on ? " accepts WebSocket upgrades now, from its own pages only." : " refuses WebSocket upgrades now.") });
    if (!r || !r.ok) ws.checked = !on;
    else scanProcesses(page);
  });

  const remove = control(page, "service-remove|" + id, el("button", { type: "button", class: "danger" }, "Remove"));
  remove.addEventListener("click", async () => {
    if (!window.confirm("Remove " + v.name + "? Its listeners close at once. The app on 127.0.0.1:" + v.port + " keeps running.")) return;
    let words = "";
    const r = await ask(page, { key: "service-remove|" + id, control: remove, say, waiting: "Removing " + v.name + "…",
      call: () => page.api.removeService(id), done: () => (words = v.name + " is removed: its listeners close.") });
    if (r && r.ok) { closeDialog(page, ID); page.say(words); scanProcesses(page); }
  });

  $("service-body").replaceChildren(form,
    el("div", { class: "edit-switch" }, ws, el("div", {}, el("div", {}, "WebSockets"),
      el("div", { class: "dim" }, "Allow upgrades, from the service's own pages only."))),
    el("dl", { id: "service-facts", class: "kv" }),
    el("p", { class: "edit-remove" }, remove, el("span", { class: "dim" }, "Takes it off SLL. The app itself keeps running.")));
  renderServiceDialog(page);
  openDialog(page, ID, opener);
  name.focus();
}

/** What may change while it's open: the app on its port, its switch; or the service itself, gone. @param {Page} page */
export function renderServiceDialog(page) {
  const id = page.store.editing.service;
  if (!id) return;
  const v = find(page, id), facts = $("service-facts");
  if (!v) { if (isOpen(page, ID)) closeDialog(page, ID); return; }
  const ws = page.store.controls.get("service-websocket|" + id);
  if (ws && !page.store.busy.has("service-websocket|" + id)) ws.checked = !!v.websocket;
  if (!facts) return;
  const s = page.store.processes, l = s.data ? listenerAt(s.data, v.port) : null;
  /** @type {[string, any][]} */
  const rows = [["Port", ":" + v.port + " on this Mac, and the same on SLL"]];
  if (!s.data) rows.push(["Program", s.failed ? "The scan failed: " + s.failed : "Not read yet"]);
  else if (l) rows.push(["Program", l.process], ["Process ID", String(l.pid)], ["Listening", listenerTitle(l, v.port).replace(/^.*?, listening on /, "On ")]);
  else rows.push(["Program", listenerTitle(null, v.port)]);
  if (s.at !== null) rows.push(["Read", clock(s.at)]);
  rows.push(["ID", v.id]);
  facts.replaceChildren(...rows.flatMap(([k, x]) => [el("dt", {}, k), el("dd", {}, x)]));
}
