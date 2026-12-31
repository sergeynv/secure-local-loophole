// @ts-check
// Enrolled devices (docs/DESIGN.md 6, 7, 8): one card, headed by the key that signed their certificates, then a row for
// each device: an iPad or an iPhone, its name (its model and the day it enrolled in the tooltip), with Rename, for this
// page only, in the Rename dialog; when it was last seen, "14 minutes ago" within the hour, "Today, 07:23" or "Yesterday, 21:10" by the local calendar day, else its day and
// time; the day its certificate runs out, worked out here from its date and this browser's clock, warned of within 30
// days; its certificate's fingerprint, a link to it, in one column with the key's; and Remove, one click, at once, with
// no Touch ID and no confirm (docs/DESIGN.md 7). Every date DD/MM/YYYY, every time 24-hour, in this browser's time zone
// (lib/format.js). Enroll a device asks the daemon to start a setup: the setup app on the Mac asks for Touch ID and
// shows the QR code, which this page never shows, nor the code. Then the setup's progress from the state, with Cancel.
// Adapted from smgw's web/ui/views/devices.js: no revoke sheet, no setup address picker.

import { $, cardHead, el, field, iconButton, labelNode, rowName } from "../lib/dom.js";
import { clock, day, plural, seen, shortSHA, when } from "../lib/format.js";
import { addressLabel } from "../model/iface.js";
import { closedText, setupOpen, setupSteps } from "../model/devices.js";
import { ask, control } from "./ask.js";
import { certLink, validUntil } from "./certificates.js";
import { nameProblem, openRename } from "./rename-dialog.js";
import { listenerIssues } from "./services.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** @param {Page} page */
export function renderDevices(page) {
  const s = page.store.state, ready = s.health.state === "ready", signer = s.device_signer;
  const rows = s.devices.length ? s.devices.map((/** @type {any} */ d) => deviceRow(page, d))
    : [el("div", { class: "card-row dim" }, "No device yet. Enroll a device adds your iPad or iPhone.")];
  $("devices").replaceChildren(el("div", { class: "card with-action" + (signer ? " good" : "") },
    signer ? cardHead({ mark: "key", title: "Device certificate signing key",
      line: ["Created by SLL on this Mac. It signed the certificate on each device below."] },
    validUntil(page, signer.not_after),
    field("Fingerprint", certLink(page, signer.certificate, shortSHA(signer.sha256), "signer", "Device certificate signing key"), "fp"),
    el("div", { class: "action" })) : null,
    ...rows));
  const open = setupOpen(s.setup), active = s.cas.some((/** @type {any} */ c) => !c.retired);
  control(page, "setup", $("setup"), !ready || open || !active);
  $("setup").title = !ready ? "Nothing can change until it's ready" : open ? "A setup is open already" : !active ? "Trust a network first: enrolling needs its CA" : "";
}

/** @param {Page} page @param {any} d */
function deviceRow(page, d) {
  const now = page.env.now();
  return el("div", { class: "card-row device-row", "data-device": d.id },
    rowName(d.model === "iPhone" ? "iPhone" : "iPad", d.name, d.model + ", enrolled " + day(d.enrolled), renameDevice(page, d)),
    field("Last seen", d.last_seen ? el("span", { title: when(d.last_seen) }, seen(d.last_seen, now)) : "Never"),
    validUntil(page, d.not_after),
    field("Fingerprint", certLink(page, d.certificate, shortSHA(d.sha256), "device", d.name), "fp"),
    el("div", { class: "action" }, removeDevice(page, d)));
}

/** Rename, a square button with a pencil, "Rename <name>" to a screen reader: the Rename dialog, for its name on this page. @param {Page} page @param {any} d */
function renameDevice(page, d) {
  const b = iconButton("rename", "Rename " + d.name, "Rename");
  const key = "device-rename|" + d.id;
  control(page, key, b);
  b.addEventListener("click", () => openRename(page, {
    key, title: "Rename " + d.name, label: "Name", value: d.name,
    hint: "On this page only: the device keeps its own name. At most 64 characters.",
    problem: nameProblem,
    waiting: () => "Renaming " + d.name + "…", call: (v) => page.api.renameDevice(d.id, v), done: (r) => "Renamed to " + r.body.name + ".",
  }));
  return b;
}

/** Remove: one click, at once, no Touch ID and no confirm, since revoking must never wait; its connections close. Its
 * tooltip says so. @param {Page} page @param {any} d */
function removeDevice(page, d) {
  const b = el("button", { type: "button", "aria-label": "Remove " + d.name, title: "Revoke " + d.name + " now: it's refused at once, and its connections close" }, "Remove");
  control(page, "device-remove|" + d.id, b);
  b.addEventListener("click", async () => {
    await ask(page, { key: "device-remove|" + d.id, control: b, waiting: "Removing " + d.name + "…",
      call: () => page.api.removeDevice(d.id),
      done: () => d.name + " is removed: it's refused from now on. Remove its profile on the device too: "
        + "Settings › General › VPN & Device Management." });
  });
  return b;
}

/** The setup's progress, as the state has it: never the code. @param {Page} page */
export function renderSetup(page) {
  const s = page.store.state, p = s.setup, box = $("setup-progress");
  box.replaceChildren();
  if (!p) return;
  const on = addressLabel(p.address, s);
  const where = [el("span", { class: "value" }, p.address), on ? " " : "", on ? labelNode(on) : ""];
  if (setupOpen(p)) {
    box.append(el("p", { class: "setup-head" }, "A setup is open on ", ...where, ", until " + clock(p.expires) + "."),
      el("ol", { class: "steps" }, ...setupSteps(p).map((x) => el("li", { class: x.done ? "done" : "todo" }, x.text))));
    if (p.wrong_codes) box.append(el("p", { class: "warn" }, plural(p.wrong_codes, "wrong code", "wrong codes") + " tried: 5 close the setup."));
    const cancel = control(page, "setup-cancel", el("button", { type: "button" }, "Cancel the setup"));
    cancel.addEventListener("click", () => ask(page, { key: "setup-cancel", control: cancel, waiting: "Cancelling the setup…",
      call: () => page.api.cancelSetup(), done: () => "The setup is cancelled: its window on the Mac closes." }));
    box.append(el("p", {}, cancel));
  } else {
    box.append(el("p", { class: p.closed === "enrolled" ? "ok" : "dim" }, "The last setup, on ", ...where, ", closed: " + closedText(p.closed || "") + "."));
    const facts = [];
    if (p.redeemed_by) facts.push("Redeemed by " + p.redeemed_by + ".");
    if (p.wrong_codes && p.closed !== "too_many_wrong_codes") facts.push(plural(p.wrong_codes, "wrong code was", "wrong codes were") + " tried.");
    if (p.enrolled) facts.push("The device's first request arrived.");
    if (facts.length) box.append(el("p", { class: "dim" }, facts.join(" ")));
  }
  const issues = listenerIssues(page, (l) => l.kind === "setup");
  if (issues) box.append(issues);
}

/** Enroll a device: the daemon starts its setup window, which asks for Touch ID on the Mac; the answer can take two minutes.
 * @param {Page} page */
export function mountDevices(page) {
  const b = $("setup");
  b.addEventListener("click", () => ask(page, {
    key: "setup", control: b,
    waiting: "Confirm on the Mac: Secure Localhost Loophole asks for Touch ID, then shows the QR code in its window there.",
    call: () => page.api.setup(),
    done: (r) => {
      const on = addressLabel(r.body.address, page.store.state);
      return "A setup is open on " + r.body.address + (on ? " (" + on.text + ")" : "") + " until " + clock(r.body.expires)
        + ": scan the QR code in the window on the Mac with the device's camera.";
    },
  }));
}
