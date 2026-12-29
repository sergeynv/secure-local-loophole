// @ts-check
// Devices (docs/DESIGN.md 6, 7): each device's name (its model in its tooltip), the day it enrolled, its certificate (a
// link), the day that runs out and how long it has left, worked out here from its date and this browser's clock, warned
// of within 30 days; when it was last seen, "Today, 07:23" or "Yesterday, 21:10" by the local calendar day, else its day
// and time. Every date DD/MM/YYYY, every time 24-hour, in this browser's time zone (lib/format.js). Remove is one click,
// immediate, with no Touch ID and no confirm (docs/DESIGN.md 7); Rename, in the Rename dialog, is for the page only;
// both square icon buttons, a pencil and a bin, as the services' and the rules' are. Add a device asks the daemon to start a setup: the setup app on the
// Mac asks for Touch ID and shows the QR code, which this page never shows, nor the code. Then the setup's progress
// from the state, with Cancel. Adapted from smgw's web/ui/views/devices.js: no revoke sheet, no setup address picker.

import { $, el, iconButton, labelNode } from "../lib/dom.js";
import { clock, day, expiry, grouped, plural, seen, when } from "../lib/format.js";
import { addressLabel } from "../model/iface.js";
import { closedText, setupOpen, setupSteps } from "../model/devices.js";
import { ask, control } from "./ask.js";
import { certLink } from "./certificates.js";
import { nameProblem, openRename } from "./rename-dialog.js";
import { listenerIssues } from "./services.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** @param {Page} page */
export function renderDevices(page) {
  const s = page.store.state, ready = s.health.state === "ready", now = page.env.now();
  const t = $("devices");
  t.replaceChildren();
  if (s.devices.length) {
    t.append(el("thead", {}, el("tr", {}, ...["Device", "Enrolled", "Certificate", "Expires", "Last seen", ""].map((h) => el("th", {}, h)))));
    const body = el("tbody", {});
    for (const d of s.devices) {
      const x = expiry(d.not_after, now);
      body.append(el("tr", { "data-device": d.id },
        el("td", {}, el("span", { class: "dev-name", title: d.model }, d.name)),
        el("td", { class: "nowrap" }, day(d.enrolled)),
        el("td", { class: "fp" }, certLink(page, d.certificate, grouped(d.sha256.slice(0, 16)), "device", d.name + "'s certificate")),
        el("td", { class: "nowrap expiry expiry-" + x.level, title: when(d.not_after) }, day(d.not_after) + ", " + x.text),
        el("td", { class: "nowrap" }, d.last_seen ? seen(d.last_seen, now) : el("span", { class: "dim" }, "never")),
        el("td", { class: "actions" }, renameDevice(page, d), removeDevice(page, d))));
    }
    t.append(body);
  } else {
    t.append(el("tbody", {}, el("tr", {}, el("td", { class: "dim" }, "No device yet. Add a device to enroll your iPad or iPhone."))));
  }

  const signer = $("signer");
  signer.replaceChildren();
  if (s.device_signer) {
    signer.append("Device certificates are issued by the device-signing certificate, which no device ever installs: SHA-256 ",
      el("span", { class: "fp" }, certLink(page, s.device_signer.certificate, grouped(s.device_signer.sha256.slice(0, 16)) + " …", "signer",
        "the device-signing certificate")));
  }
  const open = setupOpen(s.setup), active = s.cas.some((/** @type {any} */ c) => !c.retired);
  control(page, "setup", $("setup"), !ready || open || !active);
  $("setup").title = !ready ? "Nothing can change until it's ready" : open ? "A setup is open already" : !active ? "Trust a network first: enrolling needs its CA" : "";
}

/** Rename, a square button with a pencil as the services' and the rules' are, "Rename <name>" to a screen reader: the
 * Rename dialog, for its name on this page. @param {Page} page @param {any} d */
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

/** Remove, a square red button with a bin as the services' and the rules' are, "Remove <name>" to a screen reader: one
 * click, at once, no Touch ID and no confirm, since revoking must never wait; its connections close. Its tooltip says
 * so. @param {Page} page @param {any} d */
function removeDevice(page, d) {
  const b = iconButton("remove", "Remove " + d.name, "Revoke " + d.name + " now: it's refused at once, and its connections close");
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

/** Add a device: the daemon starts its setup window, which asks for Touch ID on the Mac; the answer can take two minutes.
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
