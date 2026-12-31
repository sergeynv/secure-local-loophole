// @ts-check
// Trust a network (docs/DESIGN.md 4): the one step that trusts everything the Mac is on now. The dialog fetches GET
// /api/v1/networks/proposal and lists each candidate with a tick-box (one that can't be trusted says why instead) and
// a field for its rule's name, the proposal's suggestion until another is typed (a rule's name is its id: capitals and
// spaces folded as they're typed, and why one can't be said beneath it); what confirming does (its notes), and why it
// would be refused, offering Replace the CAs when only that can help. Unticking asks for the proposal again, for the
// interfaces still ticked; the names typed stay. Confirm sends POST /api/v1/networks/trust with the proposal's own
// interfaces and subnets, exactly as shown, and each rule's name as shown; a 409 `changed` fetches it again and says
// why. New in SLL: smgw's page typed a rule and staged it (web/ui/views/options.js's trust form).

import { $, el } from "../lib/dom.js";
import { explain, noAnswer, sentence } from "../lib/format.js";
import { askFor, confirmable, firstTicks, foldID, matches, newRuleIDs, RULE_NAME_HINT, ruleWhat, tickable, trustBody } from "../model/networks.js";
import { ask } from "./ask.js";
import { closeDialog, isOpen, mountDialog, openDialog } from "./dialogs.js";
import { foldInput } from "./rename-dialog.js";
import { openReplace } from "./replace-dialog.js";

/** @typedef {import("../lib/store.js").Page} Page */

/** @param {Page} page */
export function mountTrustDialog(page) {
  // A closed dialog drops the proposal still in flight.
  mountDialog(page, "trust-dialog", () => { page.store.trust.seq++; });
  $("trust").addEventListener("click", () => openTrust(page));
}

/** The dialog's message line. @param {string} [text] @param {boolean} [isError] @param {string[]} [issues] */
function say(text, isError, issues) {
  const m = $("trust-message");
  m.hidden = !text;
  m.className = "dialog-message" + (isError ? " err" : "");
  m.replaceChildren(text || "", ...(issues && issues.length ? [el("ul", {}, ...issues.map((i) => el("li", {}, i)))] : []));
}

/** @param {Page} page @param {import("../lib/store.js").Opener} [opener] the status bar's button, else the section's */
export function openTrust(page, opener) {
  const t = page.store.trust;
  t.proposal = null;
  t.ticked = new Set();
  t.names = new Map();
  say();
  draw(page);
  openDialog(page, "trust-dialog", opener || { key: "trust", el: $("trust") });
  $("trust-close").focus();
  fetchProposal(page, null);
}

/** Asks for the proposal for `interfaces` (null: every one that can be), and draws it; an older answer is dropped.
 * @param {Page} page @param {string[] | null} interfaces */
async function fetchProposal(page, interfaces) {
  const t = page.store.trust, seq = ++t.seq;
  t.loading = true;
  draw(page);
  /** @type {import("../lib/api.js").Reply | null} */
  let r = null;
  try {
    r = await page.api.proposal(interfaces);
  } catch (e) {
    if (seq === t.seq) say(noAnswer(e), true);
  }
  if (seq !== t.seq || !isOpen(page, "trust-dialog")) return;
  t.loading = false;
  if (r && r.ok) {
    // The first proposal ticks what it chose; later ones keep the boxes, less any that can't be ticked now.
    const can = new Set(r.body.candidates.filter(tickable).map((/** @type {any} */ c) => c.interface));
    t.ticked = t.proposal ? new Set([...t.ticked].filter((i) => can.has(i))) : firstTicks(r.body);
    t.proposal = r.body;
  } else if (r) {
    const x = explain(r);
    say(x.text, true, x.issues);
  }
  draw(page);
}

/** The dialog's body, from the proposal shown, the boxes ticked and the names typed. Focus stays on the box or the
 * name it was on, a name's caret where it was. @param {Page} page */
function draw(page) {
  const t = page.store.trust, p = t.proposal, ticked = t.ticked, body = $("trust-body");
  const focused = /** @type {any} */ (document.activeElement);
  const focusKey = focused && body.contains(focused) ? focused.getAttribute("data-key") : null;
  const caret = focusKey && focused.type === "text" ? [focused.selectionStart, focused.selectionEnd] : null;
  body.replaceChildren(el("p", {}, "Trust every Wi-Fi and Ethernet connection this Mac is on now, in one step. "
    + "Connect everything you'll use here first, Wi-Fi and Ethernet both, so that one CA names them all."));
  if (!p) {
    body.append(el("p", { class: "dim" }, t.loading ? "Reading this Mac's networks…" : "No proposal to show."));
    drawActions(page, body);
    return;
  }
  // Faded while the proposal for what's ticked is out: these notes are the last one's.
  const fresh = !t.loading && matches(p, ticked);
  if (p.candidates.length) {
    body.append(el("fieldset", { class: "candidates" }, el("legend", {}, "Connections"),
      ...p.candidates.map((/** @type {any} */ c, /** @type {number} */ j) => candidate(page, c, j))));
  }
  const notes = el("div", { class: "trust-notes" + (fresh ? "" : " stale") },
    ...p.notes.map((/** @type {string} */ n) => el("p", {}, n)));
  if (!ticked.size && p.candidates.some(tickable)) notes.replaceChildren(el("p", { class: "dim" }, "Tick a connection to trust it."));
  body.append(notes);
  if (p.refusal && ticked.size) {
    body.append(el("p", { class: "no refusal" }, "Confirming would be refused: " + p.refusal + "."));
    if (p.replace_offered) {
      const b = el("button", { type: "button", "data-key": "trust-replace" }, "Replace the CAs…");
      b.addEventListener("click", () => {
        closeDialog(page, "trust-dialog");
        openReplace(page, p.subnets);
      });
      body.append(el("p", {}, b));
    }
  }
  drawActions(page, body);
  checkNames(page);
  if (focusKey) {
    const back = body.querySelector('[data-key="' + focusKey + '"]');
    if (back) back.focus();
    if (back && caret && back.type === "text") back.setSelectionRange(caret[0], caret[1]);
  }
}

/** One candidate: a tick-box with its label and subnet; its rule in words, and the field for the rule's name, the one
 * the proposal suggests until another is typed, off while it isn't ticked, why the name can't be beneath it; its
 * warning. Or, when it can't be trusted, why. @param {Page} page @param {any} c @param {number} j */
function candidate(page, c, j) {
  const facts = [el("span", { class: "iface-title" }, c.label), " ", el("span", { class: "value dim" }, c.subnet)];
  const warning = c.warning ? el("span", { class: "warn cand-warning" }, c.warning) : null;
  if (!tickable(c)) {
    return el("div", { class: "candidate refused" }, el("span", { class: "cand-head" }, ...facts),
      el("span", { class: "no cand-problem" }, c.problem || "It can't be trusted."), warning);
  }
  const t = page.store.trust;
  const box = el("input", { type: "checkbox", "data-key": "trust-box|" + c.interface + "|" + j, "data-interface": c.interface });
  box.checked = t.ticked.has(c.interface);
  box.addEventListener("change", () => {
    if (box.checked) t.ticked.add(c.interface); else t.ticked.delete(c.interface);
    say();
    const want = askFor(t.proposal, t.ticked);
    if (want.length) fetchProposal(page, want);
    else { t.seq++; t.loading = false; draw(page); }
  });
  const id = "trust-name-" + j, why = "trust-name-problem-" + j;
  const name = el("input", { type: "text", id, class: "cand-name-input", "data-key": "trust-name|" + c.interface + "|" + j,
    "data-name": c.interface, autocomplete: "off", autocapitalize: "off", spellcheck: "false", title: RULE_NAME_HINT,
    "aria-describedby": why });
  name.value = t.names.has(c.interface) ? t.names.get(c.interface) : c.rule.id;
  name.disabled = !box.checked;
  const typed = (/** @type {any} */ e) => {
    if (e && e.isComposing) return;
    foldInput(name, foldID);
    t.names.set(c.interface, name.value);
    checkNames(page);
  };
  name.addEventListener("input", typed);
  name.addEventListener("compositionend", () => typed(null));
  return el("div", { class: "candidate" }, el("label", { class: "cand-head" }, box, " ", ...facts),
    el("span", { class: "dim cand-rule" }, ruleWhat(c.rule)),
    el("span", { class: "cand-name" }, el("label", { for: id }, "Rule name"), name),
    el("span", { class: "no cand-name-problem", id: why, "data-name-problem": c.interface, hidden: true }),
    warning);
}

/** The names shown, checked (model/networks.js's newRuleIDs): why each ticked one can't be, beneath it; Confirm only
 * when every one can. Nothing redrawn, so a name being typed keeps its caret. @param {Page} page */
function checkNames(page) {
  const t = page.store.trust, body = $("trust-body");
  const { problems } = newRuleIDs(t.proposal, t.names, page.store.state);
  for (const e of body.querySelectorAll("[data-name-problem]")) {
    const i = e.getAttribute("data-name-problem"), text = t.ticked.has(i) ? problems[i] || "" : "";
    e.textContent = text;
    e.hidden = !text;
    const input = body.querySelector('input[data-name="' + i + '"]');
    if (input) input.setAttribute("aria-invalid", text ? "true" : "false");
  }
  const confirm = body.querySelector('[data-key="trust-confirm"]');
  if (confirm) confirm.disabled = !canConfirm(page, problems);
}

/** Whether Confirm can go: a proposal that matches the boxes and would go through, and names that can be.
 * @param {Page} page @param {Record<string, string>} problems */
function canConfirm(page, problems) {
  const t = page.store.trust, p = t.proposal;
  return !t.loading && confirmable(p, t.ticked) && p.subnets.length > 0 && !Object.keys(problems).length;
}

/** Cancel and Confirm; Confirm only for a proposal that matches the boxes and would go through, with names that can be
 * (checkNames). @param {Page} page @param {any} body */
function drawActions(page, body) {
  const t = page.store.trust;
  const cancel = el("button", { type: "button" }, "Cancel");
  cancel.addEventListener("click", () => closeDialog(page, "trust-dialog"));
  const confirm = el("button", { type: "button", class: "primary", "data-key": "trust-confirm" }, "Trust these networks");
  confirm.disabled = !canConfirm(page, newRuleIDs(t.proposal, t.names, page.store.state).problems);
  confirm.addEventListener("click", () => confirmTrust(page, confirm));
  body.append(el("p", { class: "expose-actions" }, cancel, confirm));
}

/** @param {Page} page @param {any} button */
async function confirmTrust(page, button) {
  const t = page.store.trust, p = t.proposal, names = newRuleIDs(p, t.names, page.store.state);
  if (Object.keys(names.problems).length) return;
  const body = trustBody(p, names.ids);
  /** @type {string} */
  let words = "";
  const r = await ask(page, {
    key: "trust-confirm", control: button, say,
    waiting: "Trusting " + body.subnets.join(", ") + "…",
    call: () => page.api.trust(body.interfaces, body.subnets, body.ids),
    done: (x) => (words = x.body.message),
  });
  if (!r) return;
  if (r.ok) {
    closeDialog(page, "trust-dialog");
    page.say(words);
    return;
  }
  if (r.status === 409 && r.body && r.body.error === "changed") {
    await fetchProposal(page, askFor(p, t.ticked));
    say(sentence(r.body.message) + " What confirming does now is shown again.", true);
  }
}
