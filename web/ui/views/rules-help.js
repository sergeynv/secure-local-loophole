// @ts-check
// How trust rules work (docs/DESIGN.md 4, 8): the round ? beside the Network heading opens it. Its words are
// index.html's: they're the same for every Mac. New in SLL.

import { $ } from "../lib/dom.js";
import { control } from "./ask.js";
import { mountDialog, openDialog } from "./dialogs.js";

/** @param {import("../lib/store.js").Page} page */
export function mountRulesHelp(page) {
  mountDialog(page, "rules-help-dialog");
  const b = control(page, "rules-help", $("rules-help"));
  b.addEventListener("click", () => { openDialog(page, "rules-help-dialog", { key: "rules-help", el: b }); $("rules-help-close").focus(); });
}
