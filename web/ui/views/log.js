// @ts-check
// The log (docs/DESIGN.md 10): its last 200 lines, in a fold, fetched each time it's opened. It holds no secrets.
// Adapted from smgw's web/ui/views/log.js: a fold instead of a button, and a failure said in it.

import { $ } from "../lib/dom.js";
import { explain, noAnswer } from "../lib/format.js";

/** @typedef {import("../lib/store.js").Page} Page */

export const LOG_LINES = 200;

/** @param {Page} page */
export function mountLog(page) {
  const fold = $("log-fold"), pre = $("log"), word = $("log-word");
  let seq = 0;
  fold.addEventListener("toggle", async () => {
    word.textContent = fold.open ? "Hide" : "Show";
    if (!fold.open) return;
    const mine = ++seq;
    pre.textContent = "Loading…";
    let text;
    try {
      const r = await page.api.log(LOG_LINES);
      text = r.ok ? (r.body.lines || []).join("\n") || "The log is empty." : explain(r).text;
    } catch (e) {
      text = noAnswer(e);
    }
    if (mine === seq) pre.textContent = text;
  });
}
