// @ts-check
// How the page words and formats what the daemon sends (docs/DESIGN.md 8): times, fingerprints, counts, a
// certificate's validity, how long a device's certificate has left, an API refusal, a request with no answer. Adapted
// from smgw's web/ui/lib/format.js: no policy, approver or prompt words. No DOM.

export const PRODUCT = "Secure Localhost Loophole";

const DAY = 86400000;

/** A time, in this browser's locale. @param {string | null | undefined} iso */
export const when = (iso) => (iso ? new Date(iso).toLocaleString() : "");

/** A day, in this browser's locale. @param {string | null | undefined} iso */
export const day = (iso) => (iso ? new Date(iso).toLocaleDateString() : "");

/** A time of day, in this browser's locale. @param {string | null | undefined} iso */
export const clock = (iso) => (iso ? new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "");

/** "DA 83 4C F5 …": hex in pairs, as a certificate viewer shows serials and keys. @param {string | null | undefined} hex */
export const pairs = (hex) => (hex || "").toUpperCase().replace(/(..)(?=.)/g, "$1 ");

/** "B8D2 B8D2 …": a SHA-256 in groups of four, as the setup window, the device pages and Settings show it.
 * @param {string | null | undefined} hex */
export const grouped = (hex) => (hex || "").toUpperCase().replace(/(....)(?=.)/g, "$1 ");

/** @param {number} n @param {string} one @param {string} many */
export const plural = (n, one, many) => n + " " + (n === 1 ? one : many);

/** "a", "a and b", "a, b and c". @param {string[]} items */
export function list(items) {
  if (items.length <= 1) return items.join("");
  return items.slice(0, -1).join(", ") + " and " + items[items.length - 1];
}

/** A clause as a sentence: a full stop if it has no mark of its own, and its first letter capital when its first word
 * is a plain word ("the page's token…"), not a name ("config.json…", "office-wifi…", "10.20.28.0/22…").
 * @param {string} s */
export function sentence(s) {
  const t = String(s || "").trim();
  if (!t) return "";
  const plain = /^[a-z]+(?:'[a-z]+)?[,:]?(?:\s|$)/.test(t);
  return (plain ? t.charAt(0).toUpperCase() + t.slice(1) : t) + (/[.!?:…]$/.test(t) ? "" : ".");
}

/** A count on a tree line: "6 · 2 SLL", or "–" for none. @param {number} n @param {number} [own] */
export const countText = (n, own) => (n ? n + (own ? " · " + own + " SLL" : "") : "–");

/** The same in words, for a line's label. @param {number} n @param {number} [own] */
export const countWords = (n, own) => (n ? plural(n, "socket", "sockets") + (own ? ", " + own + " of them its own" : "") : "nothing bound");

/** What's left of a certificate's validity, from the daemon's count. @param {{validity: {state: string, days_left: number}}} c */
export function untilText(c) {
  const n = c.validity.days_left;
  if (c.validity.state === "expired") return "expired " + plural(-n, "day", "days") + " ago";
  if (c.validity.state === "not-yet-valid") return "not valid yet";
  return n === 0 ? "less than a day left" : plural(n, "day", "days") + " left";
}

/** How long a device's certificate has left, worked out here from its `not_after` and this browser's clock (the state
 * holds no time of its own): `soon` within 30 days, `expired` after.
 * @param {string} notAfter @param {number} now @returns {{days: number, level: "ok" | "soon" | "expired", text: string}} */
export function expiry(notAfter, now) {
  const left = Date.parse(notAfter) - now;
  if (!(left > 0)) {
    const days = Math.floor(-left / DAY);
    return { days: -days, level: "expired", text: days ? "expired " + plural(days, "day", "days") + " ago" : "expired today" };
  }
  const days = Math.floor(left / DAY);
  return { days, level: left < 30 * DAY ? "soon" : "ok", text: days ? "expires in " + plural(days, "day", "days") : "expires today" };
}

/** A refusal in words: the daemon's message as a sentence, and its issues, each on its own.
 * @param {{status: number, body?: any}} r @returns {{text: string, issues: string[]}} */
export function explain(r) {
  const b = r.body || {};
  const text = b.message ? sentence(b.message) : "Refused (HTTP " + r.status + ").";
  return { text, issues: Array.isArray(b.issues) ? b.issues.map(String) : [] };
}

/** A request that got no answer that counts (the network failed, it timed out, the body wasn't JSON): what the page
 * says. @param {any} e */
export function noAnswer(e) {
  const why = e && e.name === "TimeoutError" ? "no answer in time" : (e && e.message) || String(e);
  return PRODUCT + " didn't answer (" + why + "). Whether anything changed, the page shows once it loads again.";
}
