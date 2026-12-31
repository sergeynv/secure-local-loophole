// @ts-check
// How the page words and formats what the daemon sends (docs/DESIGN.md 8): dates and times, fingerprints (whole or
// short), counts, a certificate's validity, how long a device's certificate has left, when a device was last seen, an
// API refusal, a request with no answer. Adapted from smgw's web/ui/lib/format.js: no policy, approver or prompt
// words. No DOM.

export const PRODUCT = "Secure Localhost Loophole";

const DAY = 86400000, MINUTE = 60000;

/** A date or a time the daemon sent (an ISO 8601 string), or the page's clock (ms), or a Date.
 * @typedef {string | number | Date | null | undefined} Time */

/** @param {number} n @param {number} [width] */
const digits = (n, width = 2) => String(n).padStart(width, "0");

/** The one place the page turns a time into words: its day, DD/MM/YYYY, its time of day, 24-hour with no seconds, and
 * which local calendar day it's on, all in this browser's time zone and written out here, so its locale can't change
 * them. null for no time, or one that isn't. @param {Time} t */
export function local(t) {
  if (t === null || t === undefined || t === "") return null;
  const d = new Date(t);
  if (Number.isNaN(d.getTime())) return null;
  return {
    date: digits(d.getDate()) + "/" + digits(d.getMonth() + 1) + "/" + digits(d.getFullYear(), 4),
    time: digits(d.getHours()) + ":" + digits(d.getMinutes()),
    /** The local calendar day, counted in days: one apart from the day before and after, whatever the clocks did. */
    daynum: Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) / DAY,
  };
}

/** A day, "25/12/2026", or "" for none. @param {Time} t */
export const day = (t) => local(t)?.date ?? "";

/** A time of day, "07:23", or "". @param {Time} t */
export const clock = (t) => local(t)?.time ?? "";

/** A time, "25/12/2026, 16:03", or "". @param {Time} t */
export function when(t) {
  const l = local(t);
  return l ? l.date + ", " + l.time : "";
}

/** How many local calendar days `to` is after `from`: 1 for tomorrow, -1 for yesterday, whatever the hours.
 * @param {Time} from @param {Time} to */
export function daysBetween(from, to) {
  const a = local(from), b = local(to);
  return a && b ? b.daynum - a.daynum : NaN;
}

/** Whether `t` is within the hour before `now`: a device that connected then counts as in use. A time a little ahead
 * (the daemon read its clock after the page did) counts too. @param {Time} t @param {number} now */
export function recent(t, now) {
  if (!local(t)) return false;
  const ago = now - new Date(/** @type {any} */ (t)).getTime();
  return ago > -MINUTE && ago < 60 * MINUTE;
}

/** When a device was last seen, by this browser's clock: within the last hour "Just now", "14 minutes ago"; before that
 * "Today, 07:23", "Yesterday, 21:10" (the local calendar day's), else "25/12/2026, 16:03". @param {Time} t
 * @param {number} now */
export function seen(t, now) {
  const l = local(t), n = daysBetween(t, now);
  if (!l) return "";
  if (recent(t, now)) {
    const m = Math.floor((now - new Date(/** @type {any} */ (t)).getTime()) / MINUTE);
    return m < 1 ? "Just now" : plural(m, "minute", "minutes") + " ago";
  }
  return n === 0 ? "Today, " + l.time : n === 1 ? "Yesterday, " + l.time : l.date + ", " + l.time;
}

/** "DA 83 4C F5 …": hex in pairs, as a certificate viewer shows serials and keys. @param {string | null | undefined} hex */
export const pairs = (hex) => (hex || "").toUpperCase().replace(/(..)(?=.)/g, "$1 ");

/** "B8D2 B8D2 …": a SHA-256 in groups of four, as the setup window, the device pages and Settings show it.
 * @param {string | null | undefined} hex */
export const grouped = (hex) => (hex || "").toUpperCase().replace(/(....)(?=.)/g, "$1 ");

/** "41F7 41F7 … 41F7 41F7": a SHA-256's first two groups and its last two, the one way the page shortens one: every
 * certificate named in a card is a link with this text, and its pop-up has it whole. @param {string | null | undefined} hex */
export function shortSHA(hex) {
  const h = hex || "";
  return h.length > 16 ? grouped(h.slice(0, 8)) + " … " + grouped(h.slice(-8)) : grouped(h);
}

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
 * holds no time of its own), in local calendar days, so it agrees with its day beside it: "in 822 days", "in 1 day",
 * "today" (on its last day), "expired today", "expired 3 days ago". `soon` within 30 days, `expired` after.
 * @param {string} notAfter @param {number} now @returns {{days: number, level: "ok" | "soon" | "expired", text: string}} */
export function expiry(notAfter, now) {
  const left = Date.parse(notAfter) - now, days = daysBetween(now, notAfter);
  if (!(left > 0)) return { days, level: "expired", text: days ? "expired " + plural(-days, "day", "days") + " ago" : "expired today" };
  return { days, level: left < 30 * DAY ? "soon" : "ok", text: days ? "in " + plural(days, "day", "days") : "today" };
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
