// @ts-check
// The only module that speaks HTTP (docs/DESIGN.md 8): API v1 as web/api/v1/routes.json has it, over a transport (the
// browser's fetch, or a test's) and a timer for its deadlines. Adapted from smgw's web/ui/lib/api.js: SLL's routes, one
// action per request, no staging. The state is polled with its ETag: an unchanged state is a 304, and the page skips
// rendering. Every POST carries the page's CSRF token and a JSON body. Every request has a deadline and every answer
// must be JSON, so a caller always gets an answer or an error, never a wait without end.

/** @typedef {import("../../api/v1/types.js").State} State */
/** @typedef {import("../../api/v1/types.js").AddServiceRequest} AddServiceRequest */
/** @typedef {import("../../api/v1/types.js").ChangeServiceRequest} ChangeServiceRequest */
/** @typedef {(url: string, init?: RequestInit) => Promise<Response>} Transport */
/** Runs `task` once after `ms`; the function it returns cancels it. @typedef {(ms: number, task: () => void) => () => void} After */
/** An answer: whether it's 2xx, its status, its JSON body. @typedef {{ok: boolean, status: number, body: any}} Reply */

export const V1 = "/api/v1";
/** The API this page speaks: routes.json's `api`. */
export const API = { major: 1, minor: 0 };
/** The daemon answers a GET within 30 s and a POST within 150 s (503 timeout after that): a little more here. Adding a
 * device waits for the setup app's Touch ID, up to two minutes. */
export const GET_DEADLINE = 35000;
export const POST_DEADLINE = 160000;

/** A certificate's JSON, taken apart: also a real link, so a modified click opens it in a tab. @param {string} id */
export const certificateURL = (id) => V1 + "/certificates/" + id;

/** A certificate's PEM, as a download. @param {string} id */
export const pemURL = (id) => certificateURL(id) + "/pem";

/** @param {string} s */
const seg = (s) => encodeURIComponent(s);

/** @param {{csrf: string, transport: Transport, after: After}} options */
export function createAPI({ csrf, transport, after }) {
  /** The transport, raced against the deadline, which also aborts it; `init.signal` aborts it too.
   * @param {string} path @param {RequestInit} init @param {number} ms @returns {Promise<Response>} */
  async function send(path, init, ms) {
    const ctl = new AbortController();
    const outer = init.signal;
    if (outer) {
      if (outer.aborted) ctl.abort(outer.reason);
      else outer.addEventListener("abort", () => ctl.abort(outer.reason), { once: true });
    }
    let cancel = () => {};
    /** @type {Promise<never>} */
    const deadline = new Promise((_, reject) => {
      cancel = after(ms, () => {
        const e = new Error("no answer within " + Math.round(ms / 1000) + " s");
        e.name = "TimeoutError";
        ctl.abort(e);
        reject(e);
      });
    });
    try {
      return await Promise.race([transport(V1 + path, { ...init, cache: "no-store", signal: ctl.signal }), deadline]);
    } finally {
      cancel();
    }
  }

  /** The answer's JSON object; anything else throws. @param {Response} r */
  async function json(r) {
    const text = await r.text();
    let v;
    try { v = JSON.parse(text); } catch (_) { v = undefined; }
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("the answer isn't JSON (HTTP " + r.status + ")");
    return v;
  }

  /** @param {string} path @param {AbortSignal} [signal] @returns {Promise<Reply>} */
  async function get(path, signal) {
    const r = await send(path, { signal }, GET_DEADLINE);
    return { ok: r.ok, status: r.status, body: await json(r) };
  }

  /** @param {string} path @param {object} body @returns {Promise<Reply>} */
  async function post(path, body) {
    const r = await send(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-SLL-CSRF": csrf },
      body: JSON.stringify(body),
    }, POST_DEADLINE);
    return { ok: r.ok, status: r.status, body: await json(r) };
  }

  return {
    /** The state, unless it's the one `etag` names (a 304: null). An answer that isn't the state throws.
     * @param {string | null} etag @returns {Promise<{state: State, etag: string | null} | null>} */
    async state(etag) {
      const r = await send("/state", { headers: etag ? { "If-None-Match": etag } : {} }, GET_DEADLINE);
      if (r.status === 304) return null;
      const body = await json(r);
      if (!r.ok) throw new Error(body.message || "HTTP " + r.status);
      return { state: body, etag: r.headers.get("ETag") };
    },
    /** @param {number} n */
    log: (n) => get("/log?n=" + n),
    /** Scans the listening sockets now: the sockets pop-up asks while it's open, and the Services' Program column at
     * load, after a service changed and on Scan again; never the poll. @param {AbortSignal} [signal] */
    sockets: (signal) => get("/sockets", signal),
    /** What Trust a network would do for these interfaces; null for every one that can be trusted.
     * @param {string[] | null} interfaces @param {AbortSignal} [signal] */
    proposal: (interfaces, signal) =>
      get("/networks/proposal" + (interfaces ? "?interfaces=" + interfaces.map(seg).join(",") : ""), signal),
    /** @param {string} id */
    certificate: (id) => get("/certificates/" + seg(id)),

    /** The interfaces and subnets the proposal showed, and the name (id) chosen for each new rule, by interface.
     * @param {string[]} interfaces @param {string[]} subnets @param {Record<string, string>} [ids] */
    trust: (interfaces, subnets, ids) => post("/networks/trust", ids ? { interfaces, subnets, ids } : { interfaces, subnets }),
    /** @param {string} id */
    removeRule: (id) => post("/networks/" + seg(id) + "/remove", {}),
    /** A rule's new id: 422 for one that can't be an id or is its own, 409 for another rule's.
     * @param {string} id @param {string} newID */
    renameRule: (id, newID) => post("/networks/" + seg(id) + "/rename", { id: newID }),
    /** SLL on or off on one interface its rule trusts now; the trust itself doesn't change. 409 when that interface isn't
     * on this rule any more. @param {string} id @param {string} bsd @param {boolean} on */
    switchInterface: (id, bsd, on) => post("/networks/" + seg(id) + "/sll", { interface: bsd, on }),
    /** @param {string[]} subnets */
    replaceCAs: (subnets) => post("/cas/replace", { subnets }),
    /** @param {number} n */
    removeCA: (n) => post("/cas/" + n + "/remove", {}),
    /** @param {AddServiceRequest} body */
    addService: (body) => post("/services", body),
    /** @param {string} id @param {ChangeServiceRequest} change */
    changeService: (id, change) => post("/services/" + seg(id), change),
    /** @param {string} id */
    removeService: (id) => post("/services/" + seg(id) + "/remove", {}),
    setup: () => post("/setup", {}),
    cancelSetup: () => post("/setup/cancel", {}),
    /** @param {string} id */
    removeDevice: (id) => post("/devices/" + seg(id) + "/remove", {}),
    /** @param {string} id @param {string} name */
    renameDevice: (id, name) => post("/devices/" + seg(id) + "/name", { name }),
    /** Asks macOS for Location (its prompt, on the Mac's screen), while a Wi-Fi network's name is hidden. */
    requestLocation: () => post("/location/request", {}),
  };
}

/** @typedef {ReturnType<typeof createAPI>} APIClient */
