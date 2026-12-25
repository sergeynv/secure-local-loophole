// @ts-check
// The DOM tier's environment: happy-dom, a dev dependency. Without it (no `npm ci` yet) the DOM tests skip, saying why,
// and the model and contract tests still run. One window per test: its document, Node and FormData become the globals
// the page's modules use, and the test puts them back when it closes the window. Copied from smgw's
// web/test/lib/dom-env.js.

/** @type {any} */
let HappyDOM = null;
try {
  HappyDOM = await import("happy-dom");
} catch (_) {
  HappyDOM = null;
}

/** A test's `skip`: false, or why. */
export const SKIP = HappyDOM ? false : "happy-dom isn't installed: run npm ci --ignore-scripts in web/";

/** Settle: the page's promises and the transport's answers, a macrotask at a time. */
export async function settle(turns = 12) {
  for (let i = 0; i < turns; i++) await new Promise((done) => setImmediate(done));
}

/** A window at `url` with `html` as its document, its globals installed. Nothing is fetched, run or navigated to:
 * the page's scripts are the test's imports. @param {string} url @param {string} html @param {Record<string, any>} [extra]
 * @returns {{window: any, document: any, close: () => Promise<void>}} */
export function openWindow(url, html, extra = {}) {
  const window = new HappyDOM.Window({
    url,
    settings: {
      disableJavaScriptFileLoading: true,
      disableCSSFileLoading: true,
      navigation: { disableMainFrameNavigation: true, disableChildFrameNavigation: true, disableChildPageNavigation: true,
        disableFallbackToSetURL: true },
    },
  });
  const document = window.document;
  const inner = /<html[^>]*>([\s\S]*)<\/html>/i.exec(html);
  document.documentElement.innerHTML = inner ? inner[1] : html;
  const globals = { window, document, Node: window.Node, FormData: window.FormData, ...extra };
  /** @type {Record<string, PropertyDescriptor | undefined>} */
  const saved = {};
  for (const [k, v] of Object.entries(globals)) {
    saved[k] = Object.getOwnPropertyDescriptor(globalThis, k);
    Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true, enumerable: false });
  }
  return {
    window, document,
    async close() {
      for (const [k, d] of Object.entries(saved)) {
        if (d) Object.defineProperty(globalThis, k, d); else delete (/** @type {any} */ (globalThis))[k];
      }
      await window.happyDOM.close();
    },
  };
}

/** A key pressed on `target`, bubbling, as the browser sends it. @param {any} window @param {any} target @param {string} key */
export function press(window, target, key) {
  const e = new window.KeyboardEvent("keydown", { key, bubbles: true, cancelable: true });
  target.dispatchEvent(e);
  return e;
}

/** A click, with modifier keys if given, bubbling; returns the event (its defaultPrevented says what the page did).
 * @param {any} window @param {any} target @param {Record<string, any>} [init] */
export function click(window, target, init = {}) {
  const e = new window.MouseEvent("click", { bubbles: true, cancelable: true, ...init });
  target.dispatchEvent(e);
  return e;
}
