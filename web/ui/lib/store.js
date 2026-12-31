// @ts-check
// The page's state (docs/DESIGN.md 8): the last /api/v1/state and its ETag, and the page's own state, which no poll
// touches: the controls as last drawn and the actions running, each dialog with its opener, the sockets pop-up's scan
// and folds, the Program column's scan, the trust dialog's proposal and names, a device's rename. Adapted from smgw's web/ui/lib/store.js: no staging, grid, approver or
// builds. One store per page: the views get it, with the API and the page's own actions, as `page`.

export function createStore() {
  return {
    /** The last state the daemon sent (types.d.ts's State), and its ETag, kept once it rendered. @type {any} */
    state: null,
    /** @type {string | null} */
    etag: null,

    /** Every control drawn, by its key ("service-on|notes", "cert|ca|ca-…"): a render redraws them, and focus, a
     * dialog's opener and an action's busy state find the current one by its key. @type {Map<string, any>} */
    controls: new Map(),
    /** The keys of the actions running: their controls stay disabled, even when a render redraws them.
     * @type {Set<string>} */
    busy: new Set(),

    /** Each dialog by its id: open or not, what opened it, what runs when it closes (views/dialogs.js).
     * @type {Record<string, {open: boolean, opener: Opener | null, onClose?: () => void}>} */
    dialogs: {},
    /** The certificate dialog's newest request: an older answer still in flight is dropped. */
    certRequest: 0,

    // The sockets pop-up: it scans only while it's open (every 3 s), and drops an answer that arrives after it closed or
    // after a newer scan started. Its tree's folds stay as they were across scans and reopenings: a group by its key
    // ("wildcard", "if:lo0"), an address by its group's and its own ("if:lo0|127.0.0.1"). Loopback starts open, where
    // the apps to expose are.
    sockets: {
      open: false,
      seq: 0,
      /** Stops the 3-second timer. @type {(() => void) | null} */
      stop: null,
      /** Aborts the scan in flight. @type {AbortController | null} */
      inflight: null,
      /** The last scan's JSON text, so an unchanged scan doesn't redraw the tree. @type {string | null} */
      text: null,
      /** The last scan (types.d.ts's Sockets). @type {any} */
      data: null,
      /** @type {Set<string>} */
      openKeys: new Set(["if:lo0", "if:lo0|127.0.0.1"]),
      // The tree as last drawn, in document order: each node's key, <li>, line, group of children (when it has some)
      // and parent; and the key of the node Tab lands on (a roving tabindex, as the WAI-ARIA tree pattern has it).
      tree: {
        /** @type {TreeNode[]} */
        nodes: [],
        /** @type {Map<string, TreeNode>} */
        byKey: new Map(),
        /** @type {Map<Element, TreeNode>} */
        byItem: new Map(),
        /** @type {string | null} */
        current: null,
      },
    },

    // The Services table's Program column (views/processes.js): the last scan the page asked for itself, at load, after
    // a service changed and on Scan again, never on the poll; when it was read, by the page's clock; why the newest one
    // failed, if it did. A newer scan aborts the one out, and that one's answer is dropped.
    processes: {
      seq: 0,
      /** @type {AbortController | null} */
      inflight: null,
      /** The last scan (types.d.ts's Sockets). @type {any} */
      data: null,
      /** When it was read (ms). @type {number | null} */
      at: null,
      /** @type {string | null} */
      failed: null,
    },

    /** What the Edit dialogs are open on: a service's id, a rule's. @type {{service: string | null, rule: string | null}} */
    editing: { service: null, rule: null },

    // The trust dialog: the newest proposal asked for (an older one still in flight is dropped), the interfaces ticked,
    // and the names typed for their rules, by interface (the rest are the proposal's): kept while it's open, whatever
    // proposal comes.
    trust: {
      seq: 0,
      /** @type {any} */
      proposal: null,
      loading: false,
      /** @type {Set<string>} */
      ticked: new Set(),
      /** @type {Map<string, string>} */
      names: new Map(),
    },

    /** The rename the Rename dialog is open for (views/rename-dialog.js), or null.
     * @type {import("../views/rename-dialog.js").Rename | null} */
    rename: null,
  };
}

/** @typedef {{key: string, li: any, line: any, parent: TreeNode | null, level: number, group: any}} TreeNode */
/** What opened a dialog: the control's key, and the element itself. @typedef {{key: string | null, el: any}} Opener */
/** @typedef {ReturnType<typeof createStore>} Store */

/** What the page runs on: how it speaks HTTP, how it repeats a task (the function returned stops it), how it runs one
 * later (the function returned cancels it), and what time it is.
 * @typedef {{transport: import("./api.js").Transport, every: (ms: number, task: () => void) => () => void,
 *   after: import("./api.js").After, now: () => number}} Env */

/** What every view gets: the store, the API, the environment, and the page's own actions: `say` (the message line),
 * `load` (the state, now), `render` (every view, from the last state).
 * @typedef {{store: Store, api: import("./api.js").APIClient, env: Env,
 *   say: (text?: string, isError?: boolean, issues?: string[]) => void, load: () => Promise<void>, render: () => void}} Page */
