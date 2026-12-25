// @ts-check
// The admin page's entry, index.html's one script (docs/DESIGN.md 8): the page on this browser's fetch, timers and
// clock. Adapted from smgw's web/ui/main.js: timers that can be stopped, for the sockets pop-up, and the deadlines.

import { boot } from "./app.js";

boot({
  transport: (url, init) => fetch(url, init),
  every: (ms, task) => { const id = setInterval(task, ms); return () => clearInterval(id); },
  after: (ms, task) => { const id = setTimeout(task, ms); return () => clearTimeout(id); },
  now: () => Date.now(),
});
