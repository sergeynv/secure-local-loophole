// A driver for the shot tool: open Expose on the app sockets/desk.json has on 127.0.0.1 that no service forwards to
// (vite on 5180), and say what the dialog shows. Pass --height (900) so the modal sits where a window would show it.
// Adapted from smgw's web/tools/drivers/open-expose.js.
document.getElementById("add-service").click();
await new Promise((done) => setTimeout(done, 500));
const button = document.querySelector('#sockets-tree [data-key="expose|127.0.0.1|5180"]');
if (button) button.click();
await new Promise((done) => setTimeout(done, 200));
const dialog = document.getElementById("expose-dialog");
return { opened: dialog.open, title: document.getElementById("expose-title").textContent,
  name: (document.querySelector("#expose-body input[name=name]") || {}).value,
  targets: [...dialog.querySelectorAll(".expose-target")].map((li) => li.textContent) };
