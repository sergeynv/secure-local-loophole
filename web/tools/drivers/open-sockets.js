// A driver for the shot tool: Add a service, which opens the sockets pop-up and scans; wait for the scan, and say what
// the tree shows. Pass --height (900) so the modal sits where a window would show it. Adapted from smgw's
// web/tools/drivers/unfold-all.js.
document.getElementById("add-service").click();
await new Promise((done) => setTimeout(done, 500));
const dialog = document.getElementById("sockets-dialog");
return { opened: dialog.open, status: document.getElementById("sockets-status").textContent,
  top: [...document.querySelectorAll("#sockets-tree > li")].map((li) => li.getAttribute("data-row") + " " + (li.getAttribute("aria-expanded") || "-")),
  lines: document.querySelectorAll("#sockets-tree [role=treeitem]").length };
