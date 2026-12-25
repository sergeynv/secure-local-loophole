// A driver for the shot tool: Replace the CAs, with every subnet offered ticked but the last, and say what the dialog
// shows. Pass --height (900) so the modal sits where a window would show it. New in SLL.
document.getElementById("replace").click();
await new Promise((done) => setTimeout(done, 100));
const boxes = [...document.querySelectorAll("#replace-body input[type=checkbox]")];
for (const b of boxes.slice(0, -1)) { b.checked = true; b.dispatchEvent(new Event("change", { bubbles: true })); }
const dialog = document.getElementById("replace-dialog");
return { opened: dialog.open, options: [...dialog.querySelectorAll(".replace-option")].map((o) => o.textContent.trim()) };
