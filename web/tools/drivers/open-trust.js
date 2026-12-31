// A driver for the shot tool: Trust a network, which fetches the proposal (--proposal NAME, new-ca by default); wait for
// it, and say what the dialog shows. Pass --height (900) so the modal sits where a window would show it. New in SLL.
document.getElementById("trust").click();
await new Promise((done) => setTimeout(done, 400));
const dialog = document.getElementById("trust-dialog");
return { opened: dialog.open,
  candidates: [...dialog.querySelectorAll(".candidate")].map((c) => c.textContent.replace(/\s+/g, " ").trim()),
  notes: [...dialog.querySelectorAll(".trust-notes p")].map((p) => p.textContent),
  refusal: (dialog.querySelector(".refusal") || {}).textContent || null };
