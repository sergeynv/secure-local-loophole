// A driver for the shot tool: open the first CA's certificate from its fingerprint, wait for its details, and say what
// the dialog shows. Pass --height (900) so the modal sits where a window would show it. Adapted from smgw's
// web/tools/drivers/open-certificate.js.
const link = document.querySelector("#cas a.cert-link");
if (link) link.click();
await new Promise((done) => setTimeout(done, 400));
const dialog = document.getElementById("cert-dialog");
return { opened: dialog.open, title: document.getElementById("cert-title").textContent,
  sections: [...dialog.querySelectorAll("h3")].map((h) => h.textContent) };
