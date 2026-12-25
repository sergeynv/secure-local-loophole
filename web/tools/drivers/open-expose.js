// A driver for the shot tool: open Expose on an app on 127.0.0.1, and say what the dialog shows. sockets/desk.json has
// no app to expose (each one on 127.0.0.1 is a service's already), so this adds one to the scan the page reads: vite on
// 127.0.0.1:5174, the page's own fetch wrapped to do it. Pass --height (900) so the modal sits where a window would show
// it. Adapted from smgw's web/tools/drivers/open-expose.js.
const fetched = window.fetch.bind(window);
window.fetch = async (url, init) => {
  const r = await fetched(url, init);
  if (!String(url).startsWith("/api/v1/sockets") || !r.ok) return r;
  const scan = await r.json();
  const lo = scan.groups.find((g) => g.key === "if:lo0").subgroups.find((s) => s.address === "127.0.0.1");
  lo.sockets.push({ address: "127.0.0.1", binding: "loopback", count: 1, family: "4", own: false, pinned: false, pid: 3101,
    port: 5174, process: "vite", proto: "tcp", expose: { action: "add" } });
  lo.count++;
  return new Response(JSON.stringify(scan), { status: 200, headers: { "Content-Type": "application/json" } });
};
document.getElementById("add-service").click();
await new Promise((done) => setTimeout(done, 500));
const button = document.querySelector('#sockets-tree [data-key="expose|127.0.0.1|5174"]');
if (button) button.click();
await new Promise((done) => setTimeout(done, 200));
const dialog = document.getElementById("expose-dialog");
return { opened: dialog.open, title: document.getElementById("expose-title").textContent,
  name: (document.querySelector("#expose-body input[name=name]") || {}).value,
  targets: [...dialog.querySelectorAll(".expose-target")].map((li) => li.textContent) };
