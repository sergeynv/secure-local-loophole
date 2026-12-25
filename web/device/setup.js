// @ts-check
// The setup page's one script (docs/DESIGN.md 6). Copied from smgw's web/device/setup.js. It reads the code from the
// URL's fragment, which never crosses plain http, and waits for the CA's trust: it fetches the https probe every 2 s,
// and at once when the page comes back from Settings. A TLS failure is a network error; an answer means the trust is
// on. It then moves to the https enroll page, with the code still in the fragment.
"use strict";
(function () {
  // Any: the page holds every element its script reaches for.
  /** @param {string} id @returns {any} */
  var $ = function (id) { return document.getElementById(id); };
  var match = /^#c=([A-Za-z0-9_-]{22})$/.exec(location.hash);
  if (!match) {
    $("steps").hidden = true;
    $("nocode").hidden = false;
    return;
  }
  var code = match[1];
  var origin = "https://" + location.host;
  var done = false;
  var returned = false;
  var failures = 0;
  var timer = null;

  function stop() {
    done = true;
    if (timer !== null) clearInterval(timer);
  }

  function probe() {
    if (done) return;
    fetch(origin + "/setup/probe", { cache: "no-store", credentials: "omit", mode: "cors", redirect: "error" })
      .then(function (r) {
        if (done) return;
        if (r.ok) {
          stop();
          $("untrusted").hidden = true;
          $("status").textContent = "Trusted. Opening the next step…";
          location.replace(origin + "/enroll/#c=" + code);
        } else if (r.status === 410) {
          stop();
          $("steps").hidden = true;
          $("closed").hidden = false;
        }
      }, function () {
        failures += 1;
        if (returned && failures >= 2) $("untrusted").hidden = false;
      });
  }

  // Safari may keep a TLS failure until the page reloads; a reload keeps the fragment.
  $("check").addEventListener("click", function () { location.reload(); });
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState !== "visible") return;
    returned = true;
    failures = 0;
    probe();
  });
  timer = setInterval(probe, 2000);
  probe();
})();
