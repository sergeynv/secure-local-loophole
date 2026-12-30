// @ts-check
// The enroll page's one script (docs/DESIGN.md 6). Copied from smgw's web/device/enroll.js, with SLL's CSRF header,
// the other CAs and the Mac's approval. It takes the code out of the URL's fragment and drops it from the address bar,
// proposes "iPad" or "iPhone" as the device's name, redeems the code with a same-origin POST, then polls the progress:
// it asks the user to approve the device in the Mac's setup window, and once the Mac has approved and made the profile,
// shows the Download link for this device's profile and the Mac's other CAs. After redemption the fragment holds the
// ticket instead, so a reload keeps the page. In a browser that isn't Safari, it does none of that: it shows Continue in
// Safari alone, a link that opens this page in Safari with the same code, which nothing has spent yet (docs/DESIGN.md
// 6): only Safari can use the device's certificate, and Chrome would fetch its one-time download twice.
"use strict";
(function () {
  // Any: the page holds every element its script reaches for, except the other CAs' section, which is there only
  // when the Mac has other CAs.
  /** @param {string} id @returns {any} */
  var $ = function (id) { return document.getElementById(id); };
  var show = function (id) { $(id).hidden = false; };
  var hide = function (id) { $(id).hidden = true; };
  var errors = ["wrong", "used", "expired", "closed", "busy", "failed", "network", "rejected", "not_approved"];
  var csrf = /** @type {string} */ (/** @type {Element} */ (document.querySelector('meta[name="sll-csrf"]')).getAttribute("content"));
  var hash = location.hash;
  history.replaceState(null, "", location.pathname);
  var code = (/^#c=([A-Za-z0-9_-]{22})$/.exec(hash) || [])[1] || null;
  var ticket = (/^#t=([A-Za-z0-9_-]{22})$/.exec(hash) || [])[1] || null;
  // iPadOS sends a Mac user agent: anything that isn't an iPhone is taken for an iPad.
  var model = /iPhone|iPod/.test(navigator.userAgent) ? "iPhone" : "iPad";

  // A browser that names itself in its user agent and isn't Safari: none can use an identity a profile installed (only
  // Safari may read it), and Chrome fetches a profile twice (its own web view, then a Safari view), so the one-time
  // download is spent before it arrives. Safari itself can't be named for sure (iPadOS sends a Mac user agent, and an
  // in-app browser looks like Safari), so the page looks for these instead; one that passes for Safari goes on.
  var others = [["CriOS", "Chrome"], ["FxiOS", "Firefox"], ["EdgiOS", "Edge"], ["OPT", "Opera"], ["OPiOS", "Opera"],
    ["DuckDuckGo", "DuckDuckGo"], ["GSA", "The Google app"]];
  var other = null;
  others.forEach(function (o) { if (!other && new RegExp("\\b" + o[0] + "/").test(navigator.userAgent)) other = o[1]; });
  if (other) {
    // Continue in Safari, alone: a tap on it (a script's would make the browser ask first) opens this page in Safari,
    // the code (or the ticket) in its fragment as here. Nothing is redeemed or fetched in this browser.
    hide("old");
    $("browser").textContent = other;
    $("toSafari").href = "x-safari-https://" + location.host + location.pathname
      + (code ? "#c=" + code : ticket ? "#t=" + ticket : "");
    show("safari");
    return;
  }
  var name = $("name");
  name.value = model;
  var polls = 0;

  function clearErrors() { errors.forEach(function (e) { hide("err-" + e); }); }
  function showError(kind) {
    clearErrors();
    show("err-" + (errors.indexOf(kind) >= 0 ? kind : "failed"));
  }

  function poll() {
    fetch("/enroll/status?t=" + ticket, { cache: "no-store", credentials: "same-origin", redirect: "error" })
      .then(function (r) {
        if (r.status === 404 || r.status === 410) {
          // Rejected or not approved on the Mac: say so; anything else, the setup has ended.
          return r.json().then(function (j) { return j && j.error; }, function () { return null; })
            .then(function (why) {
              hide("approval");
              if (why === "rejected" || why === "not_approved") showError(why);
              else if ($("done").hidden) showError("closed");
              return null;
            });
        }
        return r.json();
      })
      .then(function (s) {
        if (!s) return;
        if (s.ready || s.fetched) {
          hide("approval");
          show("download");
          var others = $("others");
          if (others) others.hidden = false;
        } else if (s.approved) {
          $("approvalText").textContent = "Approved on the Mac. Making this device's certificate…";
        }
        if (s.fetched) {
          hide("profile");
          $("progress").textContent = "Downloaded. Install it in Settings, then come back and tap Open home.";
          show("done");
        }
        if (s.installed) {
          $("progress").textContent = "Installed, and this device has signed in. You're all set.";
          return;
        }
        if (++polls < 300) setTimeout(poll, 2000);
      }, function () {
        if (++polls < 300) setTimeout(poll, 5000);
      });
  }

  function redeemed(t, profileName) {
    ticket = t;
    history.replaceState(null, "", location.pathname + "#t=" + t);
    hide("old"); hide("form"); hide("working"); clearErrors();
    $("profile").href = "/enroll/profile?t=" + t;
    if (profileName) $("profileName").textContent = profileName;
    show("approval");
    poll();
  }

  function redeem() {
    clearErrors(); hide("form"); show("working");
    fetch("/enroll/redeem", {
      method: "POST", cache: "no-store", credentials: "same-origin", redirect: "error",
      headers: { "Content-Type": "application/json", "X-SLL-CSRF": csrf },
      body: JSON.stringify({ code: code, name: name.value, model: model })
    })
      .then(function (r) {
        // The engine's own refusals are HTML pages, not JSON: they read as "failed", not as a network error.
        return r.json().then(function (j) { return { ok: r.ok, body: j }; },
          function () { return { ok: false, body: { error: "failed" } }; });
      })
      .then(function (res) {
        hide("working");
        if (res.ok && res.body.ticket) {
          code = null;
          redeemed(res.body.ticket, res.body.profile_name);
        } else {
          showError(res.body.error);
          if (res.body.error === "busy") show("form");
        }
      }, function () {
        hide("working");
        showError("network");
      });
  }

  $("form").addEventListener("submit", function (e) { e.preventDefault(); redeem(); });
  $("retry").addEventListener("click", function () { if (code) redeem(); });
  $("anyway").addEventListener("click", function () { hide("old"); show("form"); });
  $("recheck").addEventListener("click", function () {
    if (code) history.replaceState(null, "", location.pathname + "#c=" + code);
    location.reload();
  });

  if (ticket) return redeemed(ticket, null);
  if (!code) { hide("old"); show("nocode"); return; }
  if ($("old").hidden) show("form");
})();
