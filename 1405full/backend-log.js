/* DiamHEN 14.05 full-chain live relay (backend-log.js)
 * Loaded AFTER the page's inline UI wrapper. Chains window.plog so every tag
 * (including errors that __PMAP would otherwise drop) streams to the pinned
 * PC backend /ag_log endpoint in real time.
 */
(function () {
  "use strict";

  var BACKEND = "https://protocol-bicycle-contracts-pan.trycloudflare.com";
  var KEY = "37a312b8c0";
  var ENDPOINT = BACKEND + "/ag_log?key=" + encodeURIComponent(KEY);

  var SESSION = (function () {
    try {
      var s = sessionStorage.getItem("x1408s_live_session");
      if (!s) {
        s = Math.random().toString(36).slice(2, 8);
        sessionStorage.setItem("x1408s_live_session", s);
      }
      return s;
    } catch (e) {
      return "anon" + Math.floor(Math.random() * 1679616).toString(36);
    }
  })();

  var queue = [];
  var sending = false;
  var sentOk = 0;
  var sentErr = 0;
  var badge = null;

  function pad(n, w) {
    n = String(n);
    while (n.length < (w || 2)) n = "0" + n;
    return n;
  }
  function stamp() {
    var d = new Date();
    return pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds()) +
      "." + pad(d.getMilliseconds(), 3);
  }
  function fmt(tag, detail) {
    var d = (detail === undefined || detail === null || detail === "") ? "" : "  " + String(detail);
    return "[" + SESSION + "] " + stamp() + " " + String(tag == null ? "" : tag) + d;
  }
  function paint() {
    try {
      if (!badge && document.body) {
        badge = document.createElement("div");
        badge.id = "liveRelay";
        badge.style.cssText =
          "position:fixed;left:6px;bottom:6px;z-index:2147483647;" +
          "font:11px/1.3 monospace;color:#63F5C8;background:rgba(7,4,11,.88);" +
          "padding:2px 6px;border:1px solid rgba(99,245,200,.35);border-radius:4px;" +
          "pointer-events:none;max-width:94vw;white-space:nowrap;overflow:hidden;" +
          "text-overflow:ellipsis";
        document.body.appendChild(badge);
      }
      if (badge) {
        badge.textContent = "LIVE " + SESSION + " q=" + queue.length +
          " ok=" + sentOk + " err=" + sentErr;
      }
    } catch (e) {}
  }
  function enqueue(tag, detail) {
    var line = fmt(tag, detail);
    queue.push(line);
    if (queue.length > 2000) queue.splice(0, queue.length - 2000);
    paint();
    return line;
  }
  function post(batch, done) {
    var body = JSON.stringify({ session: SESSION, lines: batch });
    if (typeof fetch === "function") {
      try {
        fetch(ENDPOINT, {
          method: "POST",
          headers: { "Content-Type": "text/plain;charset=UTF-8" },
          body: body,
          mode: "cors",
          credentials: "omit",
          keepalive: true,
          cache: "no-store"
        }).then(function (r) {
          done(!!r && (r.ok || r.status === 200 || r.status === 204),
               !!r && (r.status === 404 || r.status === 405));
        }).catch(function () { done(false, false); });
        return;
      } catch (e) {}
    }
    try {
      var x = new XMLHttpRequest();
      x.open("POST", ENDPOINT, true);
      x.setRequestHeader("Content-Type", "text/plain;charset=UTF-8");
      x.onreadystatechange = function () {
        if (x.readyState !== 4) return;
        done(x.status >= 200 && x.status < 300, x.status === 404 || x.status === 405);
      };
      x.onerror = function () { done(false, false); };
      x.send(body);
    } catch (e) { done(false, false); }
  }
  function flush(final) {
    if (sending || !queue.length) return;
    sending = true;
    var batch = queue.splice(0, Math.min(final ? 120 : 40, queue.length));
    post(batch, function (ok, drop) {
      sending = false;
      if (ok) {
        sentOk += batch.length;
      } else if (!drop) {
        sentErr += 1;
        for (var i = batch.length - 1; i >= 0; i--) queue.unshift(batch[i]);
        if (queue.length > 2000) queue.splice(0, queue.length - 2000);
      }
      paint();
      if (queue.length && !final) flush(false);
    });
    paint();
  }
  function beaconFlush() {
    if (!queue.length) return;
    var batch = queue.splice(0, 120);
    var body = JSON.stringify({ session: SESSION, lines: batch });
    try {
      if (navigator.sendBeacon && navigator.sendBeacon(ENDPOINT, body)) {
        sentOk += batch.length;
        paint();
        return;
      }
    } catch (e) {}
    post(batch, function () {});
  }

  /* Chain the page's UI plog wrapper so every line reaches the backend. */
  var prevPlog = window.plog;
  window.plog = function (tag, detail) {
    try { enqueue(tag, detail); } catch (e) {}
    if (typeof prevPlog === "function") {
      try { prevPlog.call(this, tag, detail); } catch (e) {}
    }
    var t = String(tag || "");
    if (t === "X1408S-DONE" || t === "X1408S-RETRY") {
      try { flush(true); beaconFlush(); } catch (e) {}
    }
  };

  window.addEventListener("error", function (ev) {
    enqueue("LIVE-UNCAUGHT",
      (ev && ev.message ? ev.message : "error") +
      " @ " + (ev && ev.filename ? ev.filename : "?") +
      ":" + (ev && ev.lineno ? ev.lineno : "?"));
    flush(true);
  });
  window.addEventListener("unhandledrejection", function (ev) {
    var r = ev && ev.reason;
    enqueue("LIVE-REJECT", r && r.message ? r.message : String(r));
  });
  window.addEventListener("pagehide", function () { flush(true); beaconFlush(); });
  window.addEventListener("beforeunload", function () { flush(true); beaconFlush(); });

  try {
    var origErr = console && console.error;
    if (origErr) {
      console.error = function () {
        try {
          var parts = [];
          for (var i = 0; i < arguments.length; i++) parts.push(String(arguments[i]));
          enqueue("CONSOLE.ERROR", parts.join(" "));
        } catch (e) {}
        return origErr.apply(console, arguments);
      };
    }
  } catch (e) {}

  enqueue("LIVE-INIT", "ua=" + (navigator.userAgent || "?") + " href=" + (location.href || "?"));
  flush(false);
  setInterval(function () { flush(false); }, 300);
  paint();
})();
