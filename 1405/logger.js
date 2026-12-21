/* PhantomHEN live logger.
 * Classic script: loads before the exploit module so it catches every line.
 * Batches log lines and POSTs them to /ag_log (the local host writes them to
 * phantomhen_live.log; live.html tails that file).  On a static host the POST
 * 404s harmlessly, so the on-page console still works.
 */
(function () {
  "use strict";

  var ENDPOINT = "ag_log";
  var SESSION = (function () {
    try {
      var s = sessionStorage.getItem("ph_session");
      if (!s) {
        s = Math.random().toString(36).slice(2, 8);
        sessionStorage.setItem("ph_session", s);
      }
      return s;
    } catch (e) {
      return "anon";
    }
  })();

  var queue = [];
  var sending = false;
  var seq = 0;

  function pad(n, w) {
    n = String(n);
    while (n.length < (w || 2)) n = "0" + n;
    return n;
  }

  function stamp() {
    var d = new Date();
    return (
      pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds()) +
      "." + pad(d.getMilliseconds(), 3)
    );
  }

  function format(tag, detail) {
    var d = detail == null || detail === "" ? "" : "  " + detail;
    return "[" + SESSION + "] " + stamp() + " " + tag + d;
  }

  function paint(text) {
    try {
      var panel = document.getElementById("phLive");
      if (!panel) return;
      panel.textContent += text + "\n";
      if (panel.textContent.length > 240000)
        panel.textContent = panel.textContent.slice(-180000);
      if (panel.dataset.autoscroll !== "0") panel.scrollTop = panel.scrollHeight;
    } catch (e) {}
  }

  function send(batch) {
    if (sending || !batch.length) return;
    sending = true;
    var url = ENDPOINT;
    var body = JSON.stringify({ session: SESSION, lines: batch });
    var done = function (ok) {
      sending = false;
      if (!ok) {
        // Put the batch back once; drop the oldest if the host is gone.
        for (var i = batch.length - 1; i >= 0; i--) queue.unshift(batch[i]);
        if (queue.length > 4000) queue.splice(0, queue.length - 4000);
      }
    };
    try {
      fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: body,
        credentials: "same-origin",
        keepalive: true,
        cache: "no-store",
      })
        .then(function (r) { done(!!r && (r.ok || r.status === 204)); })
        .catch(function () { done(false); });
    } catch (e) {
      done(false);
    }
  }

  function flush() {
    if (sending || !queue.length) return;
    var batch = queue.splice(0, Math.min(120, queue.length));
    send(batch);
  }

  function push(tag, detail) {
    seq++;
    var line = format(tag, detail);
    paint(line);
    queue.push(line);
    if (queue.length > 4000) queue.splice(0, queue.length - 4000);
    return line;
  }

  window.PHLog = {
    session: SESSION,
    push: push,
    line: function () { return seq; },
    snapshot: function () { return queue.slice(); },
  };

  // Mirror the on-page console too (jb-g.js already calls PHLog.push, this is
  // a safety net for anything that only writes to #out / console).
  try {
    var out = document.getElementById("out");
    if (out && window.MutationObserver) {
      var last = "";
      new MutationObserver(function () {
        var now = out.textContent || "";
        if (now.length > last.length && now.indexOf(last) === 0) {
          push("OUT", now.slice(last.length).trim());
        }
        last = now;
      }).observe(out, { childList: true, characterData: true, subtree: true });
    }
  } catch (eOut) {}

  ["log", "warn", "error"].forEach(function (key) {
    var orig = console[key];
    console[key] = function () {
      try {
        var parts = [];
        for (var i = 0; i < arguments.length; i++) {
          var a = arguments[i];
          if (typeof a === "string") parts.push(a);
          else {
            try { parts.push(JSON.stringify(a)); }
            catch (e) { parts.push(String(a)); }
          }
        }
        push("CONSOLE." + key.toUpperCase(), parts.join(" "));
      } catch (e) {}
      if (orig) return orig.apply(console, arguments);
    };
  });

  window.addEventListener("error", function (ev) {
    push(
      "UNCAUGHT",
      (ev && ev.message ? ev.message : "error") +
        " @ " + (ev && ev.filename ? ev.filename : "?") +
        ":" + (ev && ev.lineno ? ev.lineno : "?"),
    );
  });
  window.addEventListener("unhandledrejection", function (ev) {
    var r = ev && ev.reason;
    push("UNHANDLED", r && r.message ? r.message : String(r));
  });

  setInterval(flush, 220);
  window.addEventListener("pagehide", flush);
  window.addEventListener("beforeunload", flush);

  push("LOGGER", "session=" + SESSION + " ready");
})();
