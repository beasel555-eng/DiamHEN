/* PhantomHEN live logger (14.05 probe copy).
 * Classic script: loads before the exploit module so it catches every line.
 * - local host: batches log lines and POSTs them to /ag_log
 * - static host: /ag_log 404s harmlessly; the on-page console still works.
 * - 14.05 probe: ALSO relays batches to a public ntfy topic so the log can
 *   be inspected remotely on a GitHub Pages run.
 */
(function () {
  "use strict";

  var ENDPOINT = "ag_log";
  var RELAY = "https://ntfy.sh/diamhen-1405-log-7q4m2v9c";
  var RELAY_ENABLED = (function () {
    try {
      var q = new URLSearchParams(location.search);
      return q.get("relay") !== "0";
    } catch (e) { return true; }
  })();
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

  var relayQueue = [];
  var relayBusy = false;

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
    var done = function (ok, drop) {
      sending = false;
      if (!ok && !drop) {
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
        .then(function (r) {
          var ok = !!r && (r.ok || r.status === 204);
          var drop = !!r && (r.status === 404 || r.status === 405);
          done(ok, drop);
        })
        .catch(function () { done(false, false); });
    } catch (e) {
      done(false, false);
    }
  }

  function flush() {
    if (sending || !queue.length) return;
    var batch = queue.splice(0, Math.min(120, queue.length));
    send(batch);
  }

  function relayPost(text, beacon) {
    if (!RELAY_ENABLED || !text) return false;
    try {
      if (beacon && navigator && navigator.sendBeacon) {
        if (navigator.sendBeacon(RELAY, text)) return true;
      }
    } catch (e) {}
    try {
      fetch(RELAY, {
        method: "POST",
        mode: "no-cors",
        body: text,
        keepalive: true,
        cache: "no-store",
      }).catch(function () {});
      return true;
    } catch (e) {
      return false;
    }
  }

  function relayChunks(finalFlush) {
    if (!RELAY_ENABLED || !relayQueue.length) return;
    var maxMessages = finalFlush ? 64 : 1;
    var sent = 0;
    while (relayQueue.length && sent < maxMessages) {
      var out = "";
      while (relayQueue.length) {
        var next = relayQueue[0];
        if (out && out.length + 1 + next.length > 3600) break;
        relayQueue.shift();
        out += (out ? "\n" : "") + (next.length > 3600 ? next.slice(0, 3600) : next);
      }
      if (!out) break;
      relayPost(out, finalFlush);
      sent++;
    }
  }

  function flushRelay(finalFlush) {
    if (finalFlush) {
      relayChunks(true);
      return;
    }
    if (relayBusy) return;
    relayBusy = true;
    try { relayChunks(false); } finally { relayBusy = false; }
  }

  function push(tag, detail) {
    seq++;
    var line = format(tag, detail);
    paint(line);
    queue.push(line);
    if (queue.length > 4000) queue.splice(0, queue.length - 4000);
    if (tag !== "OUT" && !(tag === "LOGGER" && detail && detail.indexOf("ready") >= 0 && seq < 3)) {
      relayQueue.push(line);
      if (relayQueue.length > 1500) relayQueue.splice(0, relayQueue.length - 1500);
    }
    return line;
  }

  window.PHLog = {
    session: SESSION,
    relay: RELAY,
    push: push,
    line: function () { return seq; },
    snapshot: function () { return queue.slice(); },
    flushRelay: function () { flushRelay(true); },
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
  setInterval(function () { flushRelay(false); }, 800);
  window.addEventListener("pagehide", function () { flush(); flushRelay(true); });
  window.addEventListener("beforeunload", function () { flush(); flushRelay(true); });

  push("LOGGER", "session=" + SESSION + " relay=" + (RELAY_ENABLED ? "on" : "off"));
})();
