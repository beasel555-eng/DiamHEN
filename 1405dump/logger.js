/* DiamHEN live logger.
 * Classic script: loads before the exploit module so it catches every line.
 * - local host: batches log lines and POSTs them to /ag_log
 *   (server.py writes diamhen_live.log; live.html tails that file).
 * - static host: /ag_log 404s harmlessly; the on-page console still works.
 * - relay: ALSO mirrors batches to a public ntfy topic + webhook.site so a
 *   console run can be watched remotely. Defaults ON for a 14.05 run (UA or
 *   ?fw=14.05/1405, or ?relay=1); OFF for 14.04/14.02 unless ?relay=1.
 *   ?relay=0 always disables it.
 */
(function () {
  "use strict";

  var ENDPOINT = "ag_log";
  // Static GitHub Pages has no /ag_log route: mirror batches to the pinned
  // tunnel backend (same key/format server.py expects) using a CORS-simple
  // text/plain POST so old PS4 WebKit skips the OPTIONS preflight.
  var REMOTE_BACKEND = /(^|\.)github\.io$/i.test(location.hostname)
    ? "https://documented-specification-hook-social.trycloudflare.com" : "";
  var REMOTE_KEY = "37a312b8c0";
  var RELAY = "https://ntfy.sh/diamhen-1405-log-7q4m2v9c";
  var RELAY_WH = "https://webhook.site/5bf075e3-83c3-4e77-909e-eb63b03cca11";
  var RELAY_GET = RELAY + "/publish?message=";
  var RELAY_ENABLED = (function () {
    try {
      if (REMOTE_BACKEND) return false;
      var q = new URLSearchParams(location.search);
      var rp = q.get("relay");
      if (rp === "0") return false;
      if (rp === "1") return true;
      var fw = (q.get("fw") || q.get("fwv") || q.get("firmware") || "").toLowerCase();
      if (fw === "14.05" || fw === "1405") return true;
      if (fw) return false;
      return /PlayStation\s+4[\/ ]14\.05(?![0-9])/i.test(navigator.userAgent || "");
    } catch (e) { return false; }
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
  var relayStats = {
    post: 0, postErr: 0, img: 0, wh: 0, whErr: 0, beacon: 0, lastErr: "",
  };
  var relayEl = null;

  function showRelayStatus() {
    try {
      if (!relayEl && document.body) {
        relayEl = document.createElement("div");
        relayEl.id = "phRelay";
        relayEl.style.cssText =
          "position:fixed;left:6px;bottom:6px;z-index:2147483647;" +
          "font:11px/1.3 monospace;color:#C9A6FF;background:rgba(10,6,20,.88);" +
          "padding:2px 6px;border:1px solid rgba(139,63,232,.45);border-radius:4px;max-width:96vw;" +
          "white-space:pre-wrap;pointer-events:none";
        document.body.appendChild(relayEl);
      }
      if (relayEl) {
        relayEl.textContent =
          "RELAY q=" + relayQueue.length +
          " post=" + relayStats.post + "/e" + relayStats.postErr +
          " img=" + relayStats.img +
          " wh=" + relayStats.wh + "/e" + relayStats.whErr +
          " bc=" + relayStats.beacon +
          (relayStats.lastErr
            ? " " + String(relayStats.lastErr).slice(0, 60)
            : "");
      }
    } catch (e) {}
  }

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
    var remote = !!REMOTE_BACKEND;
    var url = remote
      ? REMOTE_BACKEND + "/ag_log?key=" + encodeURIComponent(REMOTE_KEY)
      : ENDPOINT;
    var body = JSON.stringify({ session: SESSION, lines: batch });
    var done = function (ok, drop) {
      sending = false;
      if (!ok && !drop) {
        // Put the batch back once; drop the oldest if the host is gone.
        for (var i = batch.length - 1; i >= 0; i--) queue.unshift(batch[i]);
        if (queue.length > 4000) queue.splice(0, queue.length - 4000);
      }
    };
    try {
      fetch(url, {
        method: "POST",
        headers: { "Content-Type": "text/plain;charset=UTF-8" },
        body: body,
        mode: remote ? "cors" : "same-origin",
        credentials: remote ? "omit" : "same-origin",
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

  function relayImgLine(line) {
    try {
      var step = 900;
      for (var i = 0; i < line.length; i += step) {
        var part = line.slice(i, i + step);
        var img = new Image();
        img.onload = img.onerror = function () {};
        img.src = RELAY_GET + encodeURIComponent(part);
        relayStats.img++;
      }
    } catch (e) {
      relayStats.lastErr = "img:" + (e && e.name ? e.name : "err");
    }
  }

  function relayFetchPost(url, text, okKey, errKey) {
    if (typeof fetch !== "function") return false;
    try {
      fetch(url, {
        method: "POST",
        mode: "no-cors",
        body: text,
        keepalive: true,
        cache: "no-store",
      })
        .then(function () {
          relayStats[okKey]++;
          showRelayStatus();
        })
        .catch(function (e) {
          relayStats[errKey]++;
          if (!relayStats.lastErr) {
            relayStats.lastErr = "f:" + (e && e.name ? e.name : "err");
          }
          showRelayStatus();
        });
      return true;
    } catch (e) {
      relayStats[errKey]++;
      relayStats.lastErr = "f0:" + (e && e.name ? e.name : "err");
      return false;
    }
  }

  function relayPost(text, beacon) {
    if (!RELAY_ENABLED || !text) return false;
    var sent = false;
    if (beacon && navigator && navigator.sendBeacon) {
      try {
        if (navigator.sendBeacon(RELAY, text)) {
          relayStats.beacon++;
          sent = true;
        }
      } catch (e) {}
      try {
        if (navigator.sendBeacon(RELAY_WH, text)) {
          relayStats.beacon++;
          sent = true;
        }
      } catch (e) {}
    }
    if (relayFetchPost(RELAY, text, "post", "postErr")) sent = true;
    if (relayFetchPost(RELAY_WH, text, "wh", "whErr")) sent = true;
    var parts = text.split("\n");
    for (var i = 0; i < parts.length; i++) {
      if (parts[i]) relayImgLine(parts[i]);
    }
    showRelayStatus();
    return sent;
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

  function markLogging() {
    try {
      if (document.documentElement) document.documentElement.classList.add("logging");
    } catch (e) {}
  }

  function push(tag, detail) {
    seq++;
    var line = format(tag, detail);
    paint(line);
    queue.push(line);
    if (queue.length > 4000) queue.splice(0, queue.length - 4000);
    var isInit = tag === "LOGGER" && detail && detail.indexOf("ready") >= 0 && seq < 3;
    if (tag !== "OUT" && !isInit) {
      markLogging();
      relayQueue.push(line);
      if (relayQueue.length > 1500) relayQueue.splice(0, relayQueue.length - 1500);
    }
    return line;
  }

  window.PHLog = {
    session: SESSION,
    relay: RELAY_ENABLED ? RELAY : "",
    relayWh: RELAY_ENABLED ? RELAY_WH : "",
    relayStats: relayStats,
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
  if (RELAY_ENABLED) setInterval(function () { flushRelay(false); }, 800);
  window.addEventListener("pagehide", function () { flush(); if (RELAY_ENABLED) flushRelay(true); });
  window.addEventListener("beforeunload", function () { flush(); if (RELAY_ENABLED) flushRelay(true); });

  push("LOGGER", "session=" + SESSION + " relay=" + (RELAY_ENABLED ? "on" : "off") + " ready");
})();
