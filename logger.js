/* DiamHEN public link activity logger (ES5, old-WebKit safe).
 * Silent: no UI, no visible console. Batches lines and POSTs them as
 * text/plain to /ag_log (same-origin on the local server, pinned tunnel on
 * GitHub Pages) so the owner can review activity in the admin panel or on
 * the owner-only live.html page after signing in with the admin key.
 * Exposes window.DMHLog.push(tag, detail) for the landing page buttons.
 */
(function () {
  "use strict";

  if (window.DMHLog) return;

  var PINNED_BACKEND = "https://documented-specification-hook-social.trycloudflare.com";
  var KEY = "37a312b8c0";
  var ON_GITHUB = /(^|\.)github\.io$/i.test(location.hostname || "");
  var URL = (ON_GITHUB ? PINNED_BACKEND : "") +
    "/ag_log?key=" + encodeURIComponent(KEY);

  var CID_KEY = "dmh_console_id";
  var COOKIE_KEY = "dmh_cid";
  var SESSION_KEY = "dmh_log_session";
  var FLUSH_MS = 300;
  var RETRY_MS = 5000;
  var MAX_QUEUE = 400;
  var MAX_BATCH = 40;
  var XHR_TIMEOUT_MS = 8000;

  var queue = [];
  var sending = false;
  var retryAt = 0;
  var seq = 0;

  function randHex(n) {
    var out = "";
    var i, b;
    try {
      if (window.crypto && window.crypto.getRandomValues && window.Uint8Array) {
        var arr = new Uint8Array(n);
        window.crypto.getRandomValues(arr);
        for (i = 0; i < arr.length; i++) {
          b = arr[i].toString(16);
          out += b.length < 2 ? "0" + b : b;
        }
        return out.slice(0, n);
      }
    } catch (e) {}
    var chars = "0123456789abcdef";
    for (i = 0; i < n; i++) {
      out += chars.charAt(Math.floor(Math.random() * 16));
    }
    return out;
  }

  function makeCid() {
    return "DMH-" + randHex(12).toUpperCase();
  }

  function cleanCid(v) {
    return String(v == null ? "" : v)
      .replace(/[^A-Za-z0-9._:-]/g, "")
      .slice(0, 64);
  }

  function cookieGet(name) {
    try {
      var parts = String(document.cookie || "").split(";");
      var i, p, eq;
      for (i = 0; i < parts.length; i++) {
        p = parts[i].replace(/^\s+|\s+$/g, "");
        eq = p.indexOf("=");
        if (eq > 0 && p.slice(0, eq) === name) {
          return decodeURIComponent(p.slice(eq + 1));
        }
      }
    } catch (e) {}
    return "";
  }

  function cookieSet(name, value) {
    try {
      var d = new Date();
      d.setTime(d.getTime() + 365 * 24 * 60 * 60 * 1000);
      document.cookie = encodeURIComponent(name) + "=" +
        encodeURIComponent(value) + "; expires=" + d.toUTCString() +
        "; path=/; SameSite=Lax";
    } catch (e) {}
  }

  function getCid() {
    try {
      if (window.__DMH_GUARD && window.__DMH_GUARD.cid) {
        return cleanCid(window.__DMH_GUARD.cid);
      }
    } catch (e) {}
    var c = "";
    try { c = localStorage.getItem(CID_KEY) || ""; } catch (e) { c = ""; }
    if (!c) c = cookieGet(COOKIE_KEY);
    c = cleanCid(c);
    if (!c) c = makeCid();
    try { localStorage.setItem(CID_KEY, c); } catch (e) {}
    cookieSet(COOKIE_KEY, c);
    return c;
  }

  function getSession() {
    try {
      var s = sessionStorage.getItem(SESSION_KEY);
      if (!s) {
        s = randHex(6);
        sessionStorage.setItem(SESSION_KEY, s);
      }
      return s;
    } catch (e) {
      return "anon";
    }
  }

  function pad(n, w) {
    n = String(n);
    while (n.length < (w || 2)) n = "0" + n;
    return n;
  }

  var cid = "";
  try { cid = getCid(); } catch (e) { cid = makeCid(); }
  var session = getSession();

  function stamp() {
    var d = new Date();
    try {
      return d.toISOString();
    } catch (e) {
      return String(d.getTime());
    }
  }

  function redact(s) {
    return String(s == null ? "" : s)
      .replace(/([?&](?:key|ak)=)[^&#\s]+/gi, "$1***");
  }

  function clip(s, max) {
    s = redact(s);
    return s.length > max ? s.slice(0, max) : s;
  }

  function format(tag, detail) {
    var t = clip(tag == null ? "" : tag, 60).replace(/\s+/g, "_");
    var d = detail == null || detail === "" ? "" : "  " + clip(detail, 320);
    return stamp() + "  [DMH] [CID " + cid + "] [s=" + session + "] " + t + d;
  }

  function flush() {
    if (sending || !queue.length) return;
    var now = 0;
    try { now = new Date().getTime(); } catch (e) { now = 0; }
    if (retryAt && now && now < retryAt) return;

    var batch = queue.slice(0, Math.min(MAX_BATCH, queue.length));
    sending = true;
    var xhr = null;
    var done = false;
    var timer = null;

    function finish(ok) {
      if (done) return;
      done = true;
      if (timer) {
        try { clearTimeout(timer); } catch (e) {}
        timer = null;
      }
      try {
        if (xhr) {
          xhr.onreadystatechange = null;
          xhr.onerror = null;
        }
      } catch (e) {}
      sending = false;
      if (ok) {
        retryAt = 0;
        queue.splice(0, batch.length);
        if (queue.length) scheduleFlush(40);
      } else {
        try { retryAt = new Date().getTime() + RETRY_MS; } catch (e) { retryAt = 0; }
      }
    }

    try {
      xhr = new XMLHttpRequest();
      xhr.open("POST", URL, true);
      xhr.setRequestHeader("Content-Type", "text/plain;charset=UTF-8");
    } catch (e) {
      finish(false);
      return;
    }

    timer = setTimeout(function () {
      if (done) return;
      try { xhr.abort(); } catch (e) {}
      finish(false);
    }, XHR_TIMEOUT_MS);

    xhr.onreadystatechange = function () {
      if (done || xhr.readyState !== 4) return;
      var ok = false;
      try { ok = xhr.status >= 200 && xhr.status < 300; } catch (e) { ok = false; }
      finish(ok);
    };
    xhr.onerror = function () { finish(false); };

    try {
      xhr.send(JSON.stringify({ session: session, cid: cid, lines: batch }));
    } catch (e) {
      finish(false);
    }
  }

  function scheduleFlush(ms) {
    try {
      setTimeout(flush, ms == null ? FLUSH_MS : ms);
    } catch (e) {}
  }

  function push(tag, detail) {
    try {
      seq++;
      var line = format(tag, detail);
      queue.push(line);
      if (queue.length > MAX_QUEUE) {
        queue.splice(0, queue.length - MAX_QUEUE);
      }
      flush();
      return line;
    } catch (e) {
      return "";
    }
  }

  function detectFw() {
    try {
      if (/PlayStation\s+4[\/ ]14\.05(?![0-9])/i.test(navigator.userAgent || "")) {
        return "14.05";
      }
      if (/(?:^|[?&])(?:fw|fwv|firmware)=14[._]?05(?:&|$)/i.test(location.search || "")) {
        return "14.05";
      }
      if (/PlayStation/i.test(navigator.userAgent || "")) return "14.04";
    } catch (e) {}
    return "unknown";
  }

  window.DMHLog = {
    cid: cid,
    session: session,
    endpoint: URL,
    push: push,
    flush: flush,
    lines: function () { return seq; }
  };

  try {
    if (window.addEventListener) {
      window.addEventListener("pagehide", flush);
      window.addEventListener("beforeunload", flush);
      window.addEventListener("error", function (ev) {
        try {
          push("JS_ERROR",
            (ev && ev.message ? ev.message : "error") +
            " @ " + (ev && ev.filename ? ev.filename : "?") +
            ":" + (ev && ev.lineno ? ev.lineno : "?"));
        } catch (e) {}
      });
    }
  } catch (e) {}

  try {
    setInterval(flush, FLUSH_MS);
  } catch (e) {}

  push("PAGE_OPEN", "fw=" + detectFw() + " href=" +
    clip(String(location.href || "").split("#")[0], 240));
})();
