/* DiamHEN public console guard (ES5, old-WebKit safe).
 * Registers this browser/console with the owner backend using a persistent
 * console ID (localStorage + cookie fallback). The backend records the public
 * IP from the request. If the owner removed this console/IP, the launcher is
 * stopped and the visitor sees "UNAVAILABLE — ACCESS REMOVED.".
 * A heartbeat keeps the live "using now" status fresh and revokes an open
 * session; a cached blocked state keeps a removed console unavailable even
 * when the backend is briefly unreachable, and clears on the next allow.
 * Fails open: if the backend/tunnel is unreachable, the page works normally.
 */
(function () {
  "use strict";

  if (window.__DMH_GUARD) return;

  var BACKEND = "https://documented-specification-hook-social.trycloudflare.com";
  var KEY = "37a312b8c0";
  var ENDPOINT = BACKEND + "/console/register?key=" + encodeURIComponent(KEY);
  var CID_KEY = "dmh_console_id";
  var COOKIE_KEY = "dmh_cid";
  var BLOCK_KEY = "dmh_blocked_cid";
  var PENDING_MS = 9000;
  var HEARTBEAT_MS = 15000;
  var BLOCK_TEXT = "UNAVAILABLE \u2014 ACCESS REMOVED.";

  var LAUNCH_IDS = {
    gold5btn: 1,
    hen5btn: 1,
    henbtn: 1,
    goldbtn: 1,
    btn1402: 1,
    b: 1,
    open1404: 1,
    open1405: 1
  };

  var state = "pending"; // pending | allowed | blocked
  var cid = "";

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
    return String(v == null ? "" : v).replace(/[^A-Za-z0-9._:-]/g, "").slice(0, 64);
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
      document.cookie = encodeURIComponent(name) + "=" + encodeURIComponent(value) +
        "; expires=" + d.toUTCString() + "; path=/; SameSite=Lax";
    } catch (e) {}
  }

  function getCid() {
    var c = "";
    try { c = localStorage.getItem(CID_KEY) || ""; } catch (e) { c = ""; }
    if (!c) c = cookieGet(COOKIE_KEY);
    c = cleanCid(c);
    if (!c) c = makeCid();
    try { localStorage.setItem(CID_KEY, c); } catch (e) {}
    cookieSet(COOKIE_KEY, c);
    return c;
  }

  function isBlockedCached() {
    try { return localStorage.getItem(BLOCK_KEY) === cid; } catch (e) { return false; }
  }

  function setBlockedCache(flag) {
    try {
      if (flag) localStorage.setItem(BLOCK_KEY, cid);
      else if (localStorage.removeItem) localStorage.removeItem(BLOCK_KEY);
      else localStorage.setItem(BLOCK_KEY, "");
    } catch (e) {}
  }

  function str(v, max) {
    var s = "";
    try { s = String(v == null ? "" : v); } catch (e) { s = ""; }
    return s.slice(0, max || 200);
  }

  function collectMeta() {
    var scr = "";
    try { scr = (window.screen.width || 0) + "x" + (window.screen.height || 0); } catch (e) {}
    var tz = "";
    try {
      if (window.Intl && Intl.DateTimeFormat) {
        tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
      }
    } catch (e) {}
    if (!tz) {
      try {
        var off = -new Date().getTimezoneOffset() / 60;
        tz = "UTC" + (off >= 0 ? "+" : "") + off;
      } catch (e) {}
    }
    var lang = "";
    try { lang = navigator.language || navigator.userLanguage || ""; } catch (e) {}
    var plat = "";
    try { plat = navigator.platform || ""; } catch (e) {}
    return {
      cid: cid,
      ua: str(navigator.userAgent || "", 400),
      platform: str(plat, 80),
      screen: str(scr, 40),
      tz: str(tz, 60),
      lang: str(lang, 40),
      href: str(String(window.location.href || "").split("#")[0], 300)
    };
  }

  function injectStyle() {
    if (document.getElementById("dmh-gate-style")) return;
    try {
      var st = document.createElement("style");
      st.id = "dmh-gate-style";
      st.type = "text/css";
      st.appendChild(document.createTextNode(
        "#dmh-gate{position:fixed;top:0;left:0;right:0;z-index:2147483647;" +
        "background:#2a070d;color:#ff8a8a;font:bold 16px/1.45 Arial,sans-serif;" +
        "text-align:center;padding:14px 16px;border-bottom:2px solid #ff5c5c;" +
        "letter-spacing:.06em;text-shadow:0 0 10px rgba(255,92,92,.55);" +
        "-webkit-user-select:none;user-select:none}" +
        ".dmh-gate-blocked{opacity:.35 !important;filter:grayscale(1) !important;" +
        "cursor:not-allowed !important}"
      ));
      (document.getElementsByTagName("head")[0] || document.documentElement).appendChild(st);
    } catch (e) {}
  }

  function showBanner() {
    try {
      var ex = document.getElementById("dmh-gate");
      if (ex) {
        ex.textContent = BLOCK_TEXT;
        try { ex.style.display = ""; } catch (e) {}
        return;
      }
      injectStyle();
      var el = document.createElement("div");
      el.id = "dmh-gate";
      el.setAttribute("role", "alert");
      el.textContent = BLOCK_TEXT;
      (document.body || document.documentElement).appendChild(el);
    } catch (e) {}
  }

  function hideBanner() {
    try {
      var el = document.getElementById("dmh-gate");
      if (!el) return;
      if (el.parentNode && el.parentNode.removeChild) el.parentNode.removeChild(el);
      else if (el.style) el.style.display = "none";
    } catch (e) {}
  }

  function disableLaunchers() {
    for (var id in LAUNCH_IDS) {
      if (!LAUNCH_IDS.hasOwnProperty(id)) continue;
      try {
        var el = document.getElementById(id);
        if (!el) continue;
        el.disabled = true;
        var cn = String(el.className || "");
        if ((" " + cn + " ").indexOf(" dmh-gate-blocked ") < 0) {
          el.className = (cn ? cn + " " : "") + "dmh-gate-blocked";
        }
        try { el.setAttribute("aria-disabled", "true"); } catch (e) {}
      } catch (e) {}
    }
  }

  function enableLaunchers() {
    for (var id in LAUNCH_IDS) {
      if (!LAUNCH_IDS.hasOwnProperty(id)) continue;
      try {
        var el = document.getElementById(id);
        if (!el) continue;
        el.disabled = false;
        try {
          el.className = (" " + String(el.className || "") + " ")
            .replace(/ dmh-gate-blocked /g, " ")
            .replace(/^\s+|\s+$/g, "");
        } catch (e) {}
        try { if (el.removeAttribute) el.removeAttribute("aria-disabled"); } catch (e) {}
      } catch (e) {}
    }
  }

  function block() {
    state = "blocked";
    setBlockedCache(true);
    showBanner();
    disableLaunchers();
  }

  function unblock() {
    state = "allowed";
    setBlockedCache(false);
    hideBanner();
    enableLaunchers();
  }

  function allow() {
    if (state === "blocked") return;
    state = "allowed";
  }

  function targetLauncherId(target, isPending) {
    var n = target;
    var depth = 0;
    while (n && n !== document && depth < 12) {
      var id = "";
      try { id = n.id || ""; } catch (e) { id = ""; }
      if (id && LAUNCH_IDS[id]) {
        // Keep the hidden programmatic control free while registration is in
        // flight so the page's own auto-retry is never interrupted; block it
        // once the backend has denied this console.
        if (isPending && id === "b") return "";
        return id;
      }
      try { n = n.parentNode; } catch (e) { n = null; }
      depth++;
    }
    return "";
  }

  function onClick(ev) {
    if (state === "allowed") return;
    ev = ev || window.event;
    var t = ev ? (ev.target || ev.srcElement) : null;
    var hit = targetLauncherId(t, state === "pending");
    if (!hit) return;
    try { if (ev.preventDefault) ev.preventDefault(); else ev.returnValue = false; } catch (e) {}
    try { if (ev.stopPropagation) ev.stopPropagation(); } catch (e) {}
    try { if (ev.stopImmediatePropagation) ev.stopImmediatePropagation(); } catch (e) {}
  }

  function send(payload, timeoutMs, onDone) {
    var xhr;
    var finished = false;
    var timer = null;
    try {
      xhr = new XMLHttpRequest();
      if (!xhr) { onDone(false, null); return; }
    } catch (e) {
      onDone(false, null);
      return;
    }

    function finish(networkOk, data) {
      if (finished) return;
      finished = true;
      if (timer) {
        try { clearTimeout(timer); } catch (e) {}
        timer = null;
      }
      try {
        xhr.onreadystatechange = null;
        xhr.onerror = null;
        xhr.onload = null;
        xhr.ontimeout = null;
      } catch (e) {}
      onDone(networkOk, data);
    }

    try {
      xhr.open("POST", ENDPOINT, true);
      // text/plain keeps this a CORS-simple request: no preflight on old WebKit.
      xhr.setRequestHeader("Content-Type", "text/plain;charset=UTF-8");
    } catch (e) {
      onDone(false, null);
      return;
    }

    timer = setTimeout(function () {
      if (finished) return;
      try { xhr.abort(); } catch (e) {}
      finish(false, null);
    }, timeoutMs);

    xhr.onreadystatechange = function () {
      if (finished || xhr.readyState !== 4) return;
      var data = null;
      var ok = false;
      try {
        if (xhr.status >= 200 && xhr.status < 300) {
          data = JSON.parse(xhr.responseText);
          ok = true;
        }
      } catch (e) {
        data = null;
        ok = false;
      }
      finish(ok, data);
    };
    xhr.onerror = function () { finish(false, null); };

    try {
      xhr.send(JSON.stringify(payload));
    } catch (e) {
      finish(false, null);
    }
  }

  function isDenied(data) {
    return !!(data && (data.blocked === true || data.allowed === false));
  }

  function register() {
    send(collectMeta(), PENDING_MS, function (networkOk, data) {
      if (networkOk && isDenied(data)) {
        block();
      } else if (networkOk && data && data.allowed === true) {
        unblock();
      } else {
        // Network error / timeout / 403 / bad JSON: fail open, unless a cached
        // block is already keeping this console shut.
        allow();
      }
    });
  }

  function scheduleHeartbeat() {
    try {
      setTimeout(function () {
        var payload = collectMeta();
        payload.heartbeat = true;
        send(payload, PENDING_MS, function (networkOk, data) {
          if (networkOk && isDenied(data)) {
            block();
          } else if (networkOk && data && data.allowed === true) {
            unblock();
          }
          scheduleHeartbeat();
        });
      }, HEARTBEAT_MS);
    } catch (e) {}
  }

  try { cid = getCid(); } catch (e) { cid = makeCid(); }

  if (isBlockedCached()) {
    block();
  }

  try {
    if (document.addEventListener) {
      document.addEventListener("click", onClick, true);
    } else if (document.attachEvent) {
      document.attachEvent("onclick", function () { onClick(window.event); });
    }
  } catch (e) {}

  window.__DMH_GUARD = {
    cid: cid,
    endpoint: ENDPOINT,
    state: function () { return state; },
    meta: function () { try { return collectMeta(); } catch (e) { return { cid: cid }; } }
  };

  try { register(); } catch (e) { allow(); }
  scheduleHeartbeat();
})();
