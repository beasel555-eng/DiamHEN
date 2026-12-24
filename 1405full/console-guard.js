/* DiamHEN public console guard (ES5, old-WebKit safe).
 * Registers this browser/console with the owner backend using a persistent
 * console ID (localStorage + cookie fallback). The backend records the public
 * IP from the request. If the owner removed this console/IP, the launcher is
 * stopped and the visitor sees "ACCESS REMOVED".
 * Fails open: if the backend/tunnel is unreachable, the page works normally.
 */
(function () {
  "use strict";

  if (window.__DMH_GUARD) return;

  var BACKEND = "https://protocol-bicycle-contracts-pan.trycloudflare.com";
  var KEY = "37a312b8c0";
  var ENDPOINT = BACKEND + "/console/register?key=" + encodeURIComponent(KEY);
  var CID_KEY = "dmh_console_id";
  var COOKIE_KEY = "dmh_cid";
  var PENDING_MS = 9000;
  var BLOCK_TEXT = "ACCESS REMOVED \u2014 this console is blocked.";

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
  var pendingTimer = null;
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
      if (document.getElementById("dmh-gate")) return;
      injectStyle();
      var el = document.createElement("div");
      el.id = "dmh-gate";
      el.setAttribute("role", "alert");
      el.textContent = BLOCK_TEXT;
      (document.body || document.documentElement).appendChild(el);
    } catch (e) {}
  }

  function disableLaunchers() {
    for (var id in LAUNCH_IDS) {
      if (!LAUNCH_IDS.hasOwnProperty(id)) continue;
      try {
        var el = document.getElementById(id);
        if (!el) continue;
        el.disabled = true;
        try { el.className = (el.className ? el.className + " " : "") + "dmh-gate-blocked"; } catch (e) {}
        try { el.setAttribute("aria-disabled", "true"); } catch (e) {}
      } catch (e) {}
    }
  }

  function block() {
    state = "blocked";
    showBanner();
    disableLaunchers();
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

  function register() {
    var xhr;
    var finished = false;
    try {
      xhr = new XMLHttpRequest();
      if (!xhr) { allow(); return; }
    } catch (e) {
      allow();
      return;
    }

    function finish(networkOk, data) {
      if (finished) return;
      finished = true;
      if (pendingTimer) {
        try { clearTimeout(pendingTimer); } catch (e) {}
        pendingTimer = null;
      }
      try {
        xhr.onreadystatechange = null;
        xhr.onerror = null;
        xhr.onload = null;
        xhr.ontimeout = null;
      } catch (e) {}
      if (networkOk && data && (data.blocked === true || data.allowed === false)) {
        block();
      } else {
        allow();
      }
    }

    try {
      xhr.open("POST", ENDPOINT, true);
      // text/plain keeps this a CORS-simple request: no preflight on old WebKit.
      xhr.setRequestHeader("Content-Type", "text/plain;charset=UTF-8");
    } catch (e) {
      allow();
      return;
    }

    pendingTimer = setTimeout(function () {
      if (finished) return;
      try { xhr.abort(); } catch (e) {}
      finish(false, null);
    }, PENDING_MS);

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
      xhr.send(JSON.stringify(collectMeta()));
    } catch (e) {
      finish(false, null);
    }
  }

  try { cid = getCid(); } catch (e) { cid = makeCid(); }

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
})();
