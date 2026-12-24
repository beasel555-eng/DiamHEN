(function () {
  "use strict";
  var btn = document.getElementById("b");
  var fillEl = document.getElementById("fill");
  var railEl = document.getElementById("rail");
  var statEl = document.getElementById("gostat");
  var reloadEl = document.getElementById("reloadbtn");
  var msgEl = document.getElementById("msg");
  var origPlog = window.plog;
  var started = false, done = false, failed = false;
  var progress = 0, startAt = 0, lastChange = 0;
  var tickTimer = null, retryTimer = null;
  var attempt = 0;
  try { attempt = parseInt(sessionStorage.getItem("x1408s_try") || "0", 10) || 0; } catch (e) { attempt = 0; }

  function setStat(text, cls) {
    if (!statEl) return;
    statEl.textContent = text;
    statEl.className = cls || "";
  }
  function showReload(on) {
    if (reloadEl) reloadEl.style.display = on ? "inline-block" : "none";
  }
  function clearTimers() {
    if (tickTimer) { clearInterval(tickTimer); tickTimer = null; }
    if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
  }
  function stageFor(p) {
    if (p < 10) return "preparing WebKit";
    if (p < 20) return "WebKit primitive";
    if (p < 40) return "preparing kernel access";
    if (p < 65) return "building kernel read/write";
    if (p < 93) return "patching kernel";
    if (p < 97) return "launching DiamHEN";
    return "finishing launch";
  }
  function paintRun() {
    if (!started || done || failed) return;
    var now = Date.now();
    var elapsed = Math.max(0, Math.round((now - startAt) / 1000));
    var still = Math.max(0, Math.round((now - lastChange) / 1000));
    if (still >= 180) {
      failHard("STUCK — no progress for " + still + "s. RESTART YOUR CONSOLE, then reload and try 14.05 DiamHEN again.");
      return;
    }
    var cls = still >= 45 ? "warn" : "";
    var note = still >= 45 ? " — still working, no change for " + still + "s" : "";
    setStat("RUNNING " + progress + "% — " + stageFor(progress) + " (" + elapsed + "s)" + note, cls);
  }
  function startRun() {
    if (started) return;
    started = true;
    startAt = lastChange = Date.now();
    clearTimers();
    if (tickTimer) clearInterval(tickTimer);
    tickTimer = setInterval(paintRun, 1000);
  }
  function succeed() {
    done = true; failed = false; started = true;
    clearTimers();
    if (fillEl) { fillEl.style.width = "100%"; fillEl.className = "done"; }
    if (railEl) railEl.className = "done";
    if (btn) { btn.className = "done"; btn.disabled = true; btn.textContent = "DONE"; }
    if (msgEl) msgEl.style.display = "none";
    showReload(false);
    setStat("DONE — 14.05 DiamHEN loaded", "ok");
    try { sessionStorage.removeItem("x1408s_try"); } catch (e) {}
  }
  function failHard(text) {
    if (done) return;
    failed = true;
    clearTimers();
    if (fillEl) fillEl.className = "bad";
    if (railEl) railEl.className = "bad";
    if (btn) { btn.className = "bad"; btn.disabled = true; btn.textContent = "STOP"; }
    if (msgEl) msgEl.style.display = "none";
    showReload(true);
    setStat(text, "bad");
  }
  function restartText(prefix) {
    return prefix + " — RESTART YOUR CONSOLE, then tap RELOAD and try 14.05 DiamHEN again.";
  }
  function onTag(tag, detail) {
    var t = String(tag || "");
    var d = (detail === undefined || detail === null) ? "" : String(detail);

    if (t === "X1408S-DONE") { succeed(); return; }

    if (t === "X1408S-RETRY") {
      var m = /attempt=(\d+)/.exec(d);
      var n = m ? (parseInt(m[1], 10) || 0) : attempt + 1;
      attempt = n;
      progress = 0;
      if (fillEl) { fillEl.style.width = "0%"; fillEl.className = "warn"; }
      if (n >= 5) {
        failHard(restartText("FAILED AFTER " + n + " ATTEMPTS"));
        return;
      }
      setStat("ATTEMPT " + n + "/5 FAILED — auto-retrying...", "warn");
      if (tickTimer) { clearInterval(tickTimer); tickTimer = null; }
      if (retryTimer) clearTimeout(retryTimer);
      retryTimer = setTimeout(function () {
        if (!done && !failed) failHard(restartText("FAILED ON ATTEMPT " + n));
      }, 2500);
      return;
    }

    if (t === "X1408S-NOWIN") {
      failHard(restartText("FAILED — NO WIN"));
      return;
    }
    if (t === "X1408S-GOLDFETCHERR") {
      failHard("PAYLOAD DOWNLOAD FAILED — check the connection, then tap RELOAD and try again.");
      return;
    }
    if (t === "X1408S-FONT" && /FAIL/i.test(d)) {
      failHard(restartText("FAILED — FONT STAGE"));
      return;
    }
    if (t === "X1408S-S1" && /MISS/i.test(d)) {
      failHard(restartText("FAILED — WEBKIT STAGE MISSED"));
      return;
    }
    if (t === "X1408S-VT" && /shift=-1/.test(d)) {
      failHard(restartText("FAILED — WEBKIT PRIMITIVE MISSED"));
      return;
    }
    if (t === "X1408S-WORKER-READY") {
      failHard(restartText("FAILED — KERNEL STAGE STOPPED EARLY"));
      return;
    }

    var fatalTags = {
      "X1408S-ERR": 1, "X1408S-RWERR": 1, "X1408S-WORKER-ERR": 1,
      "X1408S-WORKER-INIT-FAIL": 1, "X1408S-WORKER-ONERROR": 1,
      "X1408S-WSPAWNERR": 1, "X1408S-FAIL": 1, "X1408S-ABORT": 1,
      "X1408S-MISS": 1, "X1408S-STOP": 1, "X1408S-NOMATCH": 1
    };
    if (fatalTags[t]) {
      failHard(restartText("FAILED — " + (t === "X1408S-ERR" ? "EXPLOIT ERROR" : "KERNEL STAGE STOPPED")));
      return;
    }

    if (done || failed) return;
    startRun();
    var p = window.__PMAP ? window.__PMAP[t] : undefined;
    if (typeof p === "number" && p > progress) {
      progress = p;
      lastChange = Date.now();
      if (fillEl) fillEl.style.width = p + "%";
    }
    paintRun();
  }

  window.plog = function (tag, detail) {
    if (typeof origPlog === "function") {
      try { origPlog.call(this, tag, detail); } catch (e) {}
    }
    if (msgEl) { msgEl.style.display = "none"; msgEl.textContent = ""; }
    try { onTag(tag, detail); } catch (e) {}
  };

  var origClick = btn ? btn.onclick : null;
  if (btn) {
    btn.onclick = function (ev) {
      if (typeof origClick === "function") {
        try { origClick.call(this, ev); } catch (e) {}
      }
      if (done || failed) return;
      if (fillEl) fillEl.className = "";
      if (railEl) railEl.className = "";
      btn.className = "run";
      btn.textContent = "LAUNCHING...";
      startRun();
      setStat("RUNNING 0% — starting 14.05 DiamHEN...", "");
    };
  }
  if (reloadEl) reloadEl.onclick = function () { try { location.reload(); } catch (e) {} };

  if (attempt > 0) {
    if (attempt >= 5) {
      if (fillEl) fillEl.className = "bad";
      if (railEl) railEl.className = "bad";
      setStat(restartText("FAILED AFTER " + attempt + " ATTEMPTS"), "bad");
      showReload(true);
    } else {
      if (fillEl) fillEl.className = "warn";
      setStat("ATTEMPT " + attempt + "/5 USED — press 14.05 DiamHEN to try again", "warn");
    }
  }
})();
