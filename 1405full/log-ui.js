(function () {
  var logEl = document.getElementById("log");
  var stEl = document.getElementById("hdr-st");
  var barEl = document.getElementById("bar");
  var fillEl = document.getElementById("fill");
  var btn = document.getElementById("b");
  var goldBtn = document.getElementById("btn-hen");
  var lines = [];
  var LOGMAX = 400;
  var origPlog = window.plog;

  function setSt(text, cls) {
    if (!stEl) return;
    stEl.textContent = text;
    stEl.className = "st" + (cls ? " " + cls : "");
  }
  function classFor(text) {
    if (/FAIL|ERROR|THREW|MISMATCH|WRONG|MISSING|TIMEOUT|ABORT|NOMATCH|MISS\b|SKIP|NOWIN/i.test(text)) return "bad";
    if (/RETRY|WARN|NO WIN/i.test(text)) return "warn";
    if (/DONE|OK|PROVEN|READY|PASS|HIT|WIN|FOUND/i.test(text)) return "ok";
    return "";
  }
  function addLine(text, forceCls) {
    lines.push(text);
    if (lines.length > LOGMAX) lines.shift();
    if (!logEl) return;
    var row = document.createElement("div");
    row.textContent = text;
    var cls = forceCls || classFor(text);
    if (cls) row.className = cls;
    logEl.appendChild(row);
    while (logEl.childNodes.length > LOGMAX) logEl.removeChild(logEl.firstChild);
    logEl.scrollTop = logEl.scrollHeight;
  }
  var sentDone = false;
  function sendTail(reason) {
    try {
      var txt = "KEX14 " + reason + " attempt=" + (window.__kexAttempt || 1) + "\n" + lines.join("\n") + "\n";
      if (navigator.sendBeacon) navigator.sendBeacon("/result", txt);
    } catch (e) {}
  }
  function statusFor(tag, detail) {
    var s = tag + " " + (detail || "");
    if (tag === "X1408S-DONE") {
      setSt("DONE", "ok");
      if (barEl) barEl.className = "ok";
      if (fillEl) fillEl.style.width = "100%";
      if (goldBtn) goldBtn.textContent = "GOLDHEN // LOADED";
      addLine("TakeOffOxy's PS4 Exploit 14.05  //  GoldHEN launched", "ok");
      return;
    }
    if (/ERR|FAIL|ABORT|MISS|NOMATCH|THREW|MISMATCH/i.test(tag + " " + s)) {
      setSt(/RETRY|NOWIN/.test(tag) ? "RETRY" : "FAIL", "bad");
      if (barEl) barEl.className = "bad";
      return;
    }
    if (/^X1408S-(IFRAME|FONT|FACE2|S1|HIT|WARM|FREED|STR|ACC|VT|CANDS|FOUND|PRE|CF|PTR|WIN|CHAIN|BUF|OFF|PATCH1|API|TEST|JSCELL|SLOTS|VER)/.test(tag)) {
      setSt("KERNEL", "run");
    } else if (/^X1408S-(WORKER|MC|SCAN|RIG|G-T|WENTER|DCE|GOLDFETCH|PIVOT|MAIN)/.test(tag)) {
      setSt("KERNEL", "run");
    } else if (/^X1408S-/.test(tag)) {
      setSt("RUN", "run");
    }
  }

  window.plog = function (tag, detail) {
    try {
      if (origPlog) origPlog(tag, detail);
    } catch (e) {}
    var text = String(tag || "") + (detail === undefined || detail === null || detail === "" ? "" : "  " + String(detail));
    addLine(text);
    try { statusFor(String(tag || ""), detail); } catch (e) {}
    if (!sentDone && String(tag || "") === "X1408S-DONE") {
      sentDone = true;
      sendTail("DONE");
    }
    if (String(tag || "") === "X1408S-RETRY") sendTail("RETRY");
  };

  // Preserve the retry counter across the page's own reload.
  try {
    window.__kexAttempt = (parseInt(sessionStorage.getItem("x1408s_try") || "0", 10) || 0) + 1;
  } catch (e) { window.__kexAttempt = 1; }

  var m = /PlayStation/.test(navigator.userAgent || "");
  setSt("READY", "");
  addLine("TakeOffOxy's PS4 Exploit 14.05  //  GoldHEN v2.4b19.2", "dim");
  addLine("TakeOffOxy  app " + (m ? "PS4 browser" : navigator.userAgent || "browser") + "  //  attempt " + window.__kexAttempt, "dim");
  addLine("TakeOffOxy  press LAUNCH to run userland + kernel + GoldHEN", "dim");

  if (btn) {
    btn.addEventListener("click", function () {
      setSt("RUN", "run");
      addLine("TakeOffOxy  launch pressed - wait, do not close or reload", "warn");
    });
  }
  window.addEventListener("error", function (e) {
    addLine("JS-ERR  " + (e && e.message ? e.message : "error"), "bad");
    sendTail("JS-ERR");
  });
  window.addEventListener("pagehide", function () {
    sendTail("PAGEHIDE");
  });
})();
