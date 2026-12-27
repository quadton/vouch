/* Vouch verify page. Builds a local device fingerprint, sends it once with
   the browser timezone, and renders the verdict. No third-party scripts. */
(function () {
  "use strict";

  var root = document.getElementById("verify-root");
  if (!root) return;

  var csrf = root.getAttribute("data-csrf") || "";
  var api = root.getAttribute("data-api") || "/api/verify/check";
  var guildId = root.getAttribute("data-guild-id") || "";
  var loading = document.getElementById("verify-loading");
  var resultBox = document.getElementById("verify-result");

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function hex(buffer) {
    var bytes = new Uint8Array(buffer);
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      out += ("0" + bytes[i].toString(16)).slice(-2);
    }
    return out;
  }

  function fallbackHash(text) {
    // FNV-1a 64-bit style hash for browsers without crypto.subtle.
    var h1 = 0x811c9dc5;
    var h2 = 0x01000193;
    for (var i = 0; i < text.length; i++) {
      var c = text.charCodeAt(i);
      h1 = (h1 ^ c) >>> 0;
      h1 = Math.imul(h1, 0x01000193) >>> 0;
      h2 = (h2 + c) >>> 0;
      h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
    }
    return "fnv-" + h1.toString(16) + h2.toString(16);
  }

  function canvasSignal() {
    try {
      var canvas = document.createElement("canvas");
      canvas.width = 220;
      canvas.height = 40;
      var ctx = canvas.getContext("2d");
      if (!ctx) return "";
      ctx.textBaseline = "top";
      ctx.font = "15px Arial";
      ctx.fillStyle = "#1f6feb";
      ctx.fillRect(0, 0, 60, 40);
      ctx.fillStyle = "#141a29";
      ctx.fillText("Vouch-check-9x7!", 4, 12);
      return canvas.toDataURL();
    } catch (e) {
      return "";
    }
  }

  function webglSignal() {
    try {
      var canvas = document.createElement("canvas");
      var gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (!gl) return "";
      var ext = gl.getExtension("WEBGL_debug_renderer_info");
      if (ext) {
        return String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL)) + "|" + String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL));
      }
      return String(gl.getParameter(gl.RENDERER));
    } catch (e) {
      return "";
    }
  }

  async function collectFingerprint() {
    var parts = [
      navigator.userAgent || "",
      navigator.language || "",
      (navigator.languages || []).join(","),
      String(screen.width) + "x" + String(screen.height) + "x" + String(screen.colorDepth),
      String(screen.availWidth) + "x" + String(screen.availHeight),
      String(new Date().getTimezoneOffset()),
      String(navigator.hardwareConcurrency || 0),
      String(navigator.deviceMemory || 0),
      String(navigator.maxTouchPoints || 0),
      navigator.platform || "",
      String(navigator.plugins ? navigator.plugins.length : 0),
      canvasSignal(),
      webglSignal()
    ];
    var text = parts.join("|");
    try {
      if (window.crypto && window.crypto.subtle && window.TextEncoder) {
        var digest = await window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
        return hex(digest);
      }
    } catch (e) { /* fall through */ }
    return fallbackHash(text);
  }

  function browserTimezone() {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    } catch (e) {
      return "";
    }
  }

  function verdictBadge(verdict, status) {
    var label = verdict === "pass" ? "Passed" : verdict === "review" ? "Under review" : status === "retry" ? "VPN detected" : "Blocked";
    var cls = verdict === "pass" ? "pass" : verdict === "review" ? "review" : "block";
    return el("span", "badge " + cls, label);
  }

  function addChecks(parent, checks) {
    if (!checks || !checks.length) {
      parent.appendChild(el("p", "muted", "No risk signals fired."));
      return;
    }
    var list = el("ul", "signal-list");
    checks.forEach(function (c) {
      var li = el("li");
      li.appendChild(el("span", "", c.label || c.key));
      li.appendChild(el("span", c.points > 0 ? "points" : "points zero", "+" + c.points));
      list.appendChild(li);
    });
    parent.appendChild(el("h3", "", "Signals that fired"));
    parent.appendChild(list);
  }

  function renderScore(parent, data) {
    var score = el("div", "score");
    score.appendChild(document.createTextNode(String(data.clean_pct)));
    score.appendChild(el("small", "", "% clean"));
    parent.appendChild(score);
    var bar = document.createElement("progress");
    bar.max = 100;
    bar.value = data.clean_pct;
    parent.appendChild(bar);
  }

  function render(data) {
    resultBox.textContent = "";
    resultBox.hidden = false;

    var status = data.status;
    var box = el("div");

    if (status === "approved") {
      box.appendChild(el("p", "eyebrow", "Verified"));
      box.appendChild(el("h1", "", "You are verified"));
      renderScore(box, data);
      box.appendChild(el("p", "", "Welcome in. The verified role is granted in the server within a few seconds. Look for it in your role list."));
      addChecks(box, data.checks);
      var note = el("p", "muted small", "Vouch kept only salted hashes and coarse location data from this check. The raw IP and fingerprint are already gone.");
      box.appendChild(note);
    } else if (status === "retry") {
      box.appendChild(el("p", "eyebrow", "VPN or proxy detected"));
      box.appendChild(el("h1", "", "Turn off your VPN and try again"));
      renderScore(box, data);
      box.appendChild(el("p", "", "Vouch blocks VPNs, proxies and Tor exits. Turn off your VPN or proxy, then press Retry. If you share a VPN with many people, ask a moderator for help."));
      addChecks(box, data.checks);
      var retry = el("button", "button", "Retry check");
      retry.type = "button";
      retry.addEventListener("click", function () { runCheck(); });
      box.appendChild(retry);
      var appealLink = el("a", "button secondary", "Appeal to a moderator");
      appealLink.href = "/appeal?guild_id=" + encodeURIComponent(guildId);
      box.appendChild(appealLink);
    } else if (status === "review") {
      box.appendChild(el("p", "eyebrow", "Held for review"));
      box.appendChild(el("h1", "", "A moderator will review your account"));
      renderScore(box, data);
      box.appendChild(el("p", "", "Some signals need a human check. You do not need to do anything now. A moderator will approve you or contact you."));
      addChecks(box, data.checks);
      var appeal = el("a", "button secondary", "Open an appeal");
      appeal.href = "/appeal?guild_id=" + encodeURIComponent(guildId);
      box.appendChild(appeal);
    } else {
      box.appendChild(el("p", "eyebrow", "Blocked"));
      box.appendChild(el("h1", "", "Verification blocked"));
      renderScore(box, data);
      box.appendChild(el("p", "", "Vouch found strong signs that this account is an alt of a banned member, or uses a blocked connection. If this is a mistake, you can ask a moderator to review it."));
      addChecks(box, data.checks);
      var appeal2 = el("a", "button", "Appeal to a moderator");
      appeal2.href = "/appeal?guild_id=" + encodeURIComponent(guildId);
      box.appendChild(appeal2);
    }

    box.appendChild(el("p", "muted small", "Reference: " + data.verification_id));
    resultBox.appendChild(box);
    loading.hidden = true;
  }

  function renderError(message) {
    resultBox.textContent = "";
    resultBox.hidden = false;
    resultBox.appendChild(el("p", "eyebrow", "Something went wrong"));
    resultBox.appendChild(el("h1", "", "Check did not finish"));
    resultBox.appendChild(el("p", "", message || "Try again in a moment."));
    var retry = el("button", "button", "Try again");
    retry.type = "button";
    retry.addEventListener("click", function () { runCheck(); });
    resultBox.appendChild(retry);
    var appeal = el("a", "button secondary", "Appeal to a moderator");
    appeal.href = "/appeal?guild_id=" + encodeURIComponent(guildId);
    resultBox.appendChild(appeal);
    loading.hidden = true;
  }

  async function runCheck() {
    resultBox.hidden = true;
    loading.hidden = false;
    try {
      var fingerprint = await collectFingerprint();
      var response = await fetch(api, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ fingerprint: fingerprint, timezone: browserTimezone() }),
        credentials: "same-origin"
      });
      var data = await response.json().catch(function () { return {}; });
      if (!response.ok) {
        if (response.status === 401) {
          window.location.href = "/";
          return;
        }
        renderError(typeof data.error === "string" ? data.error : "The check could not run. Try again in a moment.");
        return;
      }
      render(data);
    } catch (e) {
      renderError("Network error. Check your connection and try again.");
    }
  }

  runCheck();
})();
