/* Vouch verify page. Builds a local device fingerprint, sends it once with the
   browser timezone, and renders the verdict. No third-party scripts.
   Confirmed unsupported connections end verification immediately. */
(function () {
  "use strict";

  var root = document.getElementById("verify-root");
  if (!root) return;

  var csrf = root.getAttribute("data-csrf") || "";
  var api = root.getAttribute("data-api") || "/api/verify/check";
  var guildId = root.getAttribute("data-guild-id") || "";
  var turnstileSiteKey = root.getAttribute("data-turnstile-sitekey") || "";
  var loading = document.getElementById("verify-loading");
  var resultBox = document.getElementById("verify-result");

  /* Cloudflare Turnstile (optional anti-abuse layer). The widget is rendered
     explicitly with action "verify_check"; the server validates the token.
     When no site key is configured, nothing is loaded or sent. */
  var turnstileWidgetId = null;
  var turnstileLatestToken = "";
  var turnstileWaiter = null;

  function onTurnstileToken(token) {
    turnstileLatestToken = typeof token === "string" ? token : "";
    if (turnstileWaiter) {
      var resolve = turnstileWaiter;
      turnstileWaiter = null;
      resolve(turnstileLatestToken);
    }
  }

  function renderTurnstile() {
    if (!turnstileSiteKey) return true;
    if (!window.turnstile || typeof window.turnstile.render !== "function") return false;
    if (turnstileWidgetId === null) {
      try {
        turnstileWidgetId = window.turnstile.render("#turnstile-widget", {
          sitekey: turnstileSiteKey,
          action: "verify_check",
          callback: function (token) { onTurnstileToken(token); },
          "expired-callback": function () { turnstileLatestToken = ""; },
          "timeout-callback": function () { turnstileLatestToken = ""; },
          "error-callback": function () { onTurnstileToken(""); }
        });
      } catch (e) {
        turnstileWidgetId = null;
        return false;
      }
    }
    return true;
  }

  function waitForTurnstileScript(attempts) {
    if (!turnstileSiteKey) return;
    if (renderTurnstile()) return;
    if (attempts > 80) return;
    setTimeout(function () { waitForTurnstileScript(attempts + 1); }, 100);
  }

  function resetTurnstile() {
    turnstileLatestToken = "";
    if (turnstileSiteKey && turnstileWidgetId !== null && window.turnstile && typeof window.turnstile.reset === "function") {
      try { window.turnstile.reset(turnstileWidgetId); } catch (e) { /* ignore */ }
    }
  }

  function waitForTurnstileToken(timeoutMs) {
    return new Promise(function (resolve) {
      if (!turnstileSiteKey) { resolve(""); return; }
      var existing = turnstileLatestToken;
      if (!existing && turnstileWidgetId !== null && window.turnstile && typeof window.turnstile.getResponse === "function") {
        try { existing = window.turnstile.getResponse(turnstileWidgetId) || ""; } catch (e) { existing = ""; }
      }
      if (existing) { resolve(existing); return; }
      turnstileWaiter = resolve;
      setTimeout(function () {
        if (turnstileWaiter === resolve) {
          turnstileWaiter = null;
          resolve("");
        }
      }, timeoutMs);
    });
  }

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
      ctx.fillText("CTA-check-9x7!", 4, 12);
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

  async function hashText(text) {
    try {
      if (window.crypto && window.crypto.subtle && window.TextEncoder) {
        var digest = await window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
        return hex(digest);
      }
    } catch (e) { /* fall through */ }
    return fallbackHash(text);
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
    return await hashText(parts.join("|"));
  }

  /* Stable device fingerprint: screen orientation, browser version, UI bars,
     plugins and timezone changes are left out so the same device keeps the
     same hash across sessions and browser updates. */
  async function collectDeviceFingerprint() {
    var widths = [Number(screen.width) || 0, Number(screen.height) || 0].sort(function (a, b) { return a - b; });
    var parts = [
      widths[0] + "x" + widths[1] + "x" + String(screen.colorDepth || 0),
      navigator.platform || "",
      String(navigator.hardwareConcurrency || 0),
      String(navigator.deviceMemory || 0),
      String(navigator.maxTouchPoints || 0),
      navigator.language || "",
      canvasSignal(),
      webglSignal()
    ];
    return await hashText(parts.join("|"));
  }

  function privacyInfo() {
    var protections = [];
    var gpc = false;
    var dnt = false;
    try { gpc = navigator.globalPrivacyControl === true; } catch (e) { gpc = false; }
    try {
      dnt = navigator.doNotTrack === "1" || window.doNotTrack === "1";
    } catch (e) { dnt = false; }
    if (gpc) protections.push("global_privacy_control");
    if (dnt) protections.push("do_not_track");
    var ua = navigator.userAgent || "";
    var isSafari = /Safari\//.test(ua) && !/Chrome|CriOS|Chromium|Edg|OPR|FxiOS/.test(ua);
    if (isSafari) protections.push("safari");
    return { global_privacy_control: gpc, do_not_track: dnt, protections: protections };
  }

  /* Categorized signals. They are normalized and HMAC-hashed on the server.
     Common values are not unique identifiers, and Canvas/WebGL are only weak
     rendering inputs. No raw signal is stored. */
  async function collectStructuredFingerprint() {
    var canvas = canvasSignal();
    var webgl = webglSignal();
    var canvasDigest = canvas ? await hashText(canvas) : "";
    var webglDigest = webgl ? await hashText(webgl) : "";
    var width = Number(screen.width) || 0;
    var height = Number(screen.height) || 0;
    var low = Math.min(width, height);
    var high = Math.max(width, height);
    var languages = (navigator.languages || []).slice(0, 8);
    var timezone = browserTimezone();
    var viewportWidth = Number(window.innerWidth) || 0;
    var viewportHeight = Number(window.innerHeight) || 0;
    return {
      version: "3",
      browser: {
        platform: navigator.platform || "",
        languages: languages,
        timezone: timezone
      },
      device: {
        screen: String(low) + "x" + String(high),
        pixel_ratio: Number(window.devicePixelRatio) || 1,
        color_depth: Number(screen.colorDepth) || 0,
        hardware_concurrency: Number(navigator.hardwareConcurrency) || 0,
        device_memory: Number(navigator.deviceMemory) || 0,
        max_touch_points: Number(navigator.maxTouchPoints) || 0,
        orientation: viewportHeight >= viewportWidth ? "portrait" : "landscape"
      },
      rendering: {
        canvas_hash: canvasDigest,
        webgl_hash: webglDigest,
        webgl_renderer: webgl,
        canvas_available: Boolean(canvasDigest),
        webgl_available: Boolean(webglDigest)
      },
      session: {
        viewport: String(viewportWidth) + "x" + String(viewportHeight),
        timezone: timezone,
        languages: languages,
        touch_points: Number(navigator.maxTouchPoints) || 0
      },
      privacy: privacyInfo(),
      automation: {
        webdriver: navigator.webdriver === true,
        headless: false
      }
    };
  }

  function browserTimezone() {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    } catch (e) {
      return "";
    }
  }

  function addChecks(parent, checks, emptyText) {
    if (!checks || !checks.length) {
      parent.appendChild(el("p", "muted", emptyText || "No risk signals fired."));
      return;
    }
    var list = el("ul", "signal-list");
    checks.forEach(function (c) {
      var li = el("li");
      li.appendChild(el("span", "", c.label || c.key));
      li.appendChild(el("span", c.points > 0 ? "points" : "points zero", "+" + c.points));
      list.appendChild(li);
    });
    parent.appendChild(el("h3", "", "Checks that need attention"));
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
    bar.setAttribute("aria-label", "Clean percentage");
    parent.appendChild(bar);
  }

  function render(data) {
    resultBox.textContent = "";
    resultBox.hidden = false;

    var status = data.status;
    var reason = data.reason_code || "";
    var box = el("div");

    if (status === "approved") {
      box.appendChild(el("p", "eyebrow", "Verified"));
      box.appendChild(el("h1", "", "You are verified"));
      renderScore(box, data);
      box.appendChild(el("p", "", data.message || "Welcome in. The verified role is granted in the server within a few seconds."));
      addChecks(box, data.checks);
      box.appendChild(el("p", "muted small", "Vouch kept only salted hashes and coarse connection data from this check. The raw values are already gone."));
    } else if (status === "review") {
      box.appendChild(el("p", "eyebrow", "Held for review"));
      box.appendChild(el("h1", "", "A moderator will review your account"));
      renderScore(box, data);
      box.appendChild(el("p", "muted small", "This percentage reflects the final result, including score and account correlation checks."));
      box.appendChild(el("p", "", data.message || "Your account is held for moderator review. You do not need to do anything now."));
      if (data.review_reason) {
        var why = el("p", "small");
        why.appendChild(el("strong", "", "Why held: "));
        why.appendChild(document.createTextNode(String(data.review_reason)));
        box.appendChild(why);
      }
      addChecks(box, data.checks, "No score signals fired. The hold comes from the account correlation check.");
      var appeal = el("a", "button secondary", "Open an appeal");
      appeal.href = "/appeal?guild_id=" + encodeURIComponent(guildId);
      box.appendChild(appeal);
    } else if (status === "retry") {
      box.appendChild(el("p", "eyebrow", "Temporarily unavailable"));
      box.appendChild(el("h1", "", "The network check did not finish"));
      box.appendChild(el("p", "", data.message || "The network check could not finish. Wait a moment and try again. No verified role was granted."));
      var retryBtn = el("button", "button", "Try again");
      retryBtn.type = "button";
      retryBtn.addEventListener("click", function () { runCheck(); });
      box.appendChild(retryBtn);
      box.appendChild(el("p", "muted small", "You were not accused of anything. The check simply needs another try."));
    } else if (reason === "prohibited_connection" || reason === "account_age") {
      // Final decision: no retry button and no appeal shortcut.
      box.appendChild(el("p", "eyebrow", "Verification ended"));
      box.appendChild(el("h1", "", "Verification could not continue"));
      box.appendChild(el("p", "", data.message || "Your current network connection is not supported for verification. Ask a moderator for a new private link."));
      var note = el("p", "muted small", reason === "prohibited_connection"
        ? "This decision is final for this link. The link no longer works. Ask a moderator for a new private link after you change your connection."
        : "Your account does not meet this server's minimum account age. Ask a moderator for help.");
      box.appendChild(note);
    } else {
      box.appendChild(el("p", "eyebrow", "Blocked"));
      box.appendChild(el("h1", "", "Verification blocked"));
      renderScore(box, data);
      box.appendChild(el("p", "", data.message || "We could not verify this account. If you think this is a mistake, you can ask a moderator to review it."));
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
    resultBox.appendChild(el("p", "", message || "We could not securely validate your connection. Please try again later."));
    var retry = el("button", "button", "Try again");
    retry.type = "button";
    retry.addEventListener("click", function () { runCheck(); });
    resultBox.appendChild(retry);
    loading.hidden = true;
  }

  async function runCheck() {
    resultBox.hidden = true;
    loading.hidden = false;
    try {
      var turnstileToken = "";
      if (turnstileSiteKey) {
        turnstileToken = await waitForTurnstileToken(30000);
        if (!turnstileToken) {
          renderError("Complete the security check and try again.");
          return;
        }
        // Tokens are single use: request a fresh one for any retry.
        resetTurnstile();
      }
      var fingerprint = await collectFingerprint();
      var deviceFingerprint = await collectDeviceFingerprint();
      var structured = await collectStructuredFingerprint();
      var response = await fetch(api, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({
          fingerprint: fingerprint,
          device_fingerprint: deviceFingerprint,
          timezone: browserTimezone(),
          fingerprint_version: "3",
          fingerprint_data: structured,
          turnstile_token: turnstileToken
        }),
        credentials: "same-origin"
      });
      var data = await response.json().catch(function () { return {}; });
      if (!response.ok) {
        if (response.status === 401) {
          window.location.href = "/";
          return;
        }
        renderError(typeof data.error === "string" ? data.error : "The check could not run. Please try again later.");
        return;
      }
      render(data);
    } catch (e) {
      renderError("We could not securely validate your connection. Please try again later.");
    }
  }

  if (turnstileSiteKey) {
    waitForTurnstileScript(0);
  }
  runCheck();
})();
