/* Vouch interface behaviour: theme toggle, responsive sidebar, confirm
   dialogs, form pending state and toast messages. No third-party code. */
(function () {
  "use strict";

  var root = document.documentElement;
  var THEME_KEY = "vouch-theme";

  function applyTheme(theme) {
    if (theme === "light" || theme === "dark") {
      root.setAttribute("data-theme", theme);
    } else {
      root.removeAttribute("data-theme");
    }
    var buttons = document.querySelectorAll("[data-theme-toggle]");
    buttons.forEach(function (btn) {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      btn.setAttribute("aria-label", "Switch to " + next + " theme");
      btn.setAttribute("title", "Switch to " + next + " theme");
    });
  }

  try {
    var saved = window.localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark") applyTheme(saved);
  } catch (e) { /* storage unavailable */ }
  applyTheme(root.getAttribute("data-theme") || "");

  document.addEventListener("click", function (event) {
    var themeBtn = event.target.closest("[data-theme-toggle]");
    if (themeBtn) {
      var current = root.getAttribute("data-theme");
      var prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      var next = current ? (current === "dark" ? "light" : "dark") : (prefersDark ? "light" : "dark");
      applyTheme(next);
      try { window.localStorage.setItem(THEME_KEY, next); } catch (e) { /* ignore */ }
      return;
    }
    var sidebarBtn = event.target.closest("[data-sidebar-toggle]");
    if (sidebarBtn) {
      var open = document.body.classList.toggle("sidebar-open");
      sidebarBtn.setAttribute("aria-expanded", open ? "true" : "false");
      return;
    }
    var closeSidebar = event.target.closest(".sidebar a");
    if (closeSidebar && window.matchMedia && window.matchMedia("(max-width: 900px)").matches) {
      document.body.classList.remove("sidebar-open");
    }
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && document.body.classList.contains("sidebar-open")) {
      document.body.classList.remove("sidebar-open");
    }
  });

  /* Confirmation dialog for destructive forms. Without JavaScript the form
     still submits normally. */
  var dialog = document.getElementById("confirm-dialog");
  var pendingForm = null;
  if (dialog && typeof dialog.showModal === "function") {
    var messageEl = document.getElementById("confirm-dialog-message");
    var confirmBtn = document.getElementById("confirm-dialog-confirm");
    var cancelBtn = document.getElementById("confirm-dialog-cancel");
    document.addEventListener("submit", function (event) {
      var form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      var message = form.getAttribute("data-confirm");
      if (!message) return;
      if (form.dataset.confirmed === "1") return;
      event.preventDefault();
      pendingForm = form;
      if (messageEl) messageEl.textContent = message;
      if (confirmBtn) confirmBtn.textContent = form.getAttribute("data-confirm-label") || "Confirm";
      dialog.showModal();
    });
    if (confirmBtn) {
      confirmBtn.addEventListener("click", function () {
        if (!pendingForm) return;
        pendingForm.dataset.confirmed = "1";
        var formToSubmit = pendingForm;
        pendingForm = null;
        dialog.close();
        formToSubmit.submit();
      });
    }
    if (cancelBtn) {
      cancelBtn.addEventListener("click", function () {
        pendingForm = null;
        dialog.close();
      });
    }
    dialog.addEventListener("cancel", function () { pendingForm = null; });
  }

  /* Prevent double submits and show a pending state on buttons. */
  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    var buttons = form.querySelectorAll("button[type='submit'], button:not([type])");
    window.setTimeout(function () {
      buttons.forEach(function (btn) {
        if (btn.form !== form) return;
        btn.disabled = true;
        btn.setAttribute("aria-busy", "true");
      });
    }, 0);
  });

  /* Toast auto-dismiss */
  document.querySelectorAll(".toast").forEach(function (toast) {
    window.setTimeout(function () {
      toast.setAttribute("hidden", "");
    }, 6000);
  });
})();
