/* miniRadius: tiny progressive-enhancement helpers, no frameworks. */
(function () {
  "use strict";

  // Confirm irreversible actions: <button data-confirm="...">
  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!form || !form.dataset) return;
    if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
      event.preventDefault();
      return;
    }
    // Disable the submit button briefly so double clicks do not double-post.
    var button = form.querySelector("button[type=submit]");
    if (button) {
      window.setTimeout(function () { button.disabled = true; }, 0);
      window.setTimeout(function () { button.disabled = false; }, 4000);
    }
  });

  // Copy-to-clipboard for codes: <button data-copy="CODE">
  document.addEventListener("click", function (event) {
    var target = event.target.closest("[data-copy]");
    if (!target) return;
    event.preventDefault();
    var text = target.getAttribute("data-copy");
    var done = function () {
      var old = target.textContent;
      target.textContent = "کپی شد";
      window.setTimeout(function () { target.textContent = old; }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {});
    }
  });

  // Auto-submit the admin filter form when a select changes.
  document.querySelectorAll("form[data-autosubmit] select").forEach(function (select) {
    select.addEventListener("change", function () { select.form.requestSubmit(); });
  });

  // Sidebar: desktop collapse (persisted) + mobile drawer.
  var shell = document.getElementById("shell");
  var colBtn = document.getElementById("colBtn");
  var colLbl = document.getElementById("colLbl");
  function setCollapsed(collapsed, save) {
    shell.classList.toggle("col", collapsed);
    if (colBtn) {
      colBtn.setAttribute("aria-expanded", String(!collapsed));
      colBtn.setAttribute("aria-label", collapsed ? "باز کردن منو" : "جمع کردن منو");
    }
    if (colLbl) colLbl.textContent = collapsed ? "بازکردن منو" : "جمع‌کردن منو";
    if (save) {
      try { window.localStorage.setItem("mr-nav", collapsed ? "col" : "open"); } catch (e) {}
    }
  }
  if (shell && colBtn) {
    var saved = null;
    try { saved = window.localStorage.getItem("mr-nav"); } catch (e) {}
    if (saved === "col") setCollapsed(true, false);
    colBtn.addEventListener("click", function () {
      setCollapsed(!shell.classList.contains("col"), true);
    });
  }
  var menuBtn = document.getElementById("menuBtn");
  var backdrop = document.getElementById("bd");
  function closeDrawer() {
    shell.classList.remove("open");
    if (menuBtn) menuBtn.setAttribute("aria-expanded", "false");
  }
  if (shell && menuBtn) {
    menuBtn.addEventListener("click", function () {
      shell.classList.add("open");
      menuBtn.setAttribute("aria-expanded", "true");
      var active = shell.querySelector(".slink.on") || shell.querySelector(".slink");
      if (active) active.focus();
    });
    if (backdrop) backdrop.addEventListener("click", closeDrawer);
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && shell.classList.contains("open")) {
        closeDrawer();
        menuBtn.focus();
      }
    });
  }

  // Theme: manual dark/light override persisted across visits; without a
  // stored choice the OS preference (CSS media query) applies.
  var themeBtn = document.getElementById("themeBtn");
  var themeLbl = document.getElementById("themeLbl");
  var themeIcon = document.getElementById("themeIcon");
  var MOON = '<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13.5A8.5 8.5 0 1 1 10.5 4a6.8 6.8 0 0 0 9.5 9.5z"/></svg>';
  var SUN = '<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3.4"/><path d="M12 2.5v2.6M12 18.9v2.6M2.5 12h2.6M18.9 12h2.6M5 5l1.8 1.8M17.2 17.2L19 19M19 5l-1.8 1.8M6.8 17.2L5 19"/></svg>';
  function effectiveDark() {
    var attr = document.documentElement.dataset.theme;
    if (attr) return attr === "dark";
    var stored = null;
    try { stored = window.localStorage.getItem("mr-theme"); } catch (e) {}
    if (stored) return stored === "dark";
    return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  }
  function syncThemeBtn(dark) {
    if (!themeBtn) return;
    themeBtn.setAttribute("aria-pressed", String(dark));
    themeBtn.setAttribute("aria-label", dark ? "حالت روشن" : "حالت تیره");
    if (themeLbl) themeLbl.textContent = dark ? "حالت روشن" : "حالت تیره";
    if (themeIcon) themeIcon.innerHTML = dark ? SUN : MOON;
  }
  if (themeBtn) {
    syncThemeBtn(effectiveDark());
    themeBtn.addEventListener("click", function () {
      var nextDark = !effectiveDark();
      document.documentElement.dataset.theme = nextDark ? "dark" : "light";
      try { window.localStorage.setItem("mr-theme", nextDark ? "dark" : "light"); } catch (e) {}
      syncThemeBtn(nextDark);
    });
  }
})();
