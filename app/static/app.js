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
})();
