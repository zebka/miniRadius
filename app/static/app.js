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
})();
