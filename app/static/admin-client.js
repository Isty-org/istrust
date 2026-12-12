
(function () {
  "use strict";
  const form = document.querySelector("form[data-client-settings]");
  if (!form) return;
  const bar = form.querySelector("[data-client-save-bar]");
  const note = form.querySelector("[data-client-change-note]");
  function settingsSnapshot() {
    return JSON.stringify(Array.from(new FormData(form).entries()).filter(function (entry) {
      return !["csrf_token", "current_password", "mfa_code"].includes(entry[0]);
    }));
  }
  const original = settingsSnapshot();
  function showChanges() {
    const changed = original !== settingsSnapshot();
    bar.classList.toggle("is-dirty", changed);
    const message = changed ? note.dataset.changed : note.dataset.saved;
    if (note.textContent !== message) note.textContent = message;
  }
  form.addEventListener("input", showChanges);
  form.addEventListener("change", showChanges);
  window.addEventListener("pageshow", showChanges);
  showChanges();

  const copyButton = document.querySelector("[data-copy-client]");
  const value = document.querySelector("[data-client-id]");
  const result = document.querySelector("[data-client-copy-result]");
  if (copyButton && value && result && navigator.clipboard) {
    copyButton.hidden = false;
    copyButton.addEventListener("click", async function () {
      try {
        await navigator.clipboard.writeText(value.textContent.trim());
        result.textContent = copyButton.dataset.success;
      } catch (_error) {
        result.textContent = copyButton.dataset.failure;
      }
    });
  }
}());
