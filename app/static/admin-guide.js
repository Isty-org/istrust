

(function () {
  document.addEventListener("DOMContentLoaded", () => {
    const select = document.querySelector("#guide-client-select");
    if (select?.form) select.addEventListener("change", () => select.form.requestSubmit());

    if (!navigator.clipboard?.writeText) return;
    document.querySelectorAll(".copy-button[data-copy-target]").forEach((button) => {
      const target = document.getElementById(button.dataset.copyTarget);
      if (!target) return;
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(target.textContent);
          button.textContent = window.istrustT("Скопировано");
        } catch (_error) {
          button.textContent = window.istrustT("Не удалось");
        }
        window.setTimeout(() => { button.textContent = window.istrustT("Копировать"); }, 1600);
      });
      button.dataset.copyBound = "true";
      button.hidden = false;
    });
  });
})();
