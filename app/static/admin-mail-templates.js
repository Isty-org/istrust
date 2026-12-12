

(function () {
  document.addEventListener("DOMContentLoaded", () => {
    const body = document.querySelector("[data-mail-template-body]");
    if (!body) return;
    const stale = document.querySelector("[data-mail-preview-stale]");
    const markStale = () => { if (stale) stale.hidden = false; };
    body.form.querySelectorAll('[name="subject"], [name="text_body"]').forEach((field) => field.addEventListener("input", markStale));
    document.querySelectorAll("[data-mail-insert]").forEach((button) => {
      button.addEventListener("click", () => {
        const replacement = button.dataset.mailInsert;
        const length = body.value.length - (body.selectionEnd - body.selectionStart) + replacement.length;
        if (body.maxLength >= 0 && length > body.maxLength) { body.focus(); return; }
        body.setRangeText(replacement, body.selectionStart, body.selectionEnd, "end");
        body.dispatchEvent(new Event("input", { bubbles: true }));
        body.focus();
      });
    });
    document.querySelectorAll(".console-mail-variables").forEach((toolbar) => { toolbar.hidden = false; });
  });
})();
