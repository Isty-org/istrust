
(function () {
  function sync(detail) {
    const summary = detail.querySelector("summary");
    if (summary) summary.setAttribute("aria-expanded", detail.open ? "true" : "false");
  }

  function close(detail, restoreFocus) {
    if (!detail || !detail.open) return;
    detail.open = false;
    sync(detail);
    if (restoreFocus) {
      const summary = detail.querySelector("summary");
      if (summary) summary.focus();
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".help-wrap").forEach((detail) => {
      sync(detail);
      detail.addEventListener("toggle", () => {
        sync(detail);
        if (detail.open) {
          document.querySelectorAll(".help-wrap[open]").forEach((other) => {
            if (other !== detail) close(other, false);
          });
        }
      });
    });

    document.addEventListener("click", (event) => {
      document.querySelectorAll(".help-wrap[open]").forEach((detail) => {
        if (!detail.contains(event.target)) close(detail, false);
      });
    });

    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      const open = document.querySelector(".help-wrap[open]");
      if (!open) return;
      close(open, true);
      event.preventDefault();
    });
  });
})();
