

(function () {
  function buttonsFor(root) {
    return Array.from(root.querySelectorAll("[data-tab-target]"));
  }

  function activate(root, id, moveFocus) {
    if (!id) return;
    const buttons = buttonsFor(root);
    const activeButton = buttons.find((button) => button.dataset.tabTarget === id);
    if (!activeButton) return;
    const list = root.querySelector("[data-tabs-list]");
    if (list) list.setAttribute("role", "tablist");

    root.querySelectorAll("[data-tab-panel]").forEach((panel) => {
      const active = panel.id === id;
      panel.setAttribute("role", "tabpanel");
      panel.setAttribute("aria-labelledby", panel.id + "-tab");
      panel.classList.toggle("is-active", active);
      panel.hidden = !active;
    });
    buttons.forEach((button) => {
      const active = button === activeButton;
      button.setAttribute("role", "tab");
      button.classList.toggle("is-active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
      button.setAttribute("tabindex", active ? "0" : "-1");
      if (button.tagName === "A") {
        if (active) button.setAttribute("aria-current", "page");
        else button.removeAttribute("aria-current");
      }
    });
    if (moveFocus) activeButton.focus();
  }

  function replaceHash(id) {
    try {
      history.replaceState(null, "", "#" + id);
    } catch (_error) {
      window.location.hash = id;
    }
  }

  function activateFromHash(roots, hash) {
    if (!hash) return false;
    let handled = false;
    roots.forEach((root) => {
      if (buttonsFor(root).some((button) => button.dataset.tabTarget === hash)) {
        activate(root, hash, false);
        handled = true;
      }
    });
    return handled;
  }

  document.addEventListener("DOMContentLoaded", () => {
    const roots = Array.from(document.querySelectorAll("[data-tabs-root]"));
    roots.forEach((root) => {
      const buttons = buttonsFor(root);
      if (!buttons.length) return;
      const hash = window.location.hash ? window.location.hash.slice(1) : "";
      const initial = buttons.some((button) => button.dataset.tabTarget === hash)
        ? hash
        : buttons.find((button) => button.classList.contains("is-active"))?.dataset.tabTarget || buttons[0].dataset.tabTarget;
      activate(root, initial, false);

      buttons.forEach((button, index) => {
        button.addEventListener("click", (event) => {
          if (button.tagName === "A") event.preventDefault();
          const id = button.dataset.tabTarget;
          activate(root, id, false);
          if (id) replaceHash(id);
        });
        button.addEventListener("keydown", (event) => {
          if (!["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp", "Home", "End"].includes(event.key)) return;
          event.preventDefault();
          let nextIndex = index;
          if (event.key === "ArrowRight" || event.key === "ArrowDown") nextIndex = (index + 1) % buttons.length;
          if (event.key === "ArrowLeft" || event.key === "ArrowUp") nextIndex = (index - 1 + buttons.length) % buttons.length;
          if (event.key === "Home") nextIndex = 0;
          if (event.key === "End") nextIndex = buttons.length - 1;
          const next = buttons[nextIndex];
          activate(root, next.dataset.tabTarget, true);
          replaceHash(next.dataset.tabTarget);
        });
      });
    });

    document.addEventListener("click", (event) => {
      const link = event.target.closest('a[href^="#"]');
      if (!link) return;
      const id = link.getAttribute("href").slice(1);
      if (!activateFromHash(roots, id)) return;
      event.preventDefault();
      replaceHash(id);
    });

    window.addEventListener("hashchange", () => {
      activateFromHash(roots, window.location.hash.slice(1));
    });
  });
})();
