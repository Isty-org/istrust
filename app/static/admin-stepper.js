
(function () {
  function targetsFor(root) {
    return Array.from(root.querySelectorAll("[data-step-target]"));
  }

  function rememberStep(id) {
    try {
      const url = new URL(window.location.href);
      url.searchParams.set("step", id);
      url.hash = "step-panel-" + id;
      history.replaceState(null, "", url);
    } catch (_error) { /* Native GET links remain available. */ }
  }

  function activate(root, id, moveFocus) {
    if (!id) return;
    const targets = targetsFor(root);
    const activeTarget = targets.find((target) => target.dataset.stepTarget === id);
    if (!activeTarget) return;

    const panels = Array.from(root.querySelectorAll("[data-step-panel]"));
    targets.forEach((target) => {
      const panel = panels.find((candidate) => candidate.dataset.stepPanel === target.dataset.stepTarget);
      if (panel) {
        if (!panel.id) panel.id = "step-panel-" + panel.dataset.stepPanel;
        target.setAttribute("aria-controls", panel.id);
      }
    });
    panels.forEach((panel) => {
      const panelId = panel.dataset.stepPanel;
      if (!panel.id) panel.id = "step-panel-" + panelId;
      const active = panelId === id;
      panel.classList.toggle("is-active", active);
      panel.hidden = !active;
    });
    targets.forEach((target) => {
      const active = target === activeTarget;
      target.classList.toggle("is-active", active);
      if (active) target.setAttribute("aria-current", "step");
      else target.removeAttribute("aria-current");
    });
    if (moveFocus) activeTarget.focus();
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("[data-stepper-root]").forEach((root) => {
      const targets = targetsFor(root);
      if (!targets.length) return;
      const initial = targets.find((target) => target.classList.contains("is-active"))?.dataset.stepTarget || targets[0].dataset.stepTarget;
      activate(root, initial, false);

      targets.forEach((target, index) => {
        target.addEventListener("click", (event) => {
          if (target.tagName === "A") event.preventDefault();
          activate(root, target.dataset.stepTarget, false);
          rememberStep(target.dataset.stepTarget);
        });
        target.addEventListener("keydown", (event) => {
          if (!["ArrowDown", "ArrowRight", "ArrowUp", "ArrowLeft", "Home", "End"].includes(event.key)) return;
          event.preventDefault();
          let nextIndex = index;
          if (event.key === "ArrowDown" || event.key === "ArrowRight") nextIndex = (index + 1) % targets.length;
          if (event.key === "ArrowUp" || event.key === "ArrowLeft") nextIndex = (index - 1 + targets.length) % targets.length;
          if (event.key === "Home") nextIndex = 0;
          if (event.key === "End") nextIndex = targets.length - 1;
          activate(root, targets[nextIndex].dataset.stepTarget, true);
          rememberStep(targets[nextIndex].dataset.stepTarget);
        });
      });
    });
  });
})();
