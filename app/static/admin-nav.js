

(function () {
  const SIDEBAR_STORAGE_KEY = "istrust.admin.sidebar-width";
  const SIDEBAR_MIN = 216;
  const SIDEBAR_MAX = 376;
  const SIDEBAR_DEFAULT = 256;

  function sidebarLimit() {
    return Math.max(SIDEBAR_MIN, Math.min(SIDEBAR_MAX, window.innerWidth - 600));
  }

  function setupSidebarResize() {
    const layout = document.querySelector("[data-admin-layout]");
    const resizer = document.querySelector("[data-sidebar-resizer]");
    if (!layout || !resizer) return;

    let preferredWidth = SIDEBAR_DEFAULT;
    let pointerId = null;
    try {
      const saved = Number(window.localStorage.getItem(SIDEBAR_STORAGE_KEY));
      if (Number.isFinite(saved) && saved >= SIDEBAR_MIN && saved <= SIDEBAR_MAX) {
        preferredWidth = saved;
      }
    } catch (_error) {
      // Resizing remains available when storage is blocked by the browser.
    }

    function applyWidth(width) {
      const maximum = sidebarLimit();
      const next = Math.min(maximum, Math.max(SIDEBAR_MIN, Math.round(width)));
      layout.style.setProperty("--admin-sidebar-width", next + "px");
      resizer.setAttribute("aria-valuemax", String(maximum));
      resizer.setAttribute("aria-valuenow", String(next));
      return next;
    }

    function saveWidth() {
      try {
        window.localStorage.setItem(SIDEBAR_STORAGE_KEY, String(preferredWidth));
      } catch (_error) {
        // The visual control still works for the current page.
      }
    }

    applyWidth(preferredWidth);
    resizer.hidden = false;
    window.addEventListener("resize", () => applyWidth(preferredWidth));

    resizer.addEventListener("pointerdown", (event) => {
      if (event.button !== 0) return;
      event.preventDefault();
      pointerId = event.pointerId;
      resizer.setPointerCapture(pointerId);
      layout.classList.add("is-resizing");
      preferredWidth = applyWidth(event.clientX);
    });

    resizer.addEventListener("pointermove", (event) => {
      if (pointerId === event.pointerId) preferredWidth = applyWidth(event.clientX);
    });

    function finishPointer(event) {
      if (pointerId !== event.pointerId) return;
      pointerId = null;
      layout.classList.remove("is-resizing");
      if (resizer.hasPointerCapture(event.pointerId)) resizer.releasePointerCapture(event.pointerId);
      saveWidth();
    }

    resizer.addEventListener("pointerup", finishPointer);
    resizer.addEventListener("pointercancel", finishPointer);
    resizer.addEventListener("keydown", (event) => {
      let next = Number(resizer.getAttribute("aria-valuenow")) || preferredWidth;
      if (event.key === "ArrowLeft") next -= 16;
      else if (event.key === "ArrowRight") next += 16;
      else if (event.key === "Home") next = SIDEBAR_MIN;
      else if (event.key === "End") next = sidebarLimit();
      else return;
      event.preventDefault();
      preferredWidth = applyWidth(next);
      saveWidth();
    });
    resizer.addEventListener("dblclick", () => {
      preferredWidth = applyWidth(SIDEBAR_DEFAULT);
      saveWidth();
    });
  }

  function currentPath() {
    return window.location.pathname || "/";
  }

  function pathMatches(link, path) {
    const target = link.dataset.navPath || "";
    if (!target) return false;
    if (link.dataset.navMatch === "prefix") {
      return path === target || path.indexOf(target + "/") === 0;
    }
    return path === target;
  }

  function markCurrent() {
    const path = currentPath();
    document.querySelectorAll("[data-admin-nav] .nav-link").forEach((link) => {
      const canonical = link.dataset.navCurrent !== "false";
      const active = canonical && pathMatches(link, path);
      link.classList.toggle("is-current", active);
      if (active) {
        link.setAttribute("aria-current", "page");
      } else {
        link.removeAttribute("aria-current");
      }
    });
  }

  function setMenuState(menu, open) {
    if (!menu) return;
    menu.open = open;
    const toggle = menu.querySelector("summary");
    if (toggle) toggle.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function closeMobileMenu(menu, restoreFocus) {
    if (!menu || !menu.open) return;
    setMenuState(menu, false);
    if (restoreFocus) {
      const toggle = menu.querySelector("summary");
      if (toggle) toggle.focus();
    }
  }

  function setupAccessCount() {
    const count = document.querySelector("[data-access-count]");
    if (!count) return;
    const form = count.closest("form");
    const value = count.querySelector("b");
    function update() {
      value.textContent = String(form.querySelectorAll('input[name="client_ids"]:checked').length);
    }
    form.addEventListener("change", update);
    window.addEventListener("pageshow", update);
    update();
    count.hidden = false;
  }

  document.addEventListener("DOMContentLoaded", () => {
    setupSidebarResize();
    markCurrent();
    setupAccessCount();

    document.querySelectorAll("[data-mobile-menu]").forEach((menu) => {
      const toggle = menu.querySelector("summary");
      if (toggle) toggle.setAttribute("aria-expanded", menu.open ? "true" : "false");
      menu.addEventListener("toggle", () => {
        if (toggle) toggle.setAttribute("aria-expanded", menu.open ? "true" : "false");
      });

      menu.querySelectorAll(".nav-link").forEach((link) => {
        link.addEventListener("click", () => closeMobileMenu(menu, false));
      });
    });

    document.addEventListener("click", (event) => {
      document.querySelectorAll("[data-mobile-menu][open]").forEach((menu) => {
        if (!menu.contains(event.target)) closeMobileMenu(menu, false);
      });
    });

    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      let closed = false;
      document.querySelectorAll("[data-mobile-menu][open]").forEach((menu) => {
        closeMobileMenu(menu, true);
        closed = true;
      });
      if (closed) event.preventDefault();
    });
  });
})();
