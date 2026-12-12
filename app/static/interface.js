


(function () {
  "use strict";

  if (window.__istrustInterfaceLoaded) return;
  window.__istrustInterfaceLoaded = true;

  const english = {
    "Показать пароль": "Show password",
    "Скрыть пароль": "Hide password",
    "Показать": "Show",
    "Скрыть": "Hide",
    "Отправляем...": "Submitting...",
    "Браузер не поддерживает passkeys.": "Your browser does not support passkeys.",
    "Открываем системное окно passkey...": "Opening the passkey prompt...",
    "Не удалось начать регистрацию passkey": "Could not start passkey registration",
    "Passkey не подтверждён": "Passkey was not confirmed",
    "Не удалось добавить passkey.": "Could not add passkey.",
    "да": "yes",
    "публичное": "public",
    "серверное": "confidential",
    "Скопировано": "Copied",
    "Копировать": "Copy",
    "Не удалось": "Failed",
    "Корпоративный OIDC": "Corporate OIDC",
    "Произвольный OAuth2": "Custom OAuth2",
    "Шаблон применён. Проверьте данные приложения и endpoint-ы.": "Template applied. Check the application details and endpoints.",
    "Запрос не выполнен": "Request failed",
    "Загружаю discovery metadata и проверяю JWKS...": "Loading discovery metadata and checking JWKS...",
    "Discovery загружен. JWKS: ": "Discovery loaded. JWKS: ",
    ". Алгоритмы подписи: ": ". Signing algorithms: ",
    "не указаны": "not specified",
    "Проверяю userinfo и читаю claims...": "Checking userinfo and reading claims...",
    "Userinfo проверен. Claims доступны в выпадающих подсказках.": "Userinfo checked. Claims are available in the field suggestions."
  };
  window.istrustT = function (source) {
    return document.documentElement.lang === "en" ? (english[source] || source) : source;
  };

  const SHOW_PASSWORD = window.istrustT("Показать пароль");
  const HIDE_PASSWORD = window.istrustT("Скрыть пароль");
  const SHOW_LABEL = window.istrustT("Показать");
  const HIDE_LABEL = window.istrustT("Скрыть");
  let generatedPasswordId = 0;

  function passwordFieldFor(input) {
    const existingField = input.closest(".password-field");
    if (existingField) return existingField;

    const label = input.closest("label");
    if (label && label.querySelectorAll("input, select, textarea").length === 1) {
      const field = document.createElement("div");
      field.className = "ui-field";
      label.parentNode.insertBefore(field, label);
      field.appendChild(label);
      if (!input.id) {
        generatedPasswordId += 1;
        input.id = "password-field-" + generatedPasswordId;
      }
      label.setAttribute("for", input.id);
      const passwordField = document.createElement("span");
      passwordField.className = "password-field";
      field.appendChild(passwordField);
      passwordField.appendChild(input);
      return passwordField;
    }

    const field = document.createElement("span");
    field.className = "password-field";
    input.parentNode.insertBefore(field, input);
    field.appendChild(input);
    return field;
  }

  function bindPasswordToggle(input, toggle) {
    if (toggle.dataset.interfaceToggleBound === "true") return;
    toggle.type = "button";
    const isVisible = input.type !== "password";
    toggle.setAttribute("aria-pressed", String(isVisible));
    toggle.setAttribute("aria-label", isVisible ? HIDE_PASSWORD : SHOW_PASSWORD);
    if (!toggle.textContent.trim()) toggle.textContent = isVisible ? HIDE_LABEL : SHOW_LABEL;
    if (input.id) toggle.setAttribute("aria-controls", input.id);

    toggle.addEventListener("click", function () {
      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      toggle.setAttribute("aria-pressed", String(isHidden));
      toggle.setAttribute("aria-label", isHidden ? HIDE_PASSWORD : SHOW_PASSWORD);
      toggle.textContent = isHidden ? HIDE_LABEL : SHOW_LABEL;
    });
    toggle.dataset.interfaceToggleBound = "true";
  }

  function addPasswordToggle(input) {
    if (input.dataset.interfacePasswordReady === "true") return;
    const field = passwordFieldFor(input);
    const existingToggle = field.querySelector(".password-toggle");
    if (existingToggle) {
      bindPasswordToggle(input, existingToggle);
      input.dataset.interfacePasswordReady = "true";
      return;
    }

    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "password-toggle";
    toggle.setAttribute("aria-pressed", "false");
    toggle.setAttribute("aria-label", SHOW_PASSWORD);
    toggle.textContent = SHOW_LABEL;
    bindPasswordToggle(input, toggle);

    field.appendChild(toggle);
    input.dataset.interfacePasswordReady = "true";
  }

  function preparePasswordFields() {
    document.querySelectorAll('input[type="password"]').forEach(addPasswordToggle);
  }

  function submitterFor(form, event) {
    if (event.submitter) return event.submitter;
    return form.querySelector('button[type="submit"], input[type="submit"]');
  }

  function rememberAriaDisabled(button) {
    if (!Object.prototype.hasOwnProperty.call(button.dataset, "interfacePreviousAriaDisabled")) {
      button.dataset.interfacePreviousAriaDisabled = button.getAttribute("aria-disabled") || "";
    }
  }

  function rememberAriaLabel(button) {
    if (!Object.prototype.hasOwnProperty.call(button.dataset, "interfacePreviousAriaLabel")) {
      button.dataset.interfacePreviousAriaLabel = button.getAttribute("aria-label") || "";
    }
  }

  function markPending(form, submitter) {
    form.dataset.pending = "true";
    form.setAttribute("aria-busy", "true");

    if (!submitter) return;
    rememberAriaDisabled(submitter);
    submitter.setAttribute("aria-disabled", "true");
    submitter.dataset.interfacePending = "true";

    const pendingLabel = form.dataset.submitLabel || window.istrustT("Отправляем...");
    if (submitter.tagName === "BUTTON") {
      submitter.dataset.interfaceOriginalLabel = submitter.textContent || "";
      submitter.textContent = pendingLabel;
    } else {
      rememberAriaLabel(submitter);
      submitter.setAttribute("aria-label", pendingLabel);
    }
  }

  function resetPendingForm(form) {
    if (form.dataset.pending !== "true") return;
    delete form.dataset.pending;
    form.removeAttribute("aria-busy");

    form.querySelectorAll('[data-interface-pending="true"]').forEach(function (button) {
      if (button.tagName === "BUTTON" && Object.prototype.hasOwnProperty.call(button.dataset, "interfaceOriginalLabel")) {
        button.textContent = button.dataset.interfaceOriginalLabel;
      } else if (button.tagName === "INPUT") {
        const previousLabel = button.dataset.interfacePreviousAriaLabel;
        if (previousLabel) button.setAttribute("aria-label", previousLabel);
        else button.removeAttribute("aria-label");
      }
      if (Object.prototype.hasOwnProperty.call(button.dataset, "interfacePreviousAriaDisabled")) {
        const previous = button.dataset.interfacePreviousAriaDisabled;
        if (previous) button.setAttribute("aria-disabled", previous);
        else button.removeAttribute("aria-disabled");
      }
      delete button.dataset.interfacePending;
      delete button.dataset.interfaceOriginalLabel;
      delete button.dataset.interfacePreviousAriaDisabled;
      delete button.dataset.interfacePreviousAriaLabel;
    });
  }

  function bindPendingForms() {
    document.querySelectorAll("form[data-submit-label]").forEach(function (form) {
      if (form.dataset.asyncForm === "true" || form.dataset.noPending === "true") return;
      if (form.dataset.interfacePendingListener === "true") return;
      form.dataset.interfacePendingListener = "true";

      form.addEventListener("submit", function (event) {
        if (event.defaultPrevented) return;
        if (form.dataset.pending === "true") {
          event.preventDefault();
          return;
        }
        // Do not disable the submitter here: native form serialization still
        // needs its name/value pair, especially for OAuth consent decisions.
        markPending(form, submitterFor(form, event));
      });
    });
  }

  function resetPendingForms() {
    document.querySelectorAll("form[data-submit-label]").forEach(resetPendingForm);
  }


  function bindCopyButtons() {
    document.querySelectorAll("button[data-copy-target]").forEach(function (button) {
      const target = document.getElementById(button.dataset.copyTarget);
      const status = document.getElementById(button.dataset.copyStatus);
      if (!target || !status || !navigator.clipboard?.writeText) return;
      button.hidden = false;
      button.addEventListener("click", async function () {
        try {
          await navigator.clipboard.writeText(target.textContent.trim());
          status.textContent = button.dataset.copySuccess;
        } catch {
          status.textContent = button.dataset.copyError;
        }
      });
    });
  }

  function initialize() {
    preparePasswordFields();
    bindPendingForms();
    bindCopyButtons();
    document.querySelectorAll("[data-pause-seconds]").forEach(function (label) {
      const deadline = Date.now() + Number(label.dataset.pauseSeconds) * 1000;
      const timer = window.setInterval(function () {
        const seconds = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
        label.textContent = seconds ? label.dataset.pauseLabel.replace("{time}", Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0")) : label.dataset.readyLabel;
        if (!seconds) window.clearInterval(timer);
      }, 1000);
    });

    document.querySelectorAll("input.auth-code-input").forEach(function (input) {
      const active = document.activeElement;
      const restoreFocus = active === input || (input.autofocus && (!active || active === document.body));
      const field = document.createElement("span");
      field.className = "auth-code-field";
      const cells = document.createElement("span");
      cells.className = "auth-code-cells";
      cells.setAttribute("aria-hidden", "true");
      for (let index = 0; index < 6; index += 1) {
        const cell = document.createElement("span");
        cell.className = "auth-code-cell";
        cells.appendChild(cell);
      }
      input.parentNode.insertBefore(field, input);
      field.appendChild(input);
      field.appendChild(cells);
      function update() {
        Array.from(cells.children).forEach(function (cell, index) {
          cell.textContent = input.value[index] || "";
          cell.classList.toggle("is-current", index === Math.min(input.selectionStart ?? input.value.length, 5));
        });
      }
      ["input", "focus", "click", "keyup"].forEach(function (name) { input.addEventListener(name, update); });
      update();
      if (restoreFocus) input.focus({ preventScroll: true });
    });
    document.querySelectorAll("[data-resend-seconds]").forEach(function (button) {
      const deadline = Date.now() + Number(button.dataset.resendSeconds) * 1000;
      function update() {
        const remaining = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
        button.disabled = remaining > 0;
        button.textContent = remaining ? button.dataset.countdownLabel.replace("{time}", Math.floor(remaining / 60) + ":" + String(remaining % 60).padStart(2, "0")) : button.dataset.resendLabel;
        return remaining;
      }
      if (update()) {
        const timer = window.setInterval(function () { if (!update()) window.clearInterval(timer); }, 1000);
      }
    });
    document.querySelectorAll("input[data-password-min]").forEach(function (input) {
      const list = document.getElementById(input.getAttribute("aria-describedby"));
      if (!list) return;
      const meter = document.querySelector('[data-password-meter="' + list.id + '"]');
      function updateLength() {
        const length = Array.from(input.value.normalize("NFC")).length;
        if (meter) {
          meter.hidden = false;
          meter.value = Math.min(length, Number(input.dataset.passwordMin));
        }
        list.querySelectorAll("[data-password-length]").forEach(function (item) {
          item.dataset.met = String(length >= Number(input.dataset.passwordMin));
        });
      }
      input.addEventListener("input", updateLength);
      input.addEventListener("change", updateLength);
      updateLength();
    });
  }

  function syncSwitches() {
    document.querySelectorAll('input[type="checkbox"][role="switch"]').forEach(function (input) {
      input.setAttribute("aria-checked", String(input.checked));
    });
  }
  document.addEventListener("change", function (event) {
    if (event.target.matches('input[type="checkbox"][role="switch"]')) syncSwitches();
  });
  window.addEventListener("pageshow", syncSwitches);
  syncSwitches();

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initialize, { once: true });
  } else {
    initialize();
  }
  window.addEventListener("pageshow", resetPendingForms);
}());
