



(() => {
  "use strict";
  if (!window.PublicKeyCredential || !navigator.credentials || !window.authWebAuthn) return;
  document.querySelectorAll("[data-admin-passkey]").forEach((panel) => {
    const button = panel.querySelector("[data-passkey-start]");
    const cancel = panel.querySelector("[data-passkey-cancel]");
    const status = panel.querySelector('[role="status"]');
    const form = panel.closest("form");
    const registering = panel.dataset.adminPasskey === "register";
    const totp = panel.dataset.adminPasskey === "totp";
    const endpoint = totp ? "/admin/account/totp/setup" : registering ? "/admin/account/passkeys" : "/admin/login/passkey";
    let controller;
    button.hidden = false;
    if (registering) {
      form.closest(".admin-passkey-enroll").hidden = false;
      document.querySelector("[data-passkey-unavailable]").hidden = true;
      form.addEventListener("submit", (event) => { event.preventDefault(); button.click(); });
    }
    cancel.addEventListener("click", () => controller?.abort());
    button.addEventListener("click", async () => {
      const identifier = form.elements.identifier;
      if (registering && !form.reportValidity()) return;
      if (!registering && !totp && !identifier.reportValidity()) return;
      button.disabled = true;
      cancel.hidden = false;
      controller = new AbortController();
      const headers = {"Content-Type": "application/json", "Accept": "application/json",
        "X-CSRF-Token": form.elements.csrf_token.value};
      const post = async (suffix, data) => {
        const response = await fetch(endpoint + suffix, {method: "POST", headers,
          signal: controller.signal, body: JSON.stringify(data)});
        const result = await response.json();
        if (!response.ok) throw new Error(result.detail || panel.dataset.failed);
        return result;
      };
      try {
        status.textContent = panel.dataset.opening;
        const options = await post("/options", registering ? {
          name: form.elements.name.value,
          current_password: form.elements.current_password?.value,
          mfa_code: form.elements.mfa_code?.value,
        } : totp ? {} : {identifier: identifier.value});
        if (registering) {
          if (form.elements.current_password) form.elements.current_password.value = "";
          if (form.elements.mfa_code) form.elements.mfa_code.value = "";
        }
        const args = {publicKey: window.authWebAuthn.normalizePublicKey(options.public_key),
          signal: controller.signal};
        const credential = registering ? await navigator.credentials.create(args) : await navigator.credentials.get(args);
        if (!credential) throw new Error(panel.dataset.failed);
        if (totp) {
          form.elements.challenge_token.value = options.challenge_token;
          form.elements.credential.value = JSON.stringify(window.authWebAuthn.serializeCredential(credential));
          form.requestSubmit();
          return;
        }
        const result = await post("/verify", {challenge_token: options.challenge_token,
          credential: window.authWebAuthn.serializeCredential(credential)});
        window.location.assign(result.redirect);
      } catch (error) {
        status.textContent = ["NotAllowedError", "AbortError"].includes(error.name) ? panel.dataset.cancelled
          : (error.message || panel.dataset.failed);
      } finally {
        button.disabled = false;
        cancel.hidden = true;
        controller = undefined;
      }
    });
  });
})();
