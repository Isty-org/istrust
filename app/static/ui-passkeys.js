

const addPasskeyButton = document.getElementById("add-passkey");
const passkeyStatus = document.getElementById("passkey-status");

function setStatus(text) {
  if (passkeyStatus) passkeyStatus.textContent = text;
}


const passkeyCodec = window.authWebAuthn;



document.querySelectorAll("form[data-passkey-login], form[data-passkey-step-up]").forEach((form) => {
  const button = form.querySelector('button[type="submit"]');
  const status = form.querySelector('[role="status"]');
  button.disabled = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    button.disabled = true;
    try {
      if (!window.PublicKeyCredential || !navigator.credentials) throw new Error(form.dataset.unsupported);
      status.textContent = form.dataset.opening;
      const headers = { "Content-Type": "application/json", "X-CSRF-Token": form.elements.csrf_token.value };
      const stepUp = form.hasAttribute("data-passkey-step-up");
      const base = stepUp ? "/ui/confirm/passkey" : "/ui/login/passkey";
      const optionsResponse = await window.authFetch(base + "/options", {
        method: "POST", headers,
        body: JSON.stringify(stepUp ? { next: form.elements.next.value } : { context: form.elements.context.value, identifier: form.elements.identifier?.value || "", mfa: form.dataset.mfa === "true" }),
      });
      const options = await optionsResponse.json();
      if (!optionsResponse.ok) throw new Error(options.detail || form.dataset.failed);
      const credential = await navigator.credentials.get({ publicKey: passkeyCodec.normalizePublicKey(options.public_key) });
      if (!credential) throw new Error(form.dataset.failed);
      const response = await window.authFetch(base + "/verify", { method: "POST", headers,
        body: JSON.stringify({ challenge_token: options.challenge_token, credential: passkeyCodec.serializeCredential(credential) }) });
      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || form.dataset.failed);
      window.authNavigate(result.redirect);
    } catch (error) {
      status.textContent = error.name === "NotAllowedError" ? form.dataset.cancelled : (error.message || form.dataset.failed);
      button.disabled = false;
    }
  });
});

if (addPasskeyButton) {
  addPasskeyButton.addEventListener("click", async () => {
    try {
      if (!window.PublicKeyCredential) {
        setStatus(window.istrustT("Браузер не поддерживает passkeys."));
        return;
      }
      const name = document.getElementById("passkey-name").value || "Passkey";
      const csrfToken = addPasskeyButton.dataset.csrf || "";
      setStatus(window.istrustT("Открываем системное окно passkey..."));
      const optionsResponse = await window.authFetch("/ui/security/passkeys/options", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        body: JSON.stringify({ name }),
      });
      const options = await optionsResponse.json();
      if (optionsResponse.status === 409 && options.detail?.redirect) {
        window.authNavigate(options.detail.redirect);
        return;
      }
      if (!optionsResponse.ok) throw new Error(window.istrustT("Не удалось начать регистрацию passkey"));
      const credential = await navigator.credentials.create({
        publicKey: passkeyCodec.normalizePublicKey(options.public_key),
      });
      const verifyResponse = await window.authFetch("/ui/security/passkeys/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        body: JSON.stringify({
          challenge_token: options.challenge_token,
          credential: passkeyCodec.serializeCredential(credential),
          name,
        }),
      });
      if (verifyResponse.status === 409) {
        const result = await verifyResponse.json();
        if (result.detail?.redirect) {
          window.authNavigate(result.detail.redirect);
          return;
        }
      }
      if (!verifyResponse.ok) throw new Error(window.istrustT("Passkey не подтверждён"));
      window.authReload();
    } catch (error) {
      setStatus(error.message || window.istrustT("Не удалось добавить passkey."));
    }
  });
}
