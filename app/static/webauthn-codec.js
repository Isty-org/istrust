
(function () {
  function base64UrlToBuffer(value) {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const raw = window.atob(padded);
    const bytes = new Uint8Array(raw.length);
    for (let index = 0; index < raw.length; index += 1) bytes[index] = raw.charCodeAt(index);
    return bytes.buffer;
  }

  function normalizePublicKey(publicKey) {
    const normalized = { ...publicKey };
    normalized.challenge = base64UrlToBuffer(publicKey.challenge);
    if (publicKey.user) normalized.user = { ...publicKey.user, id: base64UrlToBuffer(publicKey.user.id) };
    for (const field of ["allowCredentials", "excludeCredentials"]) {
      if (Array.isArray(publicKey[field])) {
        normalized[field] = publicKey[field].map((item) => ({ ...item, id: base64UrlToBuffer(item.id) }));
      }
    }
    return normalized;
  }

  function bufferToBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let raw = "";
    for (let index = 0; index < bytes.byteLength; index += 1) raw += String.fromCharCode(bytes[index]);
    return window.btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function serializeCredential(credential) {
    return {
      id: credential.id,
      rawId: bufferToBase64Url(credential.rawId),
      type: credential.type,
      response: {
        ...(credential.response.attestationObject ? { attestationObject: bufferToBase64Url(credential.response.attestationObject) } : {}),
        clientDataJSON: bufferToBase64Url(credential.response.clientDataJSON),
        ...(credential.response.authenticatorData ? {
          authenticatorData: bufferToBase64Url(credential.response.authenticatorData),
          signature: bufferToBase64Url(credential.response.signature),
          userHandle: credential.response.userHandle ? bufferToBase64Url(credential.response.userHandle) : null,
        } : {}),
      },
    };
  }

  window.authWebAuthn = Object.freeze({ normalizePublicKey, serializeCredential });
})();
