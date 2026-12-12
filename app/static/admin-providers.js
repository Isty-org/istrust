
(function () {
  const templates = {
    yandex: {
      name: "Yandex ID",
      issuer: "https://oauth.yandex.com",
      discovery_url: "",
      authorization_endpoint: "https://oauth.yandex.com/authorize",
      token_endpoint: "https://oauth.yandex.com/token",
      userinfo_endpoint: "https://login.yandex.ru/info",
      jwks_uri: "",
      scopes: "login:info login:email login:avatar",
      scope_separator: ",",
      userinfo_auth_scheme: "OAuth",
      allowed_endpoint_hosts: "oauth.yandex.com\nlogin.yandex.ru",
      claim_external_id: "id",
      claim_email: "default_email",
      claim_email_verified: "",
      claim_phone: "",
      claim_phone_verified: "",
      claim_username: "login",
      claim_name: "real_name",
      claim_picture: "default_avatar_id"
    },
    vk: {
      name: "VK ID",
      issuer: "https://id.vk.com",
      discovery_url: "",
      authorization_endpoint: "https://id.vk.com/authorize",
      token_endpoint: "https://id.vk.com/oauth2/auth",
      userinfo_endpoint: "https://id.vk.com/oauth2/user_info",
      jwks_uri: "",
      scopes: "email phone",
      scope_separator: " ",
      userinfo_auth_scheme: "Bearer",
      allowed_endpoint_hosts: "id.vk.com",
      claim_external_id: "sub",
      claim_email: "email",
      claim_email_verified: "",
      claim_phone: "phone",
      claim_phone_verified: "",
      claim_username: "",
      claim_name: "",
      claim_picture: ""
    },
    corporate_oidc: {
      name: window.istrustT("Корпоративный OIDC"),
      issuer: "https://idp.company.example",
      discovery_url: "https://idp.company.example/.well-known/openid-configuration",
      authorization_endpoint: "",
      token_endpoint: "",
      userinfo_endpoint: "",
      jwks_uri: "",
      scopes: "openid email profile",
      scope_separator: " ",
      userinfo_auth_scheme: "Bearer",
      allowed_endpoint_hosts: "idp.company.example",
      claim_external_id: "sub",
      claim_email: "email",
      claim_email_verified: "email_verified",
      claim_phone: "phone_number",
      claim_phone_verified: "phone_number_verified",
      claim_username: "preferred_username",
      claim_name: "name",
      claim_picture: "picture"
    },
    custom_oauth2: {
      name: window.istrustT("Произвольный OAuth2"),
      issuer: "",
      discovery_url: "",
      authorization_endpoint: "",
      token_endpoint: "",
      userinfo_endpoint: "",
      jwks_uri: "",
      scopes: "openid email profile",
      scope_separator: " ",
      userinfo_auth_scheme: "Bearer",
      allowed_endpoint_hosts: "",
      claim_external_id: "sub",
      claim_email: "email",
      claim_email_verified: "email_verified",
      claim_phone: "phone_number",
      claim_phone_verified: "phone_number_verified",
      claim_username: "preferred_username",
      claim_name: "name",
      claim_picture: "picture"
    }
  };

  function form() {
    return document.getElementById("provider-wizard-form");
  }

  function field(name) {
    const root = form();
    return root ? root.elements[name] : null;
  }

  function setValue(name, value) {
    const node = field(name);
    if (!node || node.type === "checkbox") return;
    node.value = value || "";
  }

  function status(message, kind) {
    const node = document.getElementById("provider-wizard-status");
    if (!node) return;
    node.textContent = message || "";
    node.className = "wizard-status " + (kind || "");
  }

  function updateClaimOptions(keys) {
    const datalist = document.getElementById("provider-claim-options");
    if (!datalist) return;
    const seen = new Set();
    datalist.innerHTML = "";
    (keys || []).forEach((key) => {
      if (!key || seen.has(key)) return;
      seen.add(key);
      const option = document.createElement("option");
      option.value = key;
      datalist.appendChild(option);
    });
  }

  function applyTemplate(name) {
    const preset = templates[name] || templates.custom_oauth2;
    setValue("template", name);
    Object.entries(preset).forEach(([key, value]) => setValue(key, key === "name" ? window.istrustT(value) : value));
    const templateSelect = field("template");
    if (templateSelect) templateSelect.addEventListener("change", () => applyTemplate(templateSelect.value));
    updateClaimOptions([
      preset.claim_external_id,
      preset.claim_email,
      preset.claim_email_verified,
      preset.claim_phone,
      preset.claim_phone_verified,
      preset.claim_username,
      preset.claim_name,
      preset.claim_picture
    ]);
    status(window.istrustT("Шаблон применён. Проверьте данные приложения и endpoint-ы."), "ok");
  }

  function formDataForPreview(extra) {
    const data = new FormData(form());
    Object.entries(extra || {}).forEach(([key, value]) => data.set(key, value));
    return data;
  }

  async function postForm(url, data) {
    const response = await fetch(url, {
      method: "POST",
      body: data,
      headers: { "Accept": "application/json" }
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = payload.detail || window.istrustT("Запрос не выполнен");
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    }
    return payload;
  }

  function fillEndpoints(endpoints) {
    Object.entries(endpoints || {}).forEach(([key, value]) => {
      if (value) setValue(key, value);
    });
  }

  function normalizeScopes(scopes) {
    if (!Array.isArray(scopes) || scopes.length === 0) return;
    const useful = scopes.filter((scope) => ["openid", "email", "profile", "phone", "offline_access"].includes(scope));
    setValue("scopes", (useful.length ? useful : scopes.slice(0, 6)).join(" "));
  }

  async function loadDiscovery() {
    status(window.istrustT("Загружаю discovery metadata и проверяю JWKS..."), "warn");
    const payload = await postForm("/admin/providers/discovery-preview", formDataForPreview());
    fillEndpoints(payload.endpoints);
    normalizeScopes(payload.scopes_supported);
    updateClaimOptions(payload.claims_supported);
    const algs = (payload.id_token_signing_alg_values_supported || []).join(", ") || window.istrustT("не указаны");
    status(window.istrustT("Discovery загружен. JWKS: ") + payload.jwks_status + window.istrustT(". Алгоритмы подписи: ") + algs + ".", "ok");
  }

  async function loadUserinfo() {
    const accessToken = field("preview_access_token");
    status(window.istrustT("Проверяю userinfo и читаю claims..."), "warn");
    const payload = await postForm("/admin/providers/userinfo-preview", formDataForPreview({
      access_token: accessToken ? accessToken.value : ""
    }));
    updateClaimOptions(payload.claim_keys);
    const preview = document.querySelector("#userinfo-preview code");
    if (preview) preview.textContent = JSON.stringify(payload.claims || {}, null, 2);
    status(window.istrustT("Userinfo проверен. Claims доступны в выпадающих подсказках."), "ok");
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (!form()) return;
    const discoveryButton = document.getElementById("load-discovery-button");
    if (discoveryButton) {
      discoveryButton.hidden = false;
      discoveryButton.addEventListener("click", () => {
        loadDiscovery().catch((error) => status(error.message, "error"));
      });
    }
    const userinfoButton = document.getElementById("load-userinfo-button");
    if (userinfoButton) {
      userinfoButton.hidden = false;
      userinfoButton.addEventListener("click", () => {
        loadUserinfo().catch((error) => status(error.message, "error"));
      });
    }
    applyTemplate(field("template") ? field("template").value : "yandex");
  });
})();
