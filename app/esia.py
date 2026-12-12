from __future__ import annotations



from typing import Any

from fastapi import HTTPException, status

from app.config import get_settings
from app.models import IdentityProvider

ESIA_PROVIDER_TYPES = {"esia", "esia_oidc", "esia_saml"}
ESIA_PROTOCOLS = {"esia_oidc", "esia_saml"}
ESIA_SENSITIVE_CLAIMS = {
    "snils",
    "inn",
    "passport",
    "passport_series",
    "passport_number",
    "birth_date",
    "birthplace",
    "address",
    "registration_address",
    "residence_address",
}


def is_esia_provider(provider: IdentityProvider) -> bool:
    return provider.provider_type in ESIA_PROVIDER_TYPES


def esia_provider_config(provider: IdentityProvider) -> dict[str, Any]:
    if not is_esia_provider(provider):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Провайдер не является ЕСИА")
    config = dict(provider.config or {})
    config["protocol"] = normalize_esia_protocol(str(config.get("protocol") or provider.provider_type))
    config["environment"] = normalize_esia_environment(str(config.get("environment") or provider.environment))
    return config


def normalize_esia_protocol(value: str) -> str:
    raw = value.strip().lower()
    if raw in {"oidc", "openid", "openid_connect"}:
        return "esia_oidc"
    if raw in {"saml", "saml2", "saml_2_0"}:
        return "esia_saml"
    if raw in ESIA_PROTOCOLS:
        return raw
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Для ЕСИА нужен protocol: esia_oidc или esia_saml")


def normalize_esia_environment(value: str) -> str:
    raw = value.strip().lower()
    if raw in {"test", "production"}:
        return raw
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Для ЕСИА нужен контур test или production")


def esia_redirect_uri(provider: IdentityProvider, config: dict[str, Any] | None = None) -> str:
    current = config if config is not None else esia_provider_config(provider)
    return str(current.get("redirect_uri") or f"{get_settings().public_base_url}/api/v1/federation/{provider.id}/esia/callback")


def esia_oidc_metadata(provider: IdentityProvider) -> dict[str, Any]:
    config = esia_provider_config(provider)
    if config["protocol"] != "esia_oidc":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Провайдер ЕСИА настроен не как OIDC")
    metadata = {
        **config,
        "provider_type": "oidc",
        "client_id": config.get("client_id") or config.get("system_mnemonic"),
        "redirect_uri": esia_redirect_uri(provider, config),
        "send_nonce": True,
        "pkce": bool(config.get("pkce", True)),
        "auto_link_verified_email": False,
        "trust_email": bool(config.get("trust_email", False)),
        "trust_phone": bool(config.get("trust_phone", False)),
    }
    metadata["claim_mapping"] = _safe_claim_mapping(config)
    return metadata


def esia_saml_config(provider: IdentityProvider) -> dict[str, Any]:
    config = esia_provider_config(provider)
    if config["protocol"] != "esia_saml":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Провайдер ЕСИА настроен не как SAML")
    mapped = {
        **config,
        "idp_entity_id": config.get("idp_entity_id") or config.get("issuer"),
        "idp_sso_url": config.get("idp_sso_url") or config.get("saml_sso_url"),
        "sp_acs_url": esia_redirect_uri(provider, config),
        "sp_entity_id": config.get("sp_entity_id")
        or f"{get_settings().public_base_url}/api/v1/federation/{provider.id}/esia/metadata",
        "want_response_signed": bool(config.get("want_response_signed", True)),
        "want_assertions_signed": bool(config.get("want_assertions_signed", True)),
        "allow_idp_initiated": False,
        "auto_link_verified_email": False,
        "trust_email": bool(config.get("trust_email", False)),
    }
    mapped["attribute_mapping"] = _safe_claim_mapping(config)
    mapped["claim_mapping"] = mapped["attribute_mapping"]
    return mapped


def esia_status(provider: IdentityProvider) -> dict[str, Any]:
    config = esia_provider_config(provider)
    readiness = esia_readiness(provider, config)
    return {
        "provider_id": provider.id,
        "enabled": provider.enabled,
        "published": provider.published,
        "environment": config["environment"],
        "protocol": config["protocol"],
        "ready": readiness["ready"],
        "missing": readiness["missing"],
        "warnings": readiness["warnings"],
        "last_success_at": provider.last_success_at.isoformat() if provider.last_success_at else None,
        "technical_passport": {
            "issuer": config.get("issuer"),
            "redirect_uri": esia_redirect_uri(provider, config),
            "client_id": config.get("client_id"),
            "system_mnemonic": config.get("system_mnemonic"),
            "org_oid": config.get("org_oid"),
            "esia_doc_version": config.get("esia_doc_version"),
            "personal_data_purpose": config.get("personal_data_purpose"),
            "personal_data_retention": config.get("personal_data_retention"),
            "rkn_notice_ref": config.get("rkn_notice_ref"),
        },
    }


def esia_readiness(provider: IdentityProvider, config: dict[str, Any] | None = None) -> dict[str, Any]:
    current = config or esia_provider_config(provider)
    missing: list[str] = []
    warnings: list[str] = []
    for key in (
        "connection_basis",
        "application_ref",
        "issuer",
        "certificate_ref",
        "private_key_ref",
        "redirect_uri",
        "esia_doc_version",
        "personal_data_purpose",
        "personal_data_retention",
        "rkn_notice_ref",
        "data_subject_request_procedure",
    ):
        if not current.get(key):
            missing.append(key)
    if not (current.get("client_id") or current.get("system_mnemonic")):
        missing.append("client_id или system_mnemonic")
    if current["protocol"] == "esia_oidc":
        for key in ("authorization_endpoint", "token_endpoint"):
            if not current.get(key):
                missing.append(key)
    if current["protocol"] == "esia_saml":
        for key in ("saml_sso_url", "idp_x509_certificates"):
            if not current.get(key):
                missing.append(key)
    if not provider.last_success_at:
        missing.append("last_success_at")
    warnings.extend(_esia_secret_warnings(current))
    if current["environment"] == "production" and _uses_test_certificate(current):
        missing.append("production certificate_ref/private_key_ref с признаком тестового контура")
    return {"ready": not missing and not warnings, "missing": missing, "warnings": warnings}


def ensure_esia_can_be_enabled_or_published(provider: IdentityProvider, config: dict[str, Any] | None = None) -> None:
    current = config or esia_provider_config(provider)
    readiness = esia_readiness(provider, current)
    if (provider.enabled or provider.published) and not readiness["ready"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"message": "Включение и публикация ЕСИА требуют организационной и технической проверки", **readiness},
        )
    if provider.published and current["environment"] != "production":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Тестовый контур ЕСИА нельзя публиковать пользователям")


def ensure_esia_runtime(provider: IdentityProvider, config: dict[str, Any] | None = None) -> None:
    current = config or esia_provider_config(provider)
    warnings = _esia_secret_warnings(current)
    if warnings:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={"message": "Конфигурация ключей ЕСИА небезопасна", "warnings": warnings})
    if current["environment"] == "production" and _uses_test_certificate(current):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Тестовый сертификат ЕСИА запрещён в production")


def _safe_claim_mapping(config: dict[str, Any]) -> dict[str, str]:
    mapping = dict(config.get("claim_mapping") or config.get("attribute_mapping") or {})
    mapping.setdefault("external_id", "sub")
    allowed_targets = {"external_id", "email", "email_verified", "phone", "phone_verified", "username"}
    return {
        str(target): str(source)
        for target, source in mapping.items()
        if target in allowed_targets and str(source).strip() and str(source).lower() not in ESIA_SENSITIVE_CLAIMS
    }


def _esia_secret_warnings(config: dict[str, Any]) -> list[str]:
    warnings: list[str] = []
    private_key_ref = str(config.get("private_key_ref") or "").strip()
    certificate_ref = str(config.get("certificate_ref") or "").strip()
    inline_values = [str(config.get(key) or "") for key in ("private_key", "private_key_pem", "certificate_private_key")]
    if any("BEGIN PRIVATE KEY" in value or "BEGIN RSA PRIVATE KEY" in value for value in inline_values):
        warnings.append("закрытый ключ ЕСИА нельзя хранить в JSON-конфигурации")
    if private_key_ref.startswith("-----BEGIN") or "PRIVATE KEY" in private_key_ref:
        warnings.append("private_key_ref должен быть ссылкой на секрет или файл, а не содержимым ключа")
    if certificate_ref.startswith("-----BEGIN") and "PRIVATE KEY" in certificate_ref:
        warnings.append("certificate_ref не должен содержать закрытую часть сертификата")
    return warnings


def _uses_test_certificate(config: dict[str, Any]) -> bool:
    values = [
        str(config.get("certificate_ref") or ""),
        str(config.get("private_key_ref") or ""),
        str(config.get("org_oid") or ""),
    ]
    return any("test" in value.lower() or "тест" in value.lower() for value in values)
