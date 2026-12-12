"""Select the installation settings and enforce production configuration checks."""

from __future__ import annotations

from functools import lru_cache
from typing import TYPE_CHECKING

from cryptography.fernet import Fernet

from app.operator_runtime import component, enabled
from app.settings_model import Settings as CoreSettings

if TYPE_CHECKING:
    Settings = CoreSettings
else:
    configuration = component("configuration")
    if configuration is None and enabled("mail"):
        raise RuntimeError("Installed mail component requires its configuration module")
    Settings = configuration.Settings if configuration is not None else CoreSettings


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    if settings.is_production:
        issues = production_configuration_issues(settings)
        fatal_codes = {
            "invalid_production_guards_mode",
            "invalid_operator_trust",
            "secret_key_weak",
            "token_pepper_weak",
            "app_encryption_key_missing",
            "app_encryption_key_invalid",
            "auth_secret_ring_unavailable",
            "admin_setup_token_weak",
            "database_url_placeholder",
        }
        if settings.production_guards_mode == "strict":
            fatal_codes.update(issue["code"] for issue in issues)
        fatal_issues = [issue for issue in issues if issue["code"] in fatal_codes]
        if fatal_issues:
            joined = "; ".join(issue["message"] for issue in fatal_issues)
            raise RuntimeError(f"Production-конфигурация небезопасна: {joined}")
    return settings


def production_configuration_issues(settings: Settings) -> list[dict[str, str]]:
    if not settings.is_production:
        return []

    issues: list[dict[str, str]] = []
    from app.operator_trust import TrustConfigurationError, validate_deployment
    try:
        validate_deployment(settings)
    except TrustConfigurationError:
        issues.append({"code": "invalid_operator_trust",
                       "message": "Проверьте публичный адрес, issuer, доверенные hosts, CORS, cookie и WebAuthn."})
    if settings.production_guards_mode not in {"warn", "strict"}:
        issues.append(
            {
                "code": "invalid_production_guards_mode",
                "message": "PRODUCTION_GUARDS_MODE должен быть warn или strict.",
            }
        )
    if settings.auth_secret_ring_file is not None:
        from app.services.secret_versions import SecretConfigurationError, validate_secret_versions
        try:
            validate_secret_versions(settings)
        except SecretConfigurationError:
            issues.append({"code": "auth_secret_ring_unavailable",
                           "message": "Не удалось проверить версии ключей аутентификации."})
    if settings.auth_secret_ring_file is None and _weak_secret(settings.secret_key, min_length=48):
        issues.append(
            {
                "code": "secret_key_weak",
                "message": "SECRET_KEY должен быть уникальным случайным значением, а не шаблоном.",
            }
        )
    if settings.auth_secret_ring_file is None and _weak_secret(settings.token_pepper, min_length=48):
        issues.append(
            {
                "code": "token_pepper_weak",
                "message": "TOKEN_PEPPER должен быть уникальным случайным значением, а не шаблоном.",
            }
        )
    if settings.auth_secret_ring_file is None and not settings.app_encryption_key:
        issues.append(
            {
                "code": "app_encryption_key_missing",
                "message": "APP_ENCRYPTION_KEY обязателен в production.",
            }
        )
    elif settings.auth_secret_ring_file is None and settings.app_encryption_key:
        try:
            Fernet(settings.app_encryption_key.encode("utf-8"))
        except Exception:
            issues.append(
                {
                    "code": "app_encryption_key_invalid",
                    "message": "APP_ENCRYPTION_KEY должен быть корректным Fernet-ключом.",
                }
            )
    if settings.web_admin_setup_allowed and _weak_secret(settings.admin_setup_token, min_length=24):
        issues.append(
            {
                "code": "admin_setup_token_weak",
                "message": "Для web-настройки администратора нужен уникальный ADMIN_SETUP_TOKEN.",
            }
        )
    if settings.database_url.startswith("sqlite"):
        issues.append(
            {
                "code": "database_sqlite",
                "message": "SQLite допустим только для разработки; production требует PostgreSQL.",
            }
        )
    if _contains_placeholder(settings.database_url):
        issues.append(
            {
                "code": "database_url_placeholder",
                "message": "DATABASE_URL содержит шаблонное значение.",
            }
        )
    if not settings.public_base_url.startswith("https://"):
        issues.append(
            {
                "code": "public_base_url_not_https",
                "message": "PUBLIC_BASE_URL в production должен начинаться с https://.",
            }
        )
    if settings.rate_limit_backend != "redis" or not settings.redis_url:
        issues.append(
            {
                "code": "rate_limit_not_redis",
                "message": "Для production требуется Redis-backed rate limit.",
            }
        )
    if not settings.cookie_secure:
        issues.append(
            {
                "code": "cookie_secure_disabled",
                "message": "COOKIE_SECURE должен быть true за HTTPS reverse proxy.",
            }
        )
    if any(origin == "*" for origin in settings.cors_origin_list):
        issues.append({"code": "cors_wildcard", "message": "CORS wildcard запрещён для production."})
    return issues


def _weak_secret(value: str | None, *, min_length: int) -> bool:
    if not value:
        return True
    stripped = value.strip().strip('"').strip("'")
    return len(stripped) < min_length or _contains_placeholder(stripped)


def _contains_placeholder(value: str | None) -> bool:
    normalized = (value or "").strip().lower()
    return any(marker in normalized for marker in ("change_me", "change-me", "changeme", "auth_password"))
