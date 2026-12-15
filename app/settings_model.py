



from __future__ import annotations


from typing import Any
from typing import Literal
from urllib.parse import urlsplit

from pydantic import EmailStr, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from app.operator_runtime import setting_default


class Settings(BaseSettings):
    """Конфигурация сервиса.

    Переменные окружения имеют приоритет над .env. В production обязательно
    задайте SECRET_KEY, TOKEN_PEPPER и APP_ENCRYPTION_KEY уникальными значениями.
    """

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = Field(default_factory=lambda: setting_default("app_name", "Istrust"), validation_alias="APP_NAME")
    default_locale: Literal["ru", "en"] = Field(default="ru", validation_alias="DEFAULT_LOCALE")
    interface_logo_path: str | None = Field(default=None, validation_alias="INTERFACE_LOGO_PATH")
    support_email: EmailStr | None = Field(default=None, validation_alias="SUPPORT_EMAIL")

    crypto_observations_file: str | None = Field(default=None, validation_alias="CRYPTO_OBSERVATIONS_FILE")

    @field_validator("support_email", mode="before")
    @classmethod
    def optional_support_email(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("interface_logo_path")
    @classmethod
    def interface_logo(cls, value: str | None) -> str | None:
        if not value:
            return None
        from app.services.interface_assets import validate_static_logo
        from app.static_assets import STATIC_ROOT
        return validate_static_logo(value, STATIC_ROOT)

    environment: str = Field(default="development", validation_alias="ENVIRONMENT")
    public_base_url: str = Field(default="http://localhost:8080", validation_alias="PUBLIC_BASE_URL")
    oidc_issuer: str | None = Field(default=None, validation_alias="OIDC_ISSUER")
    auth_trusted_hosts: str | None = Field(default=None, validation_alias="AUTH_TRUSTED_HOSTS")
    webauthn_rp_id: str | None = Field(default=None, validation_alias="WEBAUTHN_RP_ID")
    webauthn_origins: str | None = Field(default=None, validation_alias="WEBAUTHN_ORIGINS")
    database_url: str = Field(default="sqlite:///./data/auth.db", validation_alias="DATABASE_URL")


    account_region: Literal["RU", "INT"] = Field(default="RU", validation_alias="ACCOUNT_REGION")
    regional_registration_enabled: bool = Field(default=False, validation_alias="REGIONAL_REGISTRATION_ENABLED")

    common_ui_enabled: bool = Field(default=False, validation_alias="COMMON_UI_ENABLED")

    regional_oauth_client_pairs: dict[str, str] = Field(default_factory=dict, validation_alias="REGIONAL_OAUTH_CLIENT_PAIRS")
    registration_common_origin: str = Field(default_factory=lambda: setting_default("registration_common_origin", "http://localhost:8080"), validation_alias="REGISTRATION_COMMON_ORIGIN")
    registration_ru_origin: str = Field(default_factory=lambda: setting_default("registration_ru_origin", "http://localhost:8080"), validation_alias="REGISTRATION_RU_ORIGIN")
    registration_int_origin: str = Field(default_factory=lambda: setting_default("registration_int_origin", "http://localhost:8080"), validation_alias="REGISTRATION_INT_ORIGIN")
    registration_geoip_file: str | None = Field(default=None, validation_alias="REGISTRATION_GEOIP_FILE")
    registration_geoip_provider: Literal["none", "dbip"] = Field(default="none", validation_alias="REGISTRATION_GEOIP_PROVIDER")
    registration_documents_file: str | None = Field(default=None, validation_alias="REGISTRATION_DOCUMENTS_FILE")
    registration_document_origins: list[str] = Field(default_factory=list, validation_alias="REGISTRATION_DOCUMENT_ORIGINS")

    @field_validator("registration_common_origin", "registration_ru_origin", "registration_int_origin")
    @classmethod
    def validate_registration_origin(cls, value: str) -> str:
        parsed = urlsplit(value)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username
                or parsed.password or parsed.path or parsed.query or parsed.fragment):
            raise ValueError("Registration origins must be exact HTTP(S) origins")
        if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("Registration origins require HTTPS outside loopback")
        return value

    @model_validator(mode="after")
    def validate_regional_cookies(self) -> Settings:
        if self.common_ui_enabled and not self.regional_registration_enabled:
            raise ValueError("Common UI requires regional registration")
        if self.regional_registration_enabled and self.cookie_domain:
            raise ValueError("Regional registration requires host-only cookies")
        return self

    secret_key: str = Field(default="change-me-generate-64-random-bytes", validation_alias="SECRET_KEY")
    token_pepper: str = Field(default="change-me-token-pepper", validation_alias="TOKEN_PEPPER")
    auth_secret_ring_file: str | None = Field(default=None, validation_alias="AUTH_SECRET_RING_FILE")
    app_encryption_key: str | None = Field(default=None, validation_alias="APP_ENCRYPTION_KEY")

    jwt_private_key_file: str = Field(
        default="./data/keys/jwt_private_key.pem", validation_alias="JWT_PRIVATE_KEY_FILE"
    )
    jwt_key_id: str = Field(default="default-2026-01", validation_alias="JWT_KEY_ID")
    jwt_key_ring_file: str | None = Field(default=None, validation_alias="JWT_KEY_RING_FILE")

    jwt_mldsa_profile_file: str | None = Field(default=None, validation_alias="JWT_MLDSA_PROFILE_FILE")

    jwt_user_mldsa_profile_file: str | None = Field(default=None, validation_alias="JWT_USER_MLDSA_PROFILE_FILE")

    cors_origins: str | None = Field(default=None, validation_alias="CORS_ORIGINS")
    cookie_secure: bool = Field(default=False, validation_alias="COOKIE_SECURE")
    cookie_domain: str | None = Field(default=None, validation_alias="COOKIE_DOMAIN")
    admin_setup_token: str | None = Field(default=None, validation_alias="ADMIN_SETUP_TOKEN")
    allow_web_admin_setup: bool | None = Field(default=None, validation_alias="ALLOW_WEB_ADMIN_SETUP")
    trusted_proxy_cidrs: str = Field(default="", validation_alias="TRUSTED_PROXY_CIDRS")
    redis_url: str | None = Field(default=None, validation_alias="REDIS_URL")
    rate_limit_backend: str = Field(default="memory", validation_alias="RATE_LIMIT_BACKEND")
    production_guards_mode: str = Field(default="warn", validation_alias="PRODUCTION_GUARDS_MODE")

    access_token_ttl_minutes: int = Field(default=15, validation_alias="ACCESS_TOKEN_TTL_MINUTES")
    refresh_token_ttl_days: int = Field(default=30, validation_alias="REFRESH_TOKEN_TTL_DAYS")
    refresh_family_max_days: int = Field(default=365, ge=1, le=365, validation_alias="REFRESH_FAMILY_MAX_DAYS")
    auth_code_ttl_seconds: int = Field(default=300, validation_alias="AUTH_CODE_TTL_SECONDS")
    otp_ttl_seconds: int = Field(default=600, validation_alias="OTP_TTL_SECONDS")
    one_time_token_max_attempts: int = Field(default=5, validation_alias="ONE_TIME_TOKEN_MAX_ATTEMPTS")
    backup_code_pepper: str | None = Field(default=None, validation_alias="BACKUP_CODE_PEPPER")
    backup_code_count: int = Field(default=10, validation_alias="BACKUP_CODE_COUNT")
    backup_code_ttl_days: int = Field(default=365, validation_alias="BACKUP_CODE_TTL_DAYS")
    backup_code_low_remaining_warning: int = Field(default=3, validation_alias="BACKUP_CODE_LOW_REMAINING_WARNING")
    backup_code_allow_admin_login: bool = Field(default=True, validation_alias="BACKUP_CODE_ALLOW_ADMIN_LOGIN")
    rate_limit_per_minute: int = Field(default=20, validation_alias="RATE_LIMIT_PER_MINUTE")
    password_min_length: int = Field(default=15, ge=1, le=1024, validation_alias="PASSWORD_MIN_LENGTH")

    @field_validator("password_min_length")
    @classmethod
    def effective_password_minimum(cls, value: int) -> int:
        # Existing deployments can keep an older env file while upgrading.
        return max(15, value)

    require_email_verification: bool = Field(default=False, validation_alias="REQUIRE_EMAIL_VERIFICATION")
    default_client_id: str = Field(default="default", validation_alias="DEFAULT_CLIENT_ID")
    account_api_audience: str = Field(default="default", validation_alias="ACCOUNT_API_AUDIENCE")
    account_api_scope: str = Field(default="profile", validation_alias="ACCOUNT_API_SCOPE")

    smtp_host: str | None = Field(default=None, validation_alias="SMTP_HOST")
    smtp_port: int = Field(default=587, validation_alias="SMTP_PORT")
    smtp_username: str | None = Field(default=None, validation_alias="SMTP_USERNAME")
    smtp_password: str | None = Field(default=None, validation_alias="SMTP_PASSWORD")
    smtp_from: str = Field(default="no-reply@example.local", validation_alias="SMTP_FROM")
    smtp_tls: bool = Field(default=True, validation_alias="SMTP_TLS")
    smtp_tls_mode: Literal["starttls", "implicit_tls", "none"] | None = Field(default=None, validation_alias="SMTP_TLS_MODE")
    smtp_private_relay_allowlist: str = Field(default="", validation_alias="SMTP_PRIVATE_RELAY_ALLOWLIST")
    @model_validator(mode="after")
    def consistent_smtp_tls(self) -> Settings:
        if (self.smtp_tls_mode is not None and "smtp_tls" in self.model_fields_set
                and self.smtp_tls != (self.smtp_tls_mode != "none")):
            raise ValueError("SMTP_TLS and SMTP_TLS_MODE disagree")
        return self

    @property
    def effective_smtp_tls_mode(self) -> str:
        return self.smtp_tls_mode or ("starttls" if self.smtp_tls else "none")

    @field_validator("public_base_url")
    @classmethod
    def strip_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @field_validator("jwt_mldsa_profile_file", "jwt_user_mldsa_profile_file")
    @classmethod
    def require_signature_profile_path(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("Signature profile must be a path or unset")
        return value

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"prod", "production"}

    @property
    def cors_origin_list(self) -> list[str]:
        value = self.cors_origins
        if value is None:
            value = "" if self.is_production else "http://localhost:3000,http://localhost:5173"
        return [origin.strip() for origin in value.split(",") if origin.strip()]

    @property
    def trusted_proxy_list(self) -> list[str]:
        return [item.strip() for item in self.trusted_proxy_cidrs.split(",") if item.strip()]

    @property
    def web_admin_setup_allowed(self) -> bool:
        if self.allow_web_admin_setup is not None:
            return self.allow_web_admin_setup
        return not self.is_production

    def safe_public_dict(self) -> dict[str, Any]:
        """Параметры, которые можно показывать в админке без раскрытия секретов."""
        return {
            "APP_NAME": self.app_name,
            "ENVIRONMENT": self.environment,
            "PUBLIC_BASE_URL": self.public_base_url,
            "DATABASE_URL": self._mask_db_url(self.database_url),
            "COOKIE_SECURE": self.cookie_secure,
            "CORS_ORIGINS": self.cors_origin_list,
            "TRUSTED_PROXY_CIDRS": self.trusted_proxy_list,
            "REDIS_CONFIGURED": bool(self.redis_url),
            "RATE_LIMIT_BACKEND": self.rate_limit_backend,
            "PRODUCTION_GUARDS_MODE": self.production_guards_mode,
            "ALLOW_WEB_ADMIN_SETUP": self.web_admin_setup_allowed,
            "ACCOUNT_API_AUDIENCE": self.account_api_audience,
            "ACCOUNT_API_SCOPE": self.account_api_scope,
            "ACCESS_TOKEN_TTL_MINUTES": self.access_token_ttl_minutes,
            "REFRESH_TOKEN_TTL_DAYS": self.refresh_token_ttl_days,
            "REFRESH_FAMILY_MAX_DAYS": self.refresh_family_max_days,
            "BACKUP_CODE_COUNT": self.backup_code_count,
            "BACKUP_CODE_TTL_DAYS": self.backup_code_ttl_days,
            "BACKUP_CODE_LOW_REMAINING_WARNING": self.backup_code_low_remaining_warning,
            "BACKUP_CODE_ALLOW_ADMIN_LOGIN": self.backup_code_allow_admin_login,
            "REQUIRE_EMAIL_VERIFICATION": self.require_email_verification,
            "SMTP_CONFIGURED": bool(self.smtp_host),
        }

    @staticmethod
    def _mask_db_url(url: str) -> str:
        if "@" not in url:
            return url
        scheme_and_user, rest = url.split("@", 1)
        if "://" in scheme_and_user:
            scheme, auth = scheme_and_user.split("://", 1)
            user = auth.split(":", 1)[0]
            return f"{scheme}://{user}:***@{rest}"
        return "***@" + rest
