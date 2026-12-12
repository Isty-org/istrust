from __future__ import annotations




from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.config import get_settings
from app.document_templates import default_document_profile
from app.models import SystemSetting

settings = get_settings()

DEFAULT_SETTINGS: dict[str, Any] = {
    "allow_registration": False,
    "enabled_auth_methods": [],
    "token_lifetime_policy": {
        "access_token_ttl_minutes": settings.access_token_ttl_minutes,
        "refresh_token_ttl_days": settings.refresh_token_ttl_days,
    },
    "webauthn_policy": {
        "rp_id": settings.webauthn_rp_id or urlsplit(settings.public_base_url).hostname,
        "rp_name": settings.app_name,
        "allowed_origins": ([value.strip() for value in settings.webauthn_origins.split(",") if value.strip()]
                            if settings.webauthn_origins else [settings.public_base_url]),
        "require_user_verification": True,
        "resident_key_policy": "preferred",
        "attestation_policy": "none",
        "allowed_aaguids": [],
        "blocked_aaguids": [],
        "allow_passwordless": False,
        "allow_synced_passkeys": True,
        "max_credentials_per_user": 10,
        "challenge_ttl_seconds": 300,
    },
    "backup_code_policy": {
        "enabled": False,
        "count": 10,
        "ttl_days": 365,
        "low_remaining_warning": 3,
        "require_on_mfa_enable": False,
        "allow_admin_login": False,
    },
    "dangerous_operation_policy": {
        "require_qualified_signature": False,
        "require_two_admins": False,
        "require_delayed_apply": False,
        "delayed_apply_minutes": 30,
    },
    "require_personal_data_consent": True,
    "admin_require_mfa": False,
    "audit_retention_days": 365,
    "organizational_document_profile": default_document_profile(),
}


def get_setting(db: Session, key: str, default: Any | None = None) -> Any:
    row = db.get(SystemSetting, key)
    if row is None:
        return DEFAULT_SETTINGS.get(key, default)
    return row.value.get("value", default)


def set_setting(db: Session, key: str, value: Any) -> None:
    row = db.get(SystemSetting, key)
    if row is None:
        row = SystemSetting(key=key, value={"value": value})
        db.add(row)
    else:
        row.value = {"value": value}


def ensure_default_settings(db: Session) -> None:
    for key, value in DEFAULT_SETTINGS.items():
        if db.get(SystemSetting, key) is None:
            db.add(SystemSetting(key=key, value={"value": value}))
