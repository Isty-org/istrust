"""Политика способов входа для публичных страниц размещённого UI."""

from __future__ import annotations



from typing import TypedDict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import IdentityProvider
from app.services.federation_common import PROVIDER_ADAPTERS
from app.settings_store import get_setting
from app.webauthn import webauthn_policy


class AuthOptions(TypedDict):
    """Типизированный контекст доступных способов входа."""

    allow_registration: bool
    providers: list[IdentityProvider]
    esia_providers: list[IdentityProvider]
    enabled_methods: set[str]
    phone_registration_enabled: bool
    require_personal_data_consent: bool
    allow_passwordless_passkey: bool


def render_auth_options(db: Session) -> AuthOptions:
    """Собрать только включённые и опубликованные способы входа."""

    enabled_methods = set(get_setting(db, "enabled_auth_methods", []))
    types = [kind for kind, method in PROVIDER_ADAPTERS.items() if method in enabled_methods]
    providers: list[IdentityProvider] = []
    esia_providers: list[IdentityProvider] = []
    if types:
        for provider in db.scalars(select(IdentityProvider).where(
            IdentityProvider.enabled.is_(True),
            IdentityProvider.published.is_(True),
            IdentityProvider.provider_type.in_(types),
        ).order_by(IdentityProvider.name)):
            if PROVIDER_ADAPTERS[provider.provider_type] == "esia_adapter":
                esia_providers.append(provider)
            else:
                providers.append(provider)
    return {
        "allow_registration": bool(get_setting(db, "allow_registration", False)),
        "providers": providers,
        "esia_providers": esia_providers,
        "enabled_methods": enabled_methods,
        "phone_registration_enabled": "sms_otp" in enabled_methods,
        "require_personal_data_consent": get_setting(db, "require_personal_data_consent", True),
        "allow_passwordless_passkey": webauthn_policy(db).allow_passwordless,
    }
