"""Расчёт готовности административной консоли."""

from __future__ import annotations




from typing import TypedDict

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import BackupCode, ClientApplication, IdentityProvider, SmsProvider
from app.backup_codes import backup_code_is_available
from app.services.federation_common import PROVIDER_ADAPTERS
from app.services.secret_versions import keys_for
from app.settings_store import DEFAULT_SETTINGS, get_setting
from app import ui_copy


class ReadinessStep(TypedDict):
    label: str
    done: bool
    hint: str
    url: str


class AdminReadiness(TypedDict):
    status: str
    done_count: int
    total_count: int
    steps: list[ReadinessStep]
    next_step: ReadinessStep
    published_providers: int
    has_external_login: bool
    published_sms: int
    enabled_methods: list[str]


def backup_code_admin_state(rows: list[BackupCode]) -> dict[str, object]:
    """Подготовить безопасную сводку резервных кодов для списка пользователей."""
    active_rows = [row for row in rows if row.revoked_at is None]
    available_count = 0
    if active_rows:
        keys = keys_for("backup")
        available_count = sum(backup_code_is_available(row, keys) for row in active_rows)
    generated_dates = [row.created_at for row in active_rows]
    used_dates = [row.used_at for row in rows if row.used_at is not None]
    return {
        "created": bool(active_rows),
        "remaining_count": available_count,

        "revocable_count": sum(row.used_at is None for row in active_rows),
        "last_generated_at": max(generated_dates) if generated_dates else None,
        "last_used_at": max(used_dates) if used_dates else None,
    }


def _published_adapters(db: Session) -> tuple[int, set[str]]:
    rows = db.execute(select(IdentityProvider.provider_type, func.count(IdentityProvider.id)).where(
        IdentityProvider.enabled.is_(True), IdentityProvider.published.is_(True),
    ).group_by(IdentityProvider.provider_type)).all()
    return sum(count for _, count in rows), {PROVIDER_ADAPTERS[kind] for kind, _ in rows if kind in PROVIDER_ADAPTERS}


def admin_readiness(db: Session) -> AdminReadiness:
    """Рассчитать фактические шаги готовности по каноническим моделям."""
    clients = db.scalar(select(func.count(ClientApplication.id))) or 0
    active_clients = db.scalar(select(func.count(ClientApplication.id)).where(ClientApplication.is_active.is_(True))) or 0
    published_providers, adapters = _published_adapters(db)
    published_sms = (
        db.scalar(
            select(func.count(SmsProvider.id)).where(
                SmsProvider.enabled.is_(True),
                SmsProvider.published.is_(True),
            )
        )
        or 0
    )
    current = {key: get_setting(db, key, value) for key, value in DEFAULT_SETTINGS.items()}
    enabled_methods = set(current.get("enabled_auth_methods", []))
    has_external_login = bool(adapters & enabled_methods)
    steps: list[ReadinessStep] = [
        {
            "label": "Администратор создан",
            "done": True,
            "hint": "Первый администратор уже управляет сервисом.",
            "url": "/admin/users",
        },
        {
            "label": "Приложение подключено",
            "done": active_clients > 0,
            "hint": "Создайте приложение-клиент и укажите адрес возврата.",
            "url": "/admin/clients",
        },
        {
            "label": "Методы входа выбраны",
            "done": bool(enabled_methods),
            "hint": "Оставьте только способы входа, которые реально готовы.",
            "url": "/admin/auth-methods",
        },
        {
            "label": "Восстановление доступа настроено",
            "done": bool(current.get("backup_code_policy", {}).get("enabled"))
            or "magic_link" in enabled_methods
            or "email_otp" in enabled_methods,
            "hint": "Пользователь должен понимать, как вернуться в аккаунт.",
            "url": "/admin/settings#backup",
        },
        {
            "label": "Есть проверяемый вход",
            "done": clients > 0 and ("password" in enabled_methods or has_external_login or published_sms > 0),
            "hint": "Проверьте вход тестовым пользователем до публикации.",
            "url": "/admin/integration-guide",
        },
    ]
    done_count = sum(1 for step in steps if step["done"])
    if done_count == len(steps):
        readiness_status = "Можно публиковать"
    elif done_count >= 3:
        readiness_status = "Можно тестировать"
    else:
        readiness_status = "Черновик"
    next_step = next((step for step in steps if not step["done"]), steps[-1])
    return {
        "status": readiness_status,
        "done_count": done_count,
        "total_count": len(steps),
        "steps": steps,
        "next_step": next_step,
        "published_providers": published_providers,
        "has_external_login": has_external_login,
        "published_sms": published_sms,
        "enabled_methods": list(enabled_methods),
    }


def auth_method_readiness(db: Session, enabled_methods: set[str]) -> dict[str, str]:
    """Показать причину неготовности включённых способов входа."""
    _, adapters = _published_adapters(db)
    published_sms = (
        db.scalar(
            select(func.count(SmsProvider.id)).where(
                SmsProvider.enabled.is_(True),
                SmsProvider.published.is_(True),
            )
        )
        or 0
    )
    active_clients = db.scalar(select(func.count(ClientApplication.id)).where(ClientApplication.is_active.is_(True))) or 0
    readiness: dict[str, str] = {}
    for method in ui_copy.AUTH_METHODS:
        if method not in enabled_methods:
            readiness[method] = "выключено"
        else:
            readiness[method] = "включено"
    if "sms_otp" in enabled_methods and not published_sms:
        readiness["sms_otp"] = "нужен SMS-провайдер"
    if "external_oidc_adapter" in enabled_methods and "external_oidc_adapter" not in adapters:
        readiness["external_oidc_adapter"] = "нужен опубликованный провайдер"
    if "saml_adapter" in enabled_methods and "saml_adapter" not in adapters:
        readiness["saml_adapter"] = "нужен SAML-провайдер"
    if "esia_adapter" in enabled_methods and "esia_adapter" not in adapters:
        readiness["esia_adapter"] = "нужен профиль ЕСИА"
    if "oauth2_oidc_provider" in enabled_methods and not active_clients:
        readiness["oauth2_oidc_provider"] = "нужно приложение"
    if "client_credentials" in enabled_methods and not active_clients:
        readiness["client_credentials"] = "нужен серверный клиент"
    return readiness

