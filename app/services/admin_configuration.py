"""Безопасные снимки административной конфигурации и её история.

Маршруты административной консоли только вызывают эти функции; сами правила
сериализации и сравнения конфигурации не зависят от HTTP-обвязки.
"""

from __future__ import annotations




from datetime import datetime

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models import AdminConfigEvent, IdentityProvider, SmsProvider, User
from app.security import encrypt_secret


def json_safe(value: object) -> object:
    """Преобразовать значения ORM/JSON в безопасное JSON-представление."""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [json_safe(item) for item in value]
    return value


def provider_snapshot(provider: IdentityProvider) -> dict[str, object]:
    """Снять публичную конфигурацию провайдера без раскрытия секрета."""
    return {
        "name": provider.name,
        "provider_type": provider.provider_type,
        "enabled": provider.enabled,
        "published": provider.published,
        "environment": provider.environment,
        "config": json_safe(provider.config or {}),
        "has_secret": bool(provider.secret_ciphertext),
        "secret_ref": getattr(provider, "secret_ref", None),
        "config_schema_version": getattr(provider, "config_schema_version", None),
    }


def sms_provider_snapshot(provider: SmsProvider) -> dict[str, object]:
    """Снять публичную конфигурацию SMS-провайдера без раскрытия секрета."""
    return {
        "name": provider.name,
        "enabled": provider.enabled,
        "published": provider.published,
        "priority": provider.priority,
        "environment": provider.environment,
        "adapter_type": provider.adapter_type,
        "api_base_url": provider.api_base_url,
        "sender_id": provider.sender_id,
        "template_id": provider.template_id,
        "auth_method": provider.auth_method,
        "secret_ref": provider.secret_ref,
        "has_secret": bool(provider.secret_ciphertext),
        "allowed_regions": json_safe(provider.allowed_regions or []),
        "daily_budget_limit": provider.daily_budget_limit,
        "per_message_cost_limit": provider.per_message_cost_limit,
        "timeout_seconds": provider.timeout_seconds,
        "config": json_safe(provider.config or {}),
        "config_schema_version": provider.config_schema_version,
    }


def config_diff(before: dict[str, object] | None, after: dict[str, object] | None) -> dict[str, object]:
    """Вернуть детерминированный diff безопасных снимков."""
    if before is None:
        return {"created": after or {}}
    if after is None:
        return {"deleted": before}
    diff: dict[str, object] = {}
    for key in sorted(set(before) | set(after)):
        old_value = before.get(key)
        new_value = after.get(key)
        if old_value != new_value:
            diff[key] = {"from": old_value, "to": new_value}
    return diff


def record_admin_config_event(
    db: Session,
    *,
    admin: User,
    entity_type: str,
    entity_id: str | None,
    action: str,
    before: dict[str, object] | None,
    after: dict[str, object] | None,
) -> None:
    """Добавить историю изменения в текущую транзакцию.

    Вызвавший маршрут сам фиксирует или откатывает транзакцию вместе с
    изменением доменной сущности.
    """
    db.add(
        AdminConfigEvent(
            actor_user_id=admin.id,
            entity_type=entity_type,
            entity_id=entity_id,
            action=action,
            diff_json=config_diff(before, after),
        )
    )


def secret_storage(secret: str | None, secret_ref: str | None, *, purpose: str = "generic") -> tuple[str | None, str | None]:
    """Нормализовать ссылку/секрет и вернуть (ссылка, шифротекст).

    Секреты никогда не возвращаются в виде открытого текста и не попадают в
    снимок конфигурации.
    """
    normalized_ref = optional_text(secret_ref)
    normalized_secret = secret.strip() if secret else None
    if normalized_ref and normalized_secret:
        raise HTTPException(status_code=400, detail="Укажите либо secret_ref, либо секрет для хранения в БД")
    return normalized_ref, encrypt_secret(normalized_secret, purpose=purpose) if normalized_secret else None


def optional_text(value: str | None) -> str | None:
    """Вернуть очищенную строку или ``None`` для пустого значения."""
    stripped = (value or "").strip()
    return stripped or None

