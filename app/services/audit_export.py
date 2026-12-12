"""Сервис безопасной bounded-выгрузки событий аудита."""

from __future__ import annotations



import json
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import MAX_METADATA_BYTES, normalize_metadata
from app.models import AuditEvent


MAX_AUDIT_EXPORT_EVENTS = 1000
MAX_AUDIT_EXPORT_LINE_BYTES = MAX_METADATA_BYTES + 4096


def load_audit_events(
    db: Session,
    *,
    status_filter: str | None = None,
    action: str | None = None,
    actor: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = MAX_AUDIT_EXPORT_EVENTS,
) -> list[AuditEvent]:
    """Материализовать ограниченную выборку без открытого cursor.

    Выборка ограничена до 1000 событий и сортируется детерминированно. Проверка
    ``limit`` остаётся и в сервисе, чтобы другой вызывающий код не мог обойти
    HTTP-ограничение.
    """
    if limit < 1 or limit > MAX_AUDIT_EXPORT_EVENTS:
        raise ValueError(f"limit должен быть от 1 до {MAX_AUDIT_EXPORT_EVENTS}")
    query = select(AuditEvent)
    if status_filter:
        query = query.where(AuditEvent.status == status_filter)
    if action:
        query = query.where(AuditEvent.action.contains(action))
    if actor:
        query = query.where(AuditEvent.actor_user_id == actor)
    if since:
        query = query.where(AuditEvent.created_at >= since)
    if until:
        query = query.where(AuditEvent.created_at <= until)
    return list(db.execute(query.order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).limit(limit)).scalars().all())


def serialize_audit_event(event: AuditEvent) -> str:
    """Сериализовать одну запись в безопасную строку NDJSON."""
    created_at = event.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    payload = {
        "id": event.id,
        "created_at": created_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "actor_user_id": event.actor_user_id,
        "action": event.action,
        "status": event.status,
        "request_id": event.request_id,
        "ip_address": event.ip_address,
        "user_agent": event.user_agent,
        "metadata": normalize_metadata(event.metadata_json),
    }
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    # Ограничение metadata не гарантирует ограничения всей строки (например,
    # у user-agent), поэтому коллектору всегда отдаём bounded запись.
    if len(encoded.encode("utf-8")) > MAX_AUDIT_EXPORT_LINE_BYTES:
        payload["user_agent"] = (event.user_agent or "")[:256]
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return encoded + "\n"


def audit_export_lines(events: Iterable[AuditEvent]) -> Iterator[str]:
    """Преобразовать материализованные события в поток строк NDJSON."""
    for event in events:
        yield serialize_audit_event(event)
