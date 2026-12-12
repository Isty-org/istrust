
from __future__ import annotations





from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.models import OneTimeToken
from app.services.credential_digests import token_digest, token_digests
from app.security import is_expired, is_unexpired, random_token, utcnow


settings = get_settings()
AttemptStatus = Literal["failed", "blocked"]
EMAIL_VERIFICATION_DISPATCH_STARTED_AT = "email_verification_dispatch_started_at"
EMAIL_VERIFICATION_DISPATCH_LEASE = timedelta(minutes=10)


def email_verification_dispatch_is_pending(
    row: OneTimeToken,
    *,
    now: datetime | None = None,
) -> bool:
    """Keep a verification link protected until delivery finishes or its lease expires."""
    started_value = (row.extra or {}).get(EMAIL_VERIFICATION_DISPATCH_STARTED_AT)
    if started_value is None:
        return False

    current_time = now or utcnow()
    try:
        started_at = datetime.fromisoformat(str(started_value))
    except ValueError:
        started_at = row.created_at

    if started_at.tzinfo is not None:
        started_at = started_at.astimezone(timezone.utc).replace(tzinfo=None)
    if current_time.tzinfo is not None:
        current_time = current_time.astimezone(timezone.utc).replace(tzinfo=None)
    return started_at > current_time - EMAIL_VERIFICATION_DISPATCH_LEASE


def create_one_time_token(
    *,
    db: Session,
    purpose: str,
    destination: str,
    ttl_seconds: int,
    user_id: str | None = None,
    token: str | None = None,
    extra: dict[str, Any] | None = None,
) -> str:
    """Создать одноразовое значение, сохранив только его хеш."""
    token_value = token or random_token(32)
    db.add(
        OneTimeToken(
            purpose=purpose,
            destination=destination,
            token_hash=token_digest(token_value),
            user_id=user_id,
            expires_at=utcnow() + timedelta(seconds=ttl_seconds),
            extra=extra or {},
        )
    )
    return token_value


def consume_one_time_token(db: Session, purpose: str, token: str) -> OneTimeToken | None:
    """Однократно пометить значение использованным или вернуть ``None``."""
    # Preserve pending consumption when this Session has autoflush disabled.
    db.flush()

    from app.services.device_sessions import lock_token_owner
    lock_token_owner(db, purpose, token)
    row = db.execute(
        select(OneTimeToken).where(
            OneTimeToken.purpose == purpose,
            OneTimeToken.token_hash.in_(token_digests(token)),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if not row or row.consumed_at is not None or is_expired(row.expires_at):
        return None
    row.consumed_at = utcnow()
    return row


def is_one_time_token_active(row: OneTimeToken) -> bool:
    return row.consumed_at is None and is_unexpired(row.expires_at)


def reject_one_time_token_attempt(
    db: Session,
    row: OneTimeToken,
    *,
    request: Request,
    action: str,
    actor_user_id: str | None = None,
    max_attempts: int | None = None,
) -> AttemptStatus:
    """Учесть неверную попытку и зафиксировать блокировку при достижении лимита."""
    limit = max_attempts if max_attempts is not None else settings.one_time_token_max_attempts
    row.attempts += 1
    status_value: AttemptStatus = "failed"
    if row.attempts >= limit:
        row.consumed_at = utcnow()
        status_value = "blocked"
    record_audit(
        db,
        action=action,
        status=status_value,
        request=request,
        actor_user_id=actor_user_id,
        metadata={"attempts": row.attempts, "max_attempts": limit},
    )
    return status_value
