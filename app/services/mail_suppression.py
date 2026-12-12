
"""One suppression decision shared by enqueue, SMTP and provider feedback."""

from __future__ import annotations

from datetime import datetime
import re
from sqlalchemy import or_, select
from sqlalchemy.orm import Session
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from app.models_mail_policy import MailFeedbackMutex, MailSuppression
from app.security import _as_naive_utc, hash_token


def recipient_fingerprint(address: str) -> str:
    return hash_token("mail-feedback-address:" + address.strip().casefold())


def lock_feedback(db: Session) -> None:
    """Hold the single policy gate until the caller's transaction commits."""
    insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    db.execute(insert(MailFeedbackMutex).values(id=1).on_conflict_do_nothing())
    db.scalar(select(MailFeedbackMutex).where(MailFeedbackMutex.id == 1).with_for_update())


def is_suppressed(db: Session, address: str, application_id: str | None, category: str) -> bool:
    lock_feedback(db)
    return (
        db.scalar(
            select(MailSuppression.id)
            .where(
                MailSuppression.recipient_hash == recipient_fingerprint(address),
                MailSuppression.released_at.is_(None),
                or_(MailSuppression.scope_key == "*", MailSuppression.scope_key == application_id),
                or_(MailSuppression.category == "*", MailSuppression.category == category),
            )
            .limit(1)
        )
        is not None
    )


def suppress(
    db: Session,
    *,
    address_hash: str,
    application_id: str | None,
    category: str,
    reason: str,
    occurred_at: datetime,
) -> None:
    lock_feedback(db)
    scope, kind = ("*", "*") if reason == "hard_bounce" else (application_id or "*", category)
    record = db.scalar(
        select(MailSuppression).where(
            MailSuppression.recipient_hash == address_hash,
            MailSuppression.scope_key == scope,
            MailSuppression.category == kind,
        )
    )
    if record is None:
        db.add(
            MailSuppression(
                recipient_hash=address_hash, scope_key=scope, category=kind, reason=reason
            )
        )
    elif record.released_at is not None and _as_naive_utc(occurred_at) > _as_naive_utc(
        record.released_at
    ):
        record.released_at = None
        record.reason = reason
    db.flush()


def release_suppression(
    db: Session, suppression_id: str, *, actor: str, reason: str, now: datetime
) -> bool:
    if reason not in {"address_revalidated", "recipient_requested"} or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", actor
    ):
        raise ValueError("invalid_release")
    lock_feedback(db)
    record = db.get(MailSuppression, suppression_id, populate_existing=True)
    if record is None:
        return False
    if record.reason == "hard_bounce" and reason != "address_revalidated":
        raise ValueError("address_revalidation_required")
    if record.reason == "complaint" and reason != "recipient_requested":
        raise ValueError("recipient_request_required")
    if record.released_at is None:
        from app.audit import record_audit

        record.released_at = now
        record_audit(
            db,
            action="mail.suppression.release",
            status="success",
            metadata={"suppression_id": record.id, "operator": actor, "reason": reason},
        )
    return True
