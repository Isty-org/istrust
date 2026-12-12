"""Purpose-specific email proof for an already authenticated account owner."""
from __future__ import annotations



from datetime import timedelta

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.localization import current_locale
from app.models import OneTimeToken, User
from app.services.credential_digests import matches_otp_digest, token_digest, token_digests
from app.security import random_token, short_code, utcnow
from app.services.mail_outbox import enqueue_system_mail_event
from app.services.one_time_tokens import is_one_time_token_active, reject_one_time_token_attempt
from app.services.otp_proof import code_digest, code_material, fresh_code
from app.services.ui_step_up import (INVALID_PROOF, account_fingerprint, available_methods, check_rate,
                                     grant_confirmation, safe_return, session_binding)

PURPOSE = "ui_stepup_email"


def load_email_proof(db: Session, request: Request, user: User, value: str) -> OneTimeToken:
    row = db.scalar(select(OneTimeToken).where(OneTimeToken.purpose == PURPOSE,
        OneTimeToken.token_hash.in_(token_digests(value))).with_for_update().execution_options(populate_existing=True))
    if (not row or not is_one_time_token_active(row) or row.user_id != user.id
        or row.destination != session_binding(request, user)
        or row.extra.get("fingerprint") != account_fingerprint(db, user)
        or row.extra.get("email") != user.normalized_email or "email" not in available_methods(db, user)
        or row.attempts >= get_settings().one_time_token_max_attempts):
        raise HTTPException(400, INVALID_PROOF)
    return row


def _matches_code(row: OneTimeToken, code: str) -> bool:
    # The row's destination binds the browser. The mail goes to the verified address.
    material = code_material(purpose=PURPOSE, destination=row.extra["email"],
                         attempt_hash=row.token_hash, generation=row.extra["delivery_id"], code=code)
    return matches_otp_digest(material, row.extra.get("code_hash", ""))


def request_email_proof(db: Session, request: Request, user: User, next_path: str) -> str:
    if "email" not in available_methods(db, user):
        raise HTTPException(403, "Этот способ входа сейчас недоступен")
    check_rate(user, "email-send", limit=1, period=60)
    binding = session_binding(request, user, create=True)
    assert binding is not None and user.normalized_email is not None
    pending = db.scalars(select(OneTimeToken).where(OneTimeToken.purpose == PURPOSE,
        OneTimeToken.user_id == user.id, OneTimeToken.destination == binding,
        OneTimeToken.consumed_at.is_(None)).with_for_update()).all()
    code = fresh_code(short_code(6), lambda candidate: any(_matches_code(old, candidate) for old in pending))
    # Revoke old codes and their queued delivery only once a replacement is available.
    for old in pending:
        old.consumed_at = utcnow()
        delivery = db.get(OneTimeToken, old.extra.get("delivery_id"))
        if delivery:
            delivery.consumed_at = utcnow()
    value = random_token(32)
    expires = utcnow() + timedelta(seconds=get_settings().otp_ttl_seconds)
    delivery = OneTimeToken(purpose="ui_stepup_delivery", user_id=user.id, destination=user.normalized_email,
                           token_hash=token_digest(random_token(32)), expires_at=expires)
    db.add(delivery)
    db.flush()
    attempt_hash = token_digest(value)
    digest = code_digest(purpose=PURPOSE, destination=user.normalized_email,
                         attempt_hash=attempt_hash, generation=delivery.id, code=code)
    db.add(OneTimeToken(purpose=PURPOSE, destination=binding, user_id=user.id, token_hash=attempt_hash,
        expires_at=expires,
        extra={"fingerprint": account_fingerprint(db, user), "email": user.normalized_email,
               "code_hash": digest, "delivery_id": delivery.id,
               "next": safe_return(next_path)}))
    enqueue_system_mail_event(db, to_user_id=user.id, event_key="step_up", locale=current_locale(request),
                              values={"code": code}, token=delivery)
    return value


def verify_email_proof(db: Session, request: Request, user: User, value: str, code: str) -> tuple[bool, str]:
    row = load_email_proof(db, request, user, value)
    valid = _matches_code(row, code.strip())
    if valid:
        row.consumed_at = utcnow()
        grant_confirmation(db, request, user, "email")
    else:
        reject_one_time_token_attempt(db, row, request=request, actor_user_id=user.id, action="ui.step_up")
    if row.consumed_at:
        delivery = db.get(OneTimeToken, row.extra["delivery_id"])
        if delivery:
            delivery.consumed_at = utcnow()
    return valid, safe_return(row.extra.get("next"))
