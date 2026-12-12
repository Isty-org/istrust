"""Shared short-code handling for direct clients and the original hosted OTP form."""


import hmac
import json
from datetime import timedelta

from fastapi import HTTPException, Request
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import OneTimeToken, User
from app.services.credential_digests import matches_otp_digest, otp_digest, token_digest, token_digests
from app.security import hash_token, is_unexpired, utcnow
from app.services.db_locks import advisory_transaction_lock, sqlite_write_lock
from app.services.device_sessions import lock_destination_owner
from app.services.one_time_tokens import is_one_time_token_active, reject_one_time_token_attempt
from app.services.otp_proof import code_material, fresh_code
from app.services.ui_auth_context import browser_binding

COOLDOWN = timedelta(seconds=60)
UI_ATTEMPT = "login_otp"


def _lock_attempts(db: Session, channel: str, destination: str) -> tuple[User | None, list[OneTimeToken]]:
    if channel not in {"email", "sms"}:
        raise HTTPException(400, "Некорректный канал")
    if not sqlite_write_lock(db):
        raise HTTPException(409, "Попробуйте ещё раз")
    # Serialize even when this is the first proof for an unregistered recipient.
    key = hash_token(json.dumps(["login-otp", channel, destination], separators=(",", ":")))
    advisory_transaction_lock(db, int(key[:15], 16))
    owner = lock_destination_owner(db, channel, destination)
    now = utcnow()
    rows = db.scalars(select(OneTimeToken).where(
        OneTimeToken.purpose == f"otp_{channel}", OneTimeToken.destination == destination,
        or_(OneTimeToken.expires_at > now, OneTimeToken.created_at > now - COOLDOWN),
    ).order_by(OneTimeToken.id).with_for_update().execution_options(populate_existing=True))
    region = get_settings().account_region
    return owner, [row for row in rows if row.extra.get("proof_region") == region
                   and row.extra.get("otp_mode") in ("browser", "bound", "compatible")]


def _code_material(row: OneTimeToken, code: str) -> str:
    binding = json.dumps([row.extra.get(key) for key in (
        "otp_mode", "browser", "client_id", "client_id_explicit", "direct_binding", "scope", "email_subject", "sms_subject",
    )], separators=(",", ":"))
    return code_material(purpose=row.purpose, destination=row.destination, attempt_hash=row.token_hash,
                       generation=binding, code=code)


def _matches(row: OneTimeToken, code: str) -> bool:
    saved = row.extra.get("code_hash")
    return isinstance(saved, str) and matches_otp_digest(_code_material(row, code), saved)


def bound_client_id(db: Session, value: str) -> str | None:
    row = db.scalar(select(OneTimeToken).where(OneTimeToken.token_hash.in_(token_digests(value)),
                    OneTimeToken.purpose.in_(("otp_email", "otp_sms"))))
    client_id = row.extra.get("client_id") if row and row.extra.get("otp_mode") == "bound" else None
    return client_id if isinstance(client_id, str) else None


def prepare_attempt(db: Session, *, channel: str, destination: str, client_id: str | None, request: Request,
                    bound: bool, attempt: str, candidate: str, extra: dict) -> tuple[OneTimeToken, str, list[OneTimeToken]] | None:
    owner, previous = _lock_attempts(db, channel, destination)
    browser = browser_binding(request) if client_id is None else None
    mode = "browser" if browser else "bound" if bound else "compatible"
    previous_for_client = [row for row in previous if row.extra.get("client_id") == client_id
                           and row.extra.get("browser") == browser]
    now = utcnow()
    if any(is_unexpired(old.created_at + COOLDOWN, now=now) for old in previous_for_client):
        return None
    code = fresh_code(candidate, lambda value: any(_matches(old, value) for old in previous))
    settings = get_settings()
    row = OneTimeToken(
        purpose=f"otp_{channel}", destination=destination, token_hash=token_digest(attempt),
        expires_at=now + timedelta(seconds=settings.otp_ttl_seconds),
        extra={**extra, "client_id": client_id, "otp_mode": mode, "browser": browser,
               "proof_region": settings.account_region,
               f"{channel}_subject": owner.id if owner else None},
    )
    row.extra["code_hash"] = otp_digest(_code_material(row, code))
    return row, code, previous_for_client


def consume_attempt(db: Session, request: Request, *, channel: str, destination: str, code: str,
                    client_id: str | None, attempt_id: str | None, browser: bool = False) -> OneTimeToken | None:
    """Only a matching attempt may spend a guess. The caller commits denial or issuance."""
    owner, rows = _lock_attempts(db, channel, destination)
    binding = browser_binding(request) if browser else None
    selectors = token_digests(attempt_id) if attempt_id else ()
    mode = "browser" if browser else "bound" if selectors else "compatible"
    eligible = [row for row in rows if row.extra["otp_mode"] == mode and row.extra.get("browser") == binding
                and row.extra.get("client_id") == client_id
                and (not selectors or any(hmac.compare_digest(row.token_hash, candidate) for candidate in selectors))
                and is_one_time_token_active(row)]
    if len(eligible) != 1 or (browser and not selectors):
        return None
    row = eligible[0]
    if row.extra.get(f"{channel}_subject") != (owner.id if owner else None):
        return None
    if row.attempts >= get_settings().one_time_token_max_attempts:
        row.consumed_at = utcnow()
        return None
    if not _matches(row, code):
        reject_one_time_token_attempt(db, row, request=request,
                                      action=f"ui.otp.{channel}.confirm" if browser else f"auth.otp.{channel}.confirm")
        return None
    row.consumed_at = utcnow()
    return row
