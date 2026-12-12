
"""Одноразовый второй этап браузерного входа."""

from __future__ import annotations





from dataclasses import dataclass

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import client_ip, record_audit, user_agent
from app.backup_codes import active_backup_code_count, backup_code_policy, consume_backup_code
from app.config import get_settings
from app.models import OneTimeToken, User
from app.services.credential_digests import token_digests
from app.security import utcnow
from app.services.totp_verification import verify_confirmed_totp
from app.services.login_policy import first_factor_binding, first_factor_is_current
from app.services.one_time_tokens import (
    consume_one_time_token,
    create_one_time_token,
    is_one_time_token_active,
    reject_one_time_token_attempt,
)

SESSION_KEY = "login_mfa_challenge"
PURPOSE = "ui_mfa_login"


@dataclass(frozen=True)
class PendingMfaLogin:
    challenge: OneTimeToken
    user: User


def cancel_pending_login(request: Request, db: Session) -> None:
    token = request.session.pop(SESSION_KEY, None)
    if isinstance(token, str):
        consume_one_time_token(db, PURPOSE, token)



def begin_mfa_login(
    request: Request, db: Session, user: User, next_path: str, *, first_factor: str
) -> None:
    request.session.pop("user_id", None)
    request.session.pop("first_login_next", None)
    request.session[SESSION_KEY] = create_one_time_token(
        db=db,
        purpose=PURPOSE,
        destination=user.id,
        user_id=user.id,
        ttl_seconds=300,
        extra={"next": next_path, **first_factor_binding(user, first_factor)},
    )


def pending_mfa_login(request: Request, db: Session) -> PendingMfaLogin | None:
    token = request.session.get(SESSION_KEY)
    if not isinstance(token, str):
        return None

    from app.services.device_sessions import lock_token_owner
    lock_token_owner(db, PURPOSE, token)
    challenge = db.scalar(
        select(OneTimeToken)
        .where(OneTimeToken.purpose == PURPOSE, OneTimeToken.token_hash.in_(token_digests(token)))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        not challenge
        or not is_one_time_token_active(challenge)
        or challenge.attempts >= get_settings().one_time_token_max_attempts
        or not challenge.user_id
    ):
        return None
    user = db.get(User, challenge.user_id)
    if not user or not first_factor_is_current(db, user, challenge.extra):
        return None
    return PendingMfaLogin(challenge, user)



def backup_login_available(db: Session, user: User) -> bool:
    policy = backup_code_policy(db)
    return (
        policy.enabled
        and (not (user.is_superuser or user.role == "admin") or policy.allow_admin_login)
        and active_backup_code_count(db, user.id) > 0
    )


def verify_mfa_login(
    request: Request, db: Session, pending: PendingMfaLogin, code: str, method: str
) -> bool:
    user, challenge = pending.user, pending.challenge
    action = "auth.mfa.backup_code.verify" if method == "backup" else "auth.mfa.verify"
    valid = False
    if method == "backup":
        if backup_login_available(db, user):
            backup = consume_backup_code(db, user.id, code, ip=client_ip(request), agent=user_agent(request))
            if backup:
                valid = True
                record_audit(
                    db, action="auth.mfa.backup_code.used", status="success",
                    request=request, actor_user_id=user.id, metadata={"surface": "ui"},
                )
    elif method == "totp":
        valid = verify_confirmed_totp(db, user.id, code.strip()).factor is not None
    if not valid:
        reject_one_time_token_attempt(
            db, challenge, request=request, action=action, actor_user_id=user.id,
        )
        return False
    challenge.consumed_at = utcnow()
    user.failed_login_count = 0
    return True
