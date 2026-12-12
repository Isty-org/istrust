"""Shared WebAuthn assertion verification, independent of session/token issuance."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.backup_codes import active_backup_code_count
from app.models import MfaFactor, OneTimeToken, User
from app.services.credential_digests import token_digests
from app.security import is_expired, utcnow
from app.services.one_time_tokens import reject_one_time_token_attempt
from app.webauthn import webauthn_policy



def load_assertion_challenge(db: Session, purpose: str, value: str, credential: dict) -> OneTimeToken | None:
    from app.services.device_sessions import lock_owner
    query = select(OneTimeToken).where(OneTimeToken.purpose == purpose, OneTimeToken.token_hash.in_(token_digests(value)))
    snapshot = db.scalar(query)
    if snapshot is None:
        return None
    owner_id = snapshot.user_id
    if owner_id is None:
        credential_id = str(credential.get("id") or credential.get("rawId") or "")
        owner_id = db.scalar(select(MfaFactor.user_id).where(MfaFactor.factor_type == "webauthn",
            MfaFactor.public_id == credential_id, MfaFactor.confirmed.is_(True)))
    if owner_id:
        lock_owner(db, owner_id)
    return db.scalar(query.with_for_update().execution_options(populate_existing=True))


def authenticate_assertion(
    db: Session, request: Request, challenge: OneTimeToken, challenge_value: str,
    credential: dict, *, verifier: Callable[..., Any],
) -> tuple[User, MfaFactor]:
    credential_id = str(credential.get("id") or credential.get("rawId") or "")
    if not credential_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="В ответе WebAuthn нет credential id")
    factor_query = select(MfaFactor).where(
        MfaFactor.factor_type == "webauthn",
        MfaFactor.public_id == credential_id,
        MfaFactor.confirmed.is_(True),
    )
    if challenge.user_id:
        factor_query = factor_query.where(MfaFactor.user_id == challenge.user_id)
    factor = db.execute(factor_query).scalar_one_or_none()
    if not factor:
        reject_one_time_token_attempt(
            db,
            challenge,
            request=request,
            action="auth.webauthn.login",
            actor_user_id=challenge.user_id,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Passkey не найден")
    user = db.get(User, factor.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Пользователь не найден")

    if user.credentials_revoked_at and is_expired(challenge.created_at, now=user.credentials_revoked_at):
        raise HTTPException(400, "Недействительный или истёкший challenge")
    if challenge.extra.get("passwordless") and active_backup_code_count(db, user.id) == 0:
        challenge.consumed_at = utcnow()
        record_audit(
            db,
            action="auth.webauthn.login.recovery_required",
            status="blocked",
            request=request,
            actor_user_id=user.id,
            metadata={"reason": "missing_backup_codes"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Для passwordless-входа сначала нужны активные резервные коды",
        )
    policy = webauthn_policy(db)
    try:
        verified = verifier(credential=credential, factor=factor, challenge=challenge_value, policy=policy)
    except HTTPException:
        reject_one_time_token_attempt(db, challenge, request=request, action="auth.webauthn.login", actor_user_id=user.id)
        raise
    if verified["credential_id"] != factor.public_id:
        reject_one_time_token_attempt(
            db,
            challenge,
            request=request,
            action="auth.webauthn.login",
            actor_user_id=user.id,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Passkey не совпадает")
    if verified["sign_count_anomaly"]:
        challenge.consumed_at = utcnow()
        record_audit(
            db,
            action="auth.webauthn.sign_count_anomaly",
            status="blocked",
            request=request,
            actor_user_id=user.id,
            metadata={"factor_id": factor.id},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Обнаружена аномалия счётчика подписи")
    credential_data = dict(factor.credential or {})
    credential_data["sign_count"] = verified["new_sign_count"]
    credential_data["backup_state"] = verified["backup_state"]
    factor.credential = credential_data
    factor.last_used_at = utcnow()
    challenge.consumed_at = utcnow()
    user.failed_login_count = 0
    return user, factor
