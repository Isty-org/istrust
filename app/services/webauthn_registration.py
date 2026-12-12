
"""Registration invariants shared by API, hosted UI and administrative UI."""
from collections.abc import Callable
from hashlib import sha256
from typing import Any

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import MfaFactor, OneTimeToken, User
from app.services.credential_digests import token_digests
from app.security import random_token, utcnow
from app.services.db_locks import advisory_transaction_lock, sqlite_write_lock
from app.services.device_sessions import lock_owner
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active
from app.webauthn import WebAuthnPolicy, build_registration_options, lock_webauthn_policy


class RegistrationConflict(HTTPException):
    """A terminal refusal whose consumed challenge must be committed by the caller."""

    def __init__(self, detail: str, reason: str):
        super().__init__(409, detail)
        self.reason = reason


def registration_owner(db: Session, user_id: str) -> User:
    if not sqlite_write_lock(db):
        raise HTTPException(409, "Состояние аккаунтов изменилось. Повторите действие.")
    owner = lock_owner(db, user_id)
    if not owner or not owner.is_active:
        raise HTTPException(401, "Требуется вход")
    return owner


def registration_options(db: Session, owner: User, name: str | None, policy: WebAuthnPolicy,
                         *, purpose: str = "webauthn_register", destination: str | None = None,
                         extra: dict[str, Any] | None = None) -> tuple[str, dict[str, Any]]:
    value = random_token(32)
    public_key = build_registration_options(db=db, user_id=owner.id,
        user_name=owner.normalized_email or owner.email or owner.username or owner.phone or owner.id,
        user_display_name=owner.email or owner.username or owner.id, challenge=value, policy=policy)
    create_one_time_token(db=db, purpose=purpose, destination=destination or owner.id,
        ttl_seconds=policy.challenge_ttl_seconds, user_id=owner.id, token=value,
        extra={"rp_id": policy.rp_id, "origin": policy.allowed_origins, "user_handle": owner.id,
               "require_user_verification": policy.require_user_verification, "name": name, **(extra or {})})
    return value, public_key


def registration_challenge(db: Session, owner: User, value: str,
                           *, purpose: str = "webauthn_register") -> OneTimeToken:
    lock_webauthn_policy(db, shared=True)
    challenge = db.scalar(select(OneTimeToken).where(OneTimeToken.purpose == purpose,
        OneTimeToken.token_hash.in_(token_digests(value))).with_for_update().execution_options(populate_existing=True))
    if not challenge or not is_one_time_token_active(challenge) or challenge.user_id != owner.id:
        raise HTTPException(400, "Недействительный или истёкший challenge")
    if purpose == "webauthn_register" and challenge.destination != owner.id:
        raise HTTPException(400, "Недействительный или истёкший challenge")
    return challenge


def register_credential(db: Session, owner: User, challenge: OneTimeToken, value: str,
                        credential: dict, name: str | None, policy: WebAuthnPolicy,
                        *, verifier: Callable[..., Any]) -> MfaFactor:
    count = db.scalar(select(func.count()).select_from(MfaFactor).where(MfaFactor.user_id == owner.id,
        MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True))) or 0
    if count >= policy.max_credentials_per_user:
        challenge.consumed_at = utcnow()
        raise RegistrationConflict("Достигнут лимит passkey для пользователя", "credential_limit")
    data = verifier(credential=credential, challenge=value, policy=policy)
    key = int.from_bytes(sha256(("webauthn:" + data["credential_id"]).encode()).digest()[:8], signed=True)
    advisory_transaction_lock(db, key)
    duplicate = db.scalar(select(MfaFactor.id).where(MfaFactor.factor_type == "webauthn",
        MfaFactor.public_id == data["credential_id"], MfaFactor.confirmed.is_(True)).limit(1))
    if duplicate:
        challenge.consumed_at = utcnow()
        raise RegistrationConflict("Этот passkey уже зарегистрирован", "duplicate_credential")
    factor = MfaFactor(user_id=owner.id, factor_type="webauthn",
        name=name or str(challenge.extra.get("name") or "Passkey"), public_id=data["credential_id"],
        credential=data, confirmed=True)
    db.add(factor)
    owner.mfa_required = True
    challenge.consumed_at = utcnow()
    db.flush()
    return factor
