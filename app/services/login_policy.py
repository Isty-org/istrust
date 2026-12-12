"""Admission of a primary credential, including a suspended login awaiting MFA."""

from __future__ import annotations

from datetime import timedelta
from enum import Enum
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import MfaFactor, OneTimeToken, User
from app.security import hash_token, utcnow, verify_user_password
from app.services.device_sessions import lock_owner
from app.services.password_hashing import needs_rehash, rehash_verified_password
from app.services.registration import auth_method_enabled


class LoginDenial(Enum):
    INVALID = "Неверные учётные данные"
    DISABLED = "Логин по паролю отключён"
    INACTIVE = "Пользователь заблокирован"
    UNVERIFIED = "Email не подтверждён"


def password_denial(db: Session, user: User) -> LoginDenial | None:
    if not auth_method_enabled(db, "password"):
        return LoginDenial.DISABLED
    if not user.is_active:
        return LoginDenial.INACTIVE
    if get_settings().require_email_verification and user.email and not user.email_verified:
        return LoginDenial.UNVERIFIED
    return None


def upgrade_verified_password(db: Session, user: User, password: str, original: str) -> bool:
    """Caller owns the user lock. Replace only the verifier actually authenticated."""
    if not needs_rehash(original):
        return True
    # Existing short-lived proofs fingerprint the stored verifier. Finish those flows
    # first. Sessions, refresh tokens and reset links do not depend on its encoding.
    active_proof = db.scalar(select(OneTimeToken.id).where(
        OneTimeToken.user_id == user.id, OneTimeToken.consumed_at.is_(None),
        OneTimeToken.expires_at > utcnow(), OneTimeToken.purpose.in_((
            "registration_intent", "mfa_login", "ui_mfa_login", "ui_stepup_grant", "ui_stepup_email", "ui_stepup_passkey",
            "mfa_api_grant", "ui_profile_email", "ui_profile_phone", "admin_webauthn_login", "admin_webauthn_register",
        )),
    ).limit(1))
    if active_proof:
        return True
    if user.is_superuser or user.role == "admin":
        from app.services.admin_totp import TTL_SECONDS
        pending_trusted_setup = db.scalar(select(MfaFactor.id).where(
            MfaFactor.user_id == user.id, MfaFactor.factor_type == "totp", MfaFactor.confirmed.is_(False),
            MfaFactor.created_at > utcnow() - timedelta(seconds=TTL_SECONDS),
            MfaFactor.credential["admin_setup"].as_string().is_not(None),
        ).limit(1))
        if pending_trusted_setup:
            return True
    replacement = rehash_verified_password(password, original)
    updated_id = db.scalar(update(User).where(User.id == user.id, User.password_hash == original)
                           .values(password_hash=replacement).returning(User.id)
                           .execution_options(synchronize_session="fetch"))
    return updated_id is not None


def authenticate_password(db: Session, user: User | None, password: str) -> LoginDenial | None:
    """Validate the costly proof before locking, then reject a concurrent password change."""
    original = user.password_hash if user else None
    if not verify_user_password(password, original) or user is None or not original:
        return LoginDenial.INVALID
    current = lock_owner(db, user.id)
    if current is None or current.password_hash != original:
        return LoginDenial.INVALID
    denial = password_denial(db, current)
    if denial is None and not upgrade_verified_password(db, current, password, original):
        return LoginDenial.INVALID
    return denial


def first_factor_binding(user: User, method: str) -> dict[str, str]:
    return {"first_factor": method, "password_version": hash_token(user.password_hash or "")}


def first_factor_is_current(db: Session, user: User, extra: dict[str, Any]) -> bool:
    """Only server-issued challenges with an identifiable primary method can continue."""
    if not user.is_active or extra.get("password_version") != hash_token(user.password_hash or ""):
        return False
    method = extra.get("first_factor")
    if method == "password":
        return password_denial(db, user) is None
    if isinstance(method, str) and method.startswith("federation:"):
        from app.services.federation_login import federated_factor_is_current
        return federated_factor_is_current(db, user, method)
    return (
        isinstance(method, str)
        and method in {"email_otp", "sms_otp", "magic_link", "webauthn_passkeys_adapter"}
        and auth_method_enabled(db, method)
    )
