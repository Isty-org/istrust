
"""Recheck an existing console credential before provisioning a trusted TOTP."""
from dataclasses import replace
from datetime import timedelta
import json

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import MfaFactor, OneTimeToken, User
from app.services.credential_digests import token_digests
from app.security import hash_token, is_expired
from app.services.admin_authentication import admin_fingerprint, admin_rate_limit
from app.services.admin_passkey_login import require_passkeys, verify_admin_assertion
from app.services.admin_passkey_management import recheck_admin
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active
from app.services.totp_verification import verify_confirmed_totp
from app.services.ui_step_up import account_fingerprint
from app.services.webauthn_authentication import authenticate_assertion
from app.settings_store import get_setting
from app.webauthn import build_authentication_options, webauthn_policy

PURPOSE = "admin_totp_bootstrap"
TTL_SECONDS = 300
DENIED = "Подтвердите подключение TOTP заново."


def _binding(db: Session, request: Request, admin: User) -> str:
    trusted_ids = [
        f.id for f in db.scalars(select(MfaFactor).where(
            MfaFactor.user_id == admin.id, MfaFactor.confirmed.is_(True)
        ).order_by(MfaFactor.id)) if not (f.credential or {}).get("account_only")
    ]
    return hash_token(json.dumps([
        PURPOSE, admin.id, request.state.admin_session_id, admin_fingerprint(db, admin),
        account_fingerprint(db, admin), trusted_ids, get_setting(db, "admin_require_mfa", False),
    ]))


def _has_local_proof(db: Session, admin: User) -> bool:
    return bool(admin.password_hash or verify_confirmed_totp(db, admin.id, None, admin=True).configured)


def bootstrap_options(db: Session, request: Request, admin: User) -> dict:
    admin_rate_limit(request, "totp-passkey-options", admin.id)
    require_passkeys(db)
    if _has_local_proof(db, admin):
        raise HTTPException(403, DENIED)
    factors = [f for f in db.scalars(select(MfaFactor).where(
        MfaFactor.user_id == admin.id, MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True),
    )) if f.public_id and not (f.credential or {}).get("account_only")]
    if not factors:
        raise HTTPException(403, DENIED)
    policy = replace(webauthn_policy(db), require_user_verification=True)
    value = create_one_time_token(db=db, purpose=PURPOSE, user_id=admin.id,
        destination=_binding(db, request, admin), ttl_seconds=min(TTL_SECONDS, policy.challenge_ttl_seconds))
    options = build_authentication_options(factors=factors, challenge=value, policy=policy)
    return {"challenge_token": value, "public_key": options}


def authorize_setup(
    db: Session, request: Request, admin: User, *, current_password: str | None = None,
    mfa_code: str | None = None, challenge_token: str | None = None, credential: str | None = None,
) -> dict[str, str]:
    """Caller holds the owner and session locks through creation of the pending factor."""
    if _has_local_proof(db, admin):
        recheck_admin(db, request, admin, current_password, mfa_code)
    else:
        admin_rate_limit(request, "totp-passkey-verify", admin.id)
        require_passkeys(db)
        if not challenge_token or not credential:
            raise HTTPException(403, DENIED)
        try:
            assertion = json.loads(credential)
        except (ValueError, RecursionError) as exc:
            raise HTTPException(403, DENIED) from exc
        if not isinstance(assertion, dict):
            raise HTTPException(403, DENIED)
        challenge = db.scalar(select(OneTimeToken).where(
            OneTimeToken.purpose == PURPOSE, OneTimeToken.user_id == admin.id,
            OneTimeToken.token_hash.in_(token_digests(challenge_token)),
            OneTimeToken.destination == _binding(db, request, admin),
        ).with_for_update().execution_options(populate_existing=True))
        if not challenge or not is_one_time_token_active(challenge):
            raise HTTPException(403, DENIED)
        authenticate_assertion(db, request, challenge, challenge_token, assertion, verifier=verify_admin_assertion)
    return {"admin_setup": _binding(db, request, admin)}


def require_pending_setup(db: Session, request: Request, admin: User, factor: MfaFactor) -> None:
    admin_rate_limit(request, "totp-confirm", admin.id)
    if (is_expired(factor.created_at + timedelta(seconds=TTL_SECONDS))
            or (factor.credential or {}).get("admin_setup") != _binding(db, request, admin)):
        raise HTTPException(403, DENIED)
