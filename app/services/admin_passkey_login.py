
"""Named administrator WebAuthn with mandatory cryptographic user verification."""
from dataclasses import replace

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import MfaFactor
from app.services.admin_authentication import (
    INVALID, LOGIN_PURPOSE, admin_binding, admin_fingerprint, admin_rate_limit,
    check_admin_proof, complete_admin_login, is_admin, lock_admin,
)
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active
from app.services.registration import auth_method_enabled
from app.services.ui_identity import find_user_by_identifier
from app.services.webauthn_authentication import authenticate_assertion, load_assertion_challenge
from app.webauthn import build_authentication_options, verify_authentication, webauthn_policy


def passkeys_enabled(db: Session) -> bool:
    return auth_method_enabled(db, "webauthn_passkeys_adapter")


def require_passkeys(db: Session) -> None:
    if not passkeys_enabled(db):
        raise HTTPException(403, "Этот способ входа сейчас недоступен")


def admin_login_options(db: Session, request: Request, identifier: str) -> dict:
    identity = None
    try:
        admin_rate_limit(request, "login-options")
        require_passkeys(db)
        candidate = find_user_by_identifier(db, identifier.strip())
        if not is_admin(candidate):
            raise HTTPException(401, INVALID)
        assert candidate is not None
        owner = lock_admin(db, candidate.id)
        identity = owner.id
        admin_rate_limit(request, "login-options", identity)
        factors = list(db.scalars(select(MfaFactor).where(MfaFactor.user_id == owner.id,
            MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True))))
        factors = [f for f in factors if not (f.credential or {}).get("account_only")]
        if not factors:
            raise HTTPException(401, INVALID)
        policy = replace(webauthn_policy(db), require_user_verification=True)
        value = create_one_time_token(db=db, purpose=LOGIN_PURPOSE, destination=admin_binding(request),
            ttl_seconds=policy.challenge_ttl_seconds, user_id=owner.id,
            extra={"fingerprint": admin_fingerprint(db, owner)})
        public_key = build_authentication_options(factors=factors, challenge=value, policy=policy)
    except HTTPException as exc:
        record_audit(db, action="admin.webauthn.options", status="blocked" if exc.status_code == 429 else "failed",
                     request=request, actor_user_id=identity)
        db.commit()
        raise
    record_audit(db, action="admin.webauthn.options", status="success", request=request, actor_user_id=identity)
    db.commit()
    return {"challenge_token": value, "public_key": public_key}


def verify_admin_assertion(**kwargs):
    if (kwargs["factor"].credential or {}).get("account_only"):
        raise HTTPException(401, INVALID)
    kwargs["policy"] = replace(kwargs["policy"], require_user_verification=True)
    return verify_authentication(**kwargs)


def admin_login_verify(db: Session, request: Request, value: str, credential: dict) -> dict:
    identity = None
    try:
        admin_rate_limit(request, "login-verify")
        require_passkeys(db)
        # SQLite needs the writer guard before challenge lookup; PG locks User before proof.
        from app.services.db_locks import sqlite_write_lock
        if not sqlite_write_lock(db):
            raise HTTPException(409, INVALID)
        proof = load_assertion_challenge(db, LOGIN_PURPOSE, value, credential)
        if not proof or not proof.user_id or not is_one_time_token_active(proof):
            raise HTTPException(400, INVALID)
        owner = lock_admin(db, proof.user_id, login_request=request)
        identity = owner.id
        admin_rate_limit(request, "login-verify", identity)
        check_admin_proof(db, request, owner, proof)
        owner, factor = authenticate_assertion(db, request, proof, value, credential, verifier=verify_admin_assertion)
        factor.credential = {**factor.credential, "admin_uv_verified": True}
    except HTTPException as exc:
        record_audit(db, action="admin.webauthn.login", status="blocked" if exc.status_code == 429 else "failed",
                     request=request, actor_user_id=identity)
        db.commit()
        raise
    return {"redirect": complete_admin_login(db, request, owner, method="passkey", factor_id=factor.id)}
