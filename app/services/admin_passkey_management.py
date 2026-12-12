
"""A single-use administrator recheck authorizes one UV registration ceremony."""
from dataclasses import replace
import json

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.localization import current_locale
from app.models import MfaFactor, OneTimeToken, User
from app.security import hash_token
from app.services.ciphertexts import credential_marker
from app.services.admin_authentication import (
    INVALID, REGISTER_PURPOSE, admin_binding, admin_fingerprint, admin_rate_limit, check_admin_proof,
)
from app.services.admin_passkey_login import require_passkeys
from app.services.admin_security import admin_reauth_ok
from app.services.admin_sessions import lock_current_admin
from app.services.mfa_notifications import notify_mfa_factor_changed
from app.services.webauthn_registration import (
    RegistrationConflict, register_credential, registration_challenge, registration_options,
)
from app.webauthn import verify_registration, webauthn_policy


def credential_fingerprint(db: Session, owner: User) -> str:
    factors = db.scalars(select(MfaFactor).where(MfaFactor.user_id == owner.id).order_by(MfaFactor.id)).all()
    return hash_token(json.dumps([(f.id, f.confirmed, credential_marker(f.secret_ciphertext, "totp"), f.credential) for f in factors],
                                 sort_keys=True, default=str))


def recheck_admin(db: Session, request: Request, owner: User, password: str | None, code: str | None) -> None:
    admin_rate_limit(request, "account-recheck", owner.id)
    if not admin_reauth_ok(owner, password, code, db):
        raise HTTPException(403, "Для изменения подтвердите действие текущим паролем или TOTP-кодом")


def admin_registration_options(db: Session, request: Request, admin: User, name: str | None,
                               password: str | None, code: str | None) -> dict:
    try:
        admin_rate_limit(request, "register-options")
        require_passkeys(db)
        admin = lock_current_admin(db, request, admin)
        recheck_admin(db, request, admin, password, code)
        current_policy = webauthn_policy(db)
        policy = replace(current_policy, require_user_verification=True,
                         challenge_ttl_seconds=min(current_policy.challenge_ttl_seconds, 300))
        value, public_key = registration_options(db, admin, name, policy, purpose=REGISTER_PURPOSE,
            destination=admin_binding(request), extra={"fingerprint": admin_fingerprint(db, admin),
                                                     "credentials": credential_fingerprint(db, admin)})
    except HTTPException as exc:
        record_audit(db, action="admin.webauthn.register.options", status="blocked" if exc.status_code == 429 else "failed",
                     request=request, actor_user_id=admin.id)
        db.commit()
        raise
    record_audit(db, action="admin.webauthn.register.options", status="success", request=request, actor_user_id=admin.id)
    db.commit()
    return {"challenge_token": value, "public_key": public_key}


def admin_registration_verify(db: Session, request: Request, admin: User, value: str, credential: dict) -> dict:
    proof: OneTimeToken | None = None
    try:
        admin_rate_limit(request, "register-verify")
        require_passkeys(db)
        admin = lock_current_admin(db, request, admin)
        admin_rate_limit(request, "register-verify", admin.id)
        proof = registration_challenge(db, admin, value, purpose=REGISTER_PURPOSE)
        check_admin_proof(db, request, admin, proof)
        if proof.extra.get("credentials") != credential_fingerprint(db, admin):
            raise HTTPException(400, INVALID)
        factor = register_credential(db, admin, proof, value, credential, None,
            replace(webauthn_policy(db), require_user_verification=True), verifier=verify_registration)
    except HTTPException as exc:
        # Terminal duplicates/capacity and invalid signatures all consume this recheck's attempts.
        if proof is not None and not isinstance(exc, RegistrationConflict):
            from app.security import utcnow
            proof.attempts += 1
            if proof.attempts >= 5:
                proof.consumed_at = utcnow()
        record_audit(db, action="admin.webauthn.register", status="blocked" if exc.status_code == 429 else "failed",
                     request=request, actor_user_id=admin.id)
        db.commit()
        raise
    record_audit(db, action="admin.webauthn.register", status="success", request=request,
                 actor_user_id=admin.id, metadata={"factor_id": factor.id})
    db.commit()
    notify_mfa_factor_changed(admin, "добавлен passkey", db=db, language=current_locale(request))
    return {"redirect": "/admin/account"}
