
"""Fresh administrative identity, browser proofs and the single login boundary."""
from dataclasses import asdict
import json

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import client_ip, record_audit
from app.models import OneTimeToken, User
from app.security import hash_token, random_token, utcnow
from app.services.ui_auth_context import browser_binding
from app.services.webauthn_registration import registration_owner
from app.webauthn import webauthn_policy

NONCE = "admin_login_nonce"
LOGIN_PURPOSE = "admin_webauthn_login"
REGISTER_PURPOSE = "admin_webauthn_register"
INVALID = "Не удалось подтвердить вход в консоль. Начните заново."


def is_admin(user: User | None) -> bool:
    return bool(user and user.is_active and not user.must_change_password
                and (user.is_superuser or user.role == "admin"))


def lock_admin(db: Session, identity: str, *, login_request: Request | None = None) -> User:
    from app.services.admin_sessions import lock_login_owner

    owner = (lock_login_owner(db, login_request, identity) if login_request is not None
             else registration_owner(db, identity))
    if owner is None or not is_admin(owner):
        raise HTTPException(401, INVALID)
    return owner


def admin_binding(request: Request) -> str:
    if not request.session.get(NONCE):
        request.session[NONCE] = random_token(32)
    return hash_token(browser_binding(request) + ":" + request.session[NONCE])


def admin_fingerprint(db: Session, owner: User) -> str:
    state = [owner.username, owner.normalized_email, owner.password_hash, owner.role,
             owner.is_superuser, owner.is_active, owner.mfa_required, asdict(webauthn_policy(db))]
    return hash_token(json.dumps(state, sort_keys=True, separators=(",", ":")))


def check_admin_proof(db: Session, request: Request, owner: User, proof: OneTimeToken) -> None:
    if proof.destination != admin_binding(request) or proof.extra.get("fingerprint") != admin_fingerprint(db, owner):
        raise HTTPException(400, INVALID)


def admin_rate_limit(request: Request, stage: str, user_id: str | None = None) -> None:
    limiter = request.app.state.rate_limiter
    if user_id:
        limiter.check_or_429(f"admin-passkey:{stage}:user:{user_id}", limit=5, period_seconds=300)
    else:
        limiter.check_or_429(f"admin-passkey:{stage}:ip:{client_ip(request) or 'unknown'}", limit=20, period_seconds=300)


def complete_admin_login(db: Session, request: Request, user: User, *, method: str,
                         factor_id: str | None = None) -> str:

    from app.services.admin_sessions import SESSION_KEY, issue_admin_session

    owner = lock_admin(db, user.id, login_request=request)
    value = issue_admin_session(db, request, owner, method)
    metadata = {"method": method, "factor_id": factor_id}
    record_audit(db, action="admin.login", status="success", request=request,
                 actor_user_id=owner.id, metadata=metadata)
    if method == "passkey":
        record_audit(db, action="admin.webauthn.login", status="success", request=request,
                     actor_user_id=owner.id, metadata=metadata)
    destination = "/admin/dashboard" if owner.is_superuser else "/admin/clients"
    db.commit()
    request.session.pop("admin_user_id", None)
    request.session[SESSION_KEY] = value
    request.session[NONCE] = random_token(32)
    return destination


def close_admin_proofs(db: Session, request: Request) -> None:

    from app.services.admin_sessions import clear_admin_binding, close_current_session

    close_current_session(db, request, reason="logout")
    if request.session.get(NONCE) and request.session.get("auth_browser"):
        destination = admin_binding(request)
        proofs = db.scalars(select(OneTimeToken).where(
            OneTimeToken.purpose.in_([LOGIN_PURPOSE, REGISTER_PURPOSE]),
            OneTimeToken.destination == destination, OneTimeToken.consumed_at.is_(None))
            .order_by(OneTimeToken.id).with_for_update().execution_options(populate_existing=True)).all()
        for proof in proofs:
            proof.consumed_at = utcnow()
    db.commit()
    clear_admin_binding(request)
