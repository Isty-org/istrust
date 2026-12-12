"""Authorization of factor changes, separate from profile reads and login."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.db import get_db
from app.deps import bearer_scheme, get_current_user_with_claims
from app.models import ClientApplication, MfaFactor, OneTimeToken, User
from app.services.credential_digests import token_digests
from app.security import hash_token, jwt_now, utcnow, verify_user_password
from app.services.client_grants import direct_binding
from app.services.device_sessions import locked_session, token_session_active
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active
from app.services.registration import auth_method_enabled
from app.services.totp_verification import verify_confirmed_totp
from app.services.ui_step_up import (
    GRANT_KEY, WINDOW_SECONDS, account_fingerprint, available_methods, check_rate,
    enforce_confirmation, has_confirmation, session_binding,
)
from app.services.user_consents import access_token_is_current
from app.services.webauthn_registration import registration_owner
from app.settings_store import get_setting

WRITE_SCOPE = "mfa:write"
PROOF_PURPOSE = "mfa_api_grant"
PROOF_HEADER = "X-MFA-Confirmation"
DENIED = "Требуется повторное подтверждение"


def api_owner(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    settings = get_settings()
    audience = settings.account_api_audience
    scopes = {settings.account_api_scope, WRITE_SCOPE}
    user, claims = get_current_user_with_claims(
        credentials, db, audience=audience, required_scopes=scopes,
    )
    sid = claims.get("sid")
    if credentials is None or claims.get("aud") != audience or not isinstance(sid, str) or not sid:
        raise HTTPException(403, "Недостаточно прав токена")
    owner = registration_owner(db, user.id)
    client = db.scalar(select(ClientApplication).where(
        ClientApplication.client_id == audience, ClientApplication.is_active.is_(True),
    ).with_for_update(read=True).execution_options(populate_existing=True))
    if not client or not scopes.issubset(client.scopes) or owner.must_change_password:
        raise HTTPException(403, "Недостаточно прав токена")
    root = locked_session(db, owner.id, sid)
    if not token_session_active(root, owner.id) or not access_token_is_current(db, claims):
        raise HTTPException(401, "Недействительный токен")
    request.state.mfa_api_binding = hash_token(f"api:{owner.id}:{audience}:{sid}:{credentials.credentials}")
    request.state.mfa_api_context = {"sid": sid, "exp": claims["exp"], "version": claims.get("access_version", 0),
                                     "client": direct_binding(client), "aud": audience}
    return owner


def verify_existing_method(
    db: Session, user: User, password: str | None, totp: str | None,
) -> str | None:
    if bool(password) == bool(totp):
        return None
    method = "password" if password else "totp"
    if method not in available_methods(db, user):
        return None
    check_rate(user, method)
    if password and verify_user_password(password, user.password_hash):
        return method
    if totp and verify_confirmed_totp(db, user.id, totp).factor:
        return method
    return None


def issue_confirmation(
    db: Session, request: Request, user: User, password: str | None, totp: str | None,
) -> str:
    method = verify_existing_method(db, user, password, totp)
    record_audit(db, action="auth.mfa.confirmation", request=request, actor_user_id=user.id,
                 status="success" if method else "failed", metadata={"method": method})
    if not method:
        db.commit()
        raise HTTPException(403, DENIED)
    binding = request.state.mfa_api_binding
    db.execute(update(OneTimeToken).where(
        OneTimeToken.purpose == PROOF_PURPOSE, OneTimeToken.user_id == user.id,
        OneTimeToken.destination == binding, OneTimeToken.consumed_at.is_(None),
    ).values(consumed_at=utcnow()))
    return create_one_time_token(
        db=db, purpose=PROOF_PURPOSE, destination=binding, user_id=user.id, ttl_seconds=WINDOW_SECONDS,
        extra={"fingerprint": account_fingerprint(db, user), "method": method,
               "client_id": get_settings().account_api_audience},
    )


def require_api_confirmation(db: Session, request: Request, user: User) -> None:
    token = request.headers.get(PROOF_HEADER, "")
    if not token or len(token) > 128:
        raise HTTPException(403, DENIED)
    binding = request.state.mfa_api_binding
    proof = db.scalar(select(OneTimeToken).where(
        OneTimeToken.purpose == PROOF_PURPOSE, OneTimeToken.user_id == user.id,
        OneTimeToken.destination == binding, OneTimeToken.token_hash.in_(token_digests(token)),
    ).with_for_update().execution_options(populate_existing=True))
    if (not proof or not is_one_time_token_active(proof)
            or proof.extra.get("fingerprint") != account_fingerprint(db, user)):
        raise HTTPException(403, DENIED)
    request.state.mfa_write_binding = hash_token(f"api:{binding}:{proof.id}")
    request.state.mfa_proof_id = proof.id


def api_writer(
    request: Request,
    owner: Annotated[User, Depends(api_owner)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    require_api_confirmation(db, request, owner)
    return owner


def authorize_enrollment(db: Session, request: Request, user: User, *, json_response: bool = False) -> None:
    """Allow the first factor only after a primary login in this browser session."""
    enforce_confirmation(db, request, user, bootstrap=True, json_response=json_response)
    binding = session_binding(request, user)
    if not binding or user.must_change_password:
        raise HTTPException(401, "Требуется вход")
    if has_confirmation(db, request, user):
        proof = request.session[GRANT_KEY]
    else:
        issued = request.session.get("ui_primary_at")
        confirmed = db.scalar(select(MfaFactor.id).where(
            MfaFactor.user_id == user.id, MfaFactor.confirmed.is_(True),
        ).limit(1))
        if (confirmed or user.mfa_required or available_methods(db, user)
                or not isinstance(issued, int) or not 0 <= jwt_now().timestamp() - issued < WINDOW_SECONDS):
            raise HTTPException(403, DENIED)
        proof = f"first:{issued}"
    request.state.mfa_write_binding = hash_token(f"ui:{binding}:{proof}:{account_fingerprint(db, user)}")


def enrollment_binding(request: Request) -> str:
    binding = getattr(request.state, "mfa_write_binding", None)
    if not isinstance(binding, str) or not binding:
        raise HTTPException(403, DENIED)
    return binding


def _admin_factor_available(db: Session, factors: list[MfaFactor]) -> bool:
    for factor in factors:
        data = factor.credential or {}
        if data.get("account_only"):
            continue
        if factor.factor_type == "totp" and factor.secret_ciphertext:
            return True
        if (factor.factor_type == "webauthn" and factor.public_id and data.get("public_key")
                and (data.get("user_verified_required") or data.get("admin_uv_verified"))
                and auth_method_enabled(db, "webauthn_passkeys_adapter")):
            return True
    return False


def check_account_enrollment(db: Session, user: User) -> None:
    """Account enrollment turns on MFA. Preserve the administrator's route back in."""
    if user.is_superuser or user.role == "admin":
        factors = list(db.scalars(select(MfaFactor).where(
            MfaFactor.user_id == user.id, MfaFactor.confirmed.is_(True),
        )))
        if not _admin_factor_available(db, factors):
            raise HTTPException(409, "Сначала настройте второй способ входа в консоли администратора.")


def check_removal(db: Session, user: User, factor: MfaFactor) -> None:
    """Called under the owner lock, before changing the selected factor."""
    if not factor.confirmed:
        return
    admin = user.is_superuser or user.role == "admin"
    admin_required = admin and (user.mfa_required or get_setting(db, "admin_require_mfa", False))
    if not (user.mfa_required or admin_required):
        return
    remaining = db.scalars(select(MfaFactor).where(
        MfaFactor.user_id == user.id, MfaFactor.id != factor.id, MfaFactor.confirmed.is_(True),
    ).execution_options(populate_existing=True)).all()
    if user.mfa_required and not any(
        (f.factor_type == "totp" and f.secret_ciphertext and auth_method_enabled(db, "totp"))
        or (f.factor_type == "webauthn" and f.public_id and (f.credential or {}).get("public_key")
            and auth_method_enabled(db, "webauthn_passkeys_adapter")) for f in remaining
    ):
        raise HTTPException(409, "Сначала настройте другой способ подтверждения или отключите обязательный второй шаг.")
    if admin_required and not _admin_factor_available(db, list(remaining)):
        raise HTTPException(409, "Сначала настройте другой способ входа в консоль администратора.")
