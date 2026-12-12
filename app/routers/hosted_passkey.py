
"""Browser-bound passkey login and the passkey variant of hosted MFA."""


from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.csrf import verify_csrf
from app.db import get_db
from app.models import MfaFactor, User
from app.security import utcnow
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active, reject_one_time_token_attempt
from app.services.registration import auth_method_enabled
from app.services.ui_auth_context import browser_binding, continuation, load_auth_context
from app.services.ui_identity import complete_hosted_login, find_user_by_identifier
from app.services.ui_login_mfa import cancel_pending_login, pending_mfa_login
from app.services.ui_navigation import no_store
from app.services.oauth_authorization import authorization_from_next
from app.services.webauthn_authentication import authenticate_assertion
from app.webauthn import build_authentication_options, verify_authentication, webauthn_policy

router = APIRouter(prefix="/ui/login/passkey", tags=["user-ui"])
PURPOSE = "ui_webauthn_login"


class PasskeyOptions(BaseModel):
    context: str = Field(default="", max_length=128)
    identifier: str = Field(default="", max_length=320)
    mfa: bool = False


class PasskeyAssertion(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=128)
    credential: dict


def passkey_available(db: Session, user_id: str) -> bool:
    return auth_method_enabled(db, "webauthn_passkeys_adapter") and db.scalar(select(MfaFactor.id).where(
        MfaFactor.user_id == user_id, MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True))) is not None


def _allowed(db: Session) -> None:
    if not auth_method_enabled(db, "webauthn_passkeys_adapter"):
        raise HTTPException(403, "Этот способ входа сейчас недоступен")


@router.post("/options")
async def options(payload: PasskeyOptions, request: Request, db: Annotated[Session, Depends(get_db)]):
    verify_csrf(request, {"csrf_token": request.headers.get("x-csrf-token", "")})
    _allowed(db)
    data = payload.model_dump()
    policy = webauthn_policy(db)
    pending = pending_mfa_login(request, db) if data.get("mfa") else None
    if data.get("mfa") and not pending:
        cancel_pending_login(request, db)
        db.commit()
        raise HTTPException(400, "Попытка входа завершена. Начните вход заново.")
    user: User | None
    if pending:
        user = pending.user
        next_path = pending.challenge.extra["next"]
    else:
        context = load_auth_context(db, request, str(data.get("context") or ""))
        next_path = continuation(context)
        identifier = str(data.get("identifier") or "").strip()
        user = find_user_by_identifier(db, identifier) if identifier else None
        if identifier and (not user or not user.is_active):
            raise HTTPException(401, "Пользователь не найден")
        if not identifier and not policy.allow_passwordless:
            raise HTTPException(403, "Passwordless-вход отключён политикой")
    authorization_from_next(db, next_path)
    factors = list(db.scalars(select(MfaFactor).where(
        MfaFactor.user_id == user.id, MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True)))) if user else []
    if user and not factors:
        raise HTTPException(404, "У пользователя нет passkey")
    value = create_one_time_token(
        db=db, purpose=PURPOSE, destination=browser_binding(request), user_id=user.id if user else None,
        ttl_seconds=policy.challenge_ttl_seconds,
        extra={"next": next_path, "passwordless": user is None,
               "mfa_id": pending.challenge.id if pending else None,
               "password_version": pending.challenge.extra["password_version"] if pending else None},
    )
    public_key = build_authentication_options(factors=factors, challenge=value, policy=policy)
    record_audit(db, action="ui.webauthn.options", status="success", request=request, actor_user_id=user.id if user else None)
    db.commit()
    return no_store_response({"challenge_token": value, "public_key": public_key})


def no_store_response(data: dict):
    from fastapi.responses import JSONResponse
    return no_store(JSONResponse(data))


@router.post("/verify")
async def verify(payload: PasskeyAssertion, request: Request, db: Annotated[Session, Depends(get_db)]):
    verify_csrf(request, {"csrf_token": request.headers.get("x-csrf-token", "")})
    _allowed(db)
    data = payload.model_dump()
    value = str(data.get("challenge_token") or "")
    from app.services.webauthn_authentication import load_assertion_challenge
    challenge = load_assertion_challenge(db, PURPOSE, value, payload.credential)
    if not challenge or not is_one_time_token_active(challenge) or challenge.destination != browser_binding(request):
        raise HTTPException(400, "Недействительный или истёкший challenge")
    pending = pending_mfa_login(request, db) if challenge.extra.get("mfa_id") else None
    if challenge.extra.get("mfa_id") and (not pending or pending.challenge.id != challenge.extra["mfa_id"]
        or pending.user.id != challenge.user_id or pending.challenge.extra["password_version"] != challenge.extra["password_version"]):
        challenge.consumed_at = utcnow()
        if not pending:
            cancel_pending_login(request, db)
        db.commit()
        raise HTTPException(400, "Попытка входа завершена. Начните вход заново.")
    authorization_from_next(db, challenge.extra["next"])
    credential = data.get("credential")
    if not isinstance(credential, dict):
        raise HTTPException(400, "Passkey не подтверждён")
    try:
        user, factor = authenticate_assertion(db, request, challenge, value, credential, verifier=verify_authentication)
    except HTTPException:
        if pending:
            reject_one_time_token_attempt(db, pending.challenge, request=request, action="ui.webauthn.mfa", actor_user_id=pending.user.id)
        db.commit()
        raise
    if pending:
        pending.challenge.consumed_at = utcnow()

    location = complete_hosted_login(
        request, db, user, challenge.extra["next"], mfa_verified=pending is not None,
        first_factor="webauthn_passkeys_adapter",
    )
    record_audit(db, action="ui.webauthn.login", status="success", request=request, actor_user_id=user.id,
                 metadata={"factor_id": factor.id, "mfa": pending is not None})
    db.commit()
    return no_store_response({"redirect": location})
