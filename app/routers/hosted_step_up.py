
"""C05 and purpose-separated proofs for the current hosted account owner."""
from __future__ import annotations




from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.csrf import csrf_token, verify_csrf
from app.db import get_db
from app.localization import configure_templates
from app.models import MfaFactor, OneTimeToken, User
from app.services.credential_digests import token_digests
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active
from app.services.ui_identity import current_user
from app.services.device_sessions import lock_owner
from app.services.ui_navigation import no_store
from app.services.ui_step_up import (INVALID_PROOF, account_fingerprint, available_methods, check_rate,
    grant_confirmation, has_confirmation, safe_return, session_binding, verify_local_method)
from app.services.ui_step_up_email import load_email_proof, request_email_proof, verify_email_proof
from app.services.webauthn_authentication import authenticate_assertion
from app.ui_presentation import public_interface_context
from app.webauthn import build_authentication_options, verify_authentication, webauthn_policy

router = APIRouter(prefix="/ui/confirm", tags=["user-ui"])
templates = Jinja2Templates(directory="app/templates", context_processors=[public_interface_context])
configure_templates(templates)
PASSKEY_PURPOSE = "ui_stepup_passkey"


def _page(request: Request, db: Session, user: User, next_path: str, *, method="", attempt="", intent_factor="", error=None, status_code=200, headers=None):
    factor = None
    if intent_factor:
        factor = db.scalar(select(MfaFactor).where(MfaFactor.id == intent_factor, MfaFactor.user_id == user.id,
            MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True)))
        if not factor:
            raise HTTPException(404, "Ключ входа не найден")
    response = no_store(templates.TemplateResponse(request, "ui/step_up.html", {
        "user": user, "next": safe_return(next_path), "csrf_token": csrf_token(request),
        "methods": available_methods(db, user), "method": method, "attempt": attempt, "intent_factor": factor, "error": error,
    }, status_code=status_code))
    if headers:
        response.headers.update(headers)
    return response


@router.get("")
def confirmation_get(request: Request, db: Annotated[Session, Depends(get_db)],
                     next: Annotated[str, Query(max_length=4096)] = "/ui/security",
                     method: str = "", attempt: Annotated[str, Query(max_length=128)] = "",
                     intent_factor: Annotated[str, Query(max_length=64)] = ""):
    user = current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    next = "/ui/security/password" if user.must_change_password else safe_return(next)
    if has_confirmation(db, request, user):
        return no_store(RedirectResponse(next, status_code=303))
    if attempt:
        try:
            row = load_email_proof(db, request, user, attempt)
            next, method = safe_return(row.extra.get("next")), "email"
        except HTTPException as exc:
            return _page(request, db, user, next, error=exc.detail, status_code=exc.status_code)
    if method not in {"", "email", "password", "totp"}:
        method = ""
    return _page(request, db, user, next, method=method, attempt=attempt, intent_factor=intent_factor)


@router.post("")
async def confirmation_post(request: Request, db: Annotated[Session, Depends(get_db)],
    method: Annotated[str, Form()], next: Annotated[str, Form()] = "/ui/security",
    current_password: Annotated[str, Form()] = "", mfa_code: Annotated[str, Form()] = "",
    attempt: Annotated[str, Form()] = "", code: Annotated[str, Form()] = "",
    intent_factor: Annotated[str, Form(max_length=64)] = ""):
    verify_csrf(request, await request.form())
    user = current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    next = "/ui/security/password" if user.must_change_password else safe_return(next)
    try:
        if not (owner := lock_owner(db, user.id)) or not owner.is_active:
            raise HTTPException(401, "Требуется вход")
        if method == "email":
            valid, next = verify_email_proof(db, request, user, attempt, code)
        else:
            valid = verify_local_method(db, request, user, method, current_password if method == "password" else mfa_code)
        db.commit()
    except HTTPException as exc:
        db.commit()
        return _page(request, db, user, next, method=method, intent_factor=intent_factor,
                     error=exc.detail, status_code=exc.status_code, headers=exc.headers)
    if valid:
        return no_store(RedirectResponse(next, status_code=303))
    return _page(request, db, user, next, method=method, attempt=attempt, intent_factor=intent_factor, error=INVALID_PROOF, status_code=403)


@router.post("/email")
async def confirmation_email(request: Request, db: Annotated[Session, Depends(get_db)],
                             next: Annotated[str, Form()] = "/ui/security",
                             intent_factor: Annotated[str, Form(max_length=64)] = ""):
    verify_csrf(request, await request.form())
    user = current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    try:
        if not (owner := lock_owner(db, user.id)) or not owner.is_active:
            raise HTTPException(401, "Требуется вход")
        attempt = request_email_proof(db, request, user, safe_return(next))
        db.commit()
    except HTTPException as exc:
        return _page(request, db, user, next, method="email", intent_factor=intent_factor,
                     error=exc.detail, status_code=exc.status_code, headers=exc.headers)
    return no_store(RedirectResponse("/ui/confirm?" + urlencode({"attempt": attempt, "intent_factor": intent_factor}), status_code=303))


class ConfirmationOptions(BaseModel):
    next: str = Field(default="/ui/security", max_length=4096)


class ConfirmationAssertion(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=128)
    credential: dict


def _passkey_owner(request: Request, db: Session) -> User:
    user = current_user(request, db)
    if isinstance(user, RedirectResponse):
        raise HTTPException(401, "Требуется вход")
    verify_csrf(request, {"csrf_token": request.headers.get("x-csrf-token", "")})
    if not (owner := lock_owner(db, user.id)) or not owner.is_active:
        raise HTTPException(401, "Требуется вход")
    if "passkey" not in available_methods(db, user):
        raise HTTPException(403, "Этот способ входа сейчас недоступен")
    return user


@router.post("/passkey/options")
def confirmation_options(payload: ConfirmationOptions, request: Request, db: Annotated[Session, Depends(get_db)]):
    user = _passkey_owner(request, db)
    check_rate(user, "passkey-options")
    binding = session_binding(request, user, create=True)
    assert binding is not None
    policy = webauthn_policy(db)
    value = create_one_time_token(db=db, purpose=PASSKEY_PURPOSE, user_id=user.id, destination=binding,
        ttl_seconds=policy.challenge_ttl_seconds, extra={"next": safe_return(payload.next),
        "fingerprint": account_fingerprint(db, user), "passwordless": False})
    factors = list(db.scalars(select(MfaFactor).where(MfaFactor.user_id == user.id,
        MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True))))
    public_key = build_authentication_options(factors=factors, challenge=value, policy=policy)
    db.commit()
    return no_store(JSONResponse({"challenge_token": value, "public_key": public_key}))


@router.post("/passkey/verify")
def confirmation_verify(payload: ConfirmationAssertion, request: Request, db: Annotated[Session, Depends(get_db)]):
    user = _passkey_owner(request, db)
    check_rate(user, "passkey")
    challenge = db.scalar(select(OneTimeToken).where(OneTimeToken.purpose == PASSKEY_PURPOSE,
        OneTimeToken.token_hash.in_(token_digests(payload.challenge_token)))
        .with_for_update().execution_options(populate_existing=True))
    if (not challenge or not is_one_time_token_active(challenge) or challenge.user_id != user.id
        or challenge.destination != session_binding(request, user)
        or challenge.extra.get("fingerprint") != account_fingerprint(db, user)):
        raise HTTPException(400, INVALID_PROOF)
    try:
        authenticate_assertion(db, request, challenge, payload.challenge_token, payload.credential,
                               verifier=verify_authentication)
        grant_confirmation(db, request, user, "passkey")
        db.commit()
    except HTTPException:
        db.commit()
        raise
    return no_store(JSONResponse({"redirect": safe_return(challenge.extra.get("next"))}))
