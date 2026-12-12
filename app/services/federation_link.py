"""Recheck the initiating owner's local proof when an external link returns."""

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import ClientApplication, OneTimeToken, User
from app.security import hash_token, jwt_now
from app.services import mfa_writes, ui_step_up
from app.services.client_grants import direct_binding
from app.services.device_sessions import browser_session, locked_session, token_session_active
from app.services.one_time_tokens import is_one_time_token_active
from app.services.user_consents import access_version_matches


def api_link_proof(request: Request) -> dict:
    return {**request.state.mfa_api_context, "kind": "api", "proof": request.state.mfa_proof_id,
            "binding": request.state.mfa_api_binding}


def browser_link_proof(db: Session, request: Request, user: User) -> dict:
    ui_step_up.enforce_confirmation(db, request, user)
    if not ui_step_up.has_confirmation(db, request, user):
        raise HTTPException(403, mfa_writes.DENIED)
    return {"kind": "browser", "proof": hash_token(request.session[ui_step_up.GRANT_KEY])}


def require_link_proof(db: Session, request: Request, owner: User, saved: dict) -> None:
    denied = HTTPException(403, mfa_writes.DENIED)
    if owner.must_change_password or not owner.is_active:
        raise denied
    if saved.get("kind") == "browser":
        raw = request.session.get(ui_step_up.GRANT_KEY)
        if (not isinstance(raw, str) or hash_token(raw) != saved.get("proof")
                or not browser_session(db, request, owner, lock=True)
                or not ui_step_up.has_confirmation(db, request, owner)):
            raise denied
        return
    settings = get_settings()
    aud = settings.account_api_audience
    if (saved.get("kind") != "api" or saved.get("aud") != aud or type(saved.get("exp")) is not int
            or saved["exp"] <= jwt_now().timestamp() or not isinstance(saved.get("sid"), str)):
        raise denied
    client = db.scalar(select(ClientApplication).where(ClientApplication.client_id == aud,
                       ClientApplication.is_active.is_(True)).with_for_update(read=True)
                       .execution_options(populate_existing=True))
    if (not client or not {settings.account_api_scope, mfa_writes.WRITE_SCOPE}.issubset(client.scopes)
            or saved.get("client") != direct_binding(client)
            or not token_session_active(locked_session(db, owner.id, saved["sid"]), owner.id)
            or not access_version_matches(db, owner.id, aud, saved.get("version"))):
        raise denied
    proof = db.get(OneTimeToken, saved.get("proof"), with_for_update=True, populate_existing=True)
    if (not proof or proof.purpose != mfa_writes.PROOF_PURPOSE or proof.user_id != owner.id
            or proof.destination != saved.get("binding") or not is_one_time_token_active(proof)
            or proof.extra.get("method") not in {"password", "totp"}
            or proof.extra.get("fingerprint") != ui_step_up.account_fingerprint(db, owner)):
        raise denied
