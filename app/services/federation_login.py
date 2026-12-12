"""Complete an accepted external proof under the hosted account and session policy."""



from __future__ import annotations

import json
from typing import Any

from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import ExternalIdentity, IdentityProvider, OneTimeToken, User
from app.security import constant_time_equal, hash_token, is_expired
from app.services.db_locks import sqlite_write_lock
from app.services.device_sessions import lock_owner
from app.services.federation_identity import resolve_identity
from app.services.federation_state import active_provider, check_provider, provider_fingerprint
from app.services.oauth_authorization import authorization_error_uri, authorization_from_next
from app.services.ui_identity import complete_hosted_login


def check_recovery_cutoff(db: Session, user_id: str, challenge: OneTimeToken | None) -> None:

    owner = lock_owner(db, user_id)
    if not owner or not owner.is_active:
        raise HTTPException(403, "Пользователь заблокирован")
    if challenge and owner.credentials_revoked_at and is_expired(challenge.created_at, now=owner.credentials_revoked_at):
        raise HTTPException(400, "Начните вход заново")


def _first_factor(provider: IdentityProvider, identity: ExternalIdentity) -> str:
    digest = hash_token(json.dumps([
        provider_fingerprint(provider), identity.user_id, identity.provider_subject,
        identity.binding_protocol, identity.binding_issuer, identity.binding_region,
    ], separators=(",", ":")))
    return f"federation:{provider.id}:{identity.id}:{digest}"


def federated_factor_is_current(db: Session, user: User, factor: str) -> bool:
    parts = factor.split(":")
    if len(parts) != 4:
        return False
    _, provider_id, identity_id, _ = parts
    provider = active_provider(db, provider_id)
    if not provider:
        return False
    identity = db.get(ExternalIdentity, identity_id, with_for_update={"read": True}, populate_existing=True)
    return bool(identity and identity.user_id == user.id and identity.provider_id == provider.id
                and constant_time_equal(factor, _first_factor(provider, identity)))


def finish_federated_login(
    request: Request, db: Session, provider: IdentityProvider, metadata: dict, claims: dict,
    challenge: OneTimeToken | None, *, next_path: str, action: str, audit_details: dict[str, Any],
) -> RedirectResponse:
    # Publish the rotated cookie only after the identity, audit and session are durable.
    staged = Request({**request.scope, "session": dict(request.session), "state": dict(request.scope.get("state", {}))})
    try:
        expected = challenge.extra.get("provider_fingerprint") if challenge else provider_fingerprint(provider)
        if not sqlite_write_lock(db):
            raise HTTPException(409, "Попробуйте ещё раз")
        check_provider(db, provider, expected)
        # The upstream adapters do not attest a new interaction for this request.
        oauth = authorization_from_next(db, next_path, login_policy_only=True)
        if oauth:
            db.commit()
            location = authorization_error_uri(oauth["redirect_uri"], "login_required", oauth.get("state"))
            return RedirectResponse(location, 303, headers={"Cache-Control": "no-store"})
        user, identity = resolve_identity(db=db, provider=provider, metadata=metadata, claims=claims)
        check_recovery_cutoff(db, user.id, challenge)
        location = complete_hosted_login(staged, db, user, next_path, first_factor=_first_factor(provider, identity))
        record_audit(db, action="auth.login.mfa_required" if user.mfa_required else action,
                     status="success", request=staged, actor_user_id=user.id,
                     metadata={"provider_id": provider.id, **audit_details})
        response = RedirectResponse(location, status_code=303)
        db.commit()
    except Exception:
        db.rollback()
        raise
    request.session.clear()
    request.session.update(staged.session)
    if hasattr(staged.state, "user_session_id"):
        request.state.user_session_id = staged.state.user_session_id
    return response
