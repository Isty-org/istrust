"""Server-authoritative, browser-bound proof for hosted account actions."""
from __future__ import annotations



import json
import re
from urllib.parse import parse_qsl, urlencode, unquote, urlsplit

from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import MfaFactor, OneTimeToken, User
from app.services.credential_digests import token_digests
from app.security import hash_token, random_token, utcnow
from app.services.ciphertexts import credential_marker
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active
from app.services.registration import auth_method_enabled
from app.services.ui_auth_context import browser_binding
from app.services.ui_navigation import no_store
from app.settings_store import get_setting

GRANT_PURPOSE = "ui_stepup_grant"
SESSION_KEY = "ui_session_id"
GRANT_KEY = "ui_stepup"
WINDOW_SECONDS = 600
INVALID_PROOF = "Подтверждение не принято. Попробуйте снова."


def safe_return(value: str | None) -> str:

    """Closed list of GET destinations; never replay an arbitrary protected POST."""
    decoded = unquote(value or "")
    if any(ord(char) < 32 for char in decoded) or "\\" in decoded:
        return "/ui/security"
    try:
        parts = urlsplit(decoded)
    except ValueError:
        return "/ui/security"
    allowed = {"/ui", "/ui/", "/ui/profile", "/ui/security", "/ui/security/password",
               "/ui/security/totp", "/ui/security/passkeys", "/ui/security/backup-codes",
               "/ui/linked-identities", "/ui/sessions", "/ui/profile/data", "/ui/profile/delete"}
    if (parts.scheme or parts.netloc or parts.fragment
        or (parts.path not in allowed and not re.fullmatch(r"/ui/services/[A-Za-z0-9-]{1,64}/access", parts.path))):
        return "/ui/security"
    edit = dict(parse_qsl(parts.query)).get("edit")
    query = f"?edit={edit}" if parts.path == "/ui/profile" and edit in {"name", "email", "phone", "username"} else ""
    return parts.path + query


def confirmation_url(next_path: str | None, *, intent_factor: str = "") -> str:
    values = {"next": safe_return(next_path)}
    if intent_factor:
        values["intent_factor"] = intent_factor
    return "/ui/confirm?" + urlencode(values)


def action_return(request: Request) -> str:
    path = request.url.path
    if path == "/ui/profile/name":
        return "/ui/profile?edit=name"
    if path == "/ui/profile/export":
        return "/ui/profile/data"
    if path.startswith("/ui/services/"):
        return safe_return(path.rsplit("/", 1)[0] + "/access")
    for section in ("totp", "passkeys", "backup-codes", "password"):
        if path.startswith("/ui/security/" + section):
            return "/ui/security/" + section
    if path.startswith("/ui/linked-identities"):
        return "/ui/linked-identities"
    if path.startswith("/ui/sessions/"):
        return "/ui/sessions"
    return safe_return(path)


def enforce_confirmation(db: Session, request: Request, user: User, *, bootstrap: bool = False,
                         json_response: bool = False) -> None:

    from app.services.device_sessions import browser_session, lock_owner
    if (not (owner := lock_owner(db, user.id)) or not owner.is_active
            or not browser_session(db, request, owner, lock=True)):
        raise HTTPException(401, "Требуется вход")
    intent_factor = str(request.path_params.get("factor_id", "")) if request.url.path.startswith("/ui/security/passkeys/") and request.url.path.endswith("/revoke") else ""
    response = require_confirmation(db, request, user, action_return(request), bootstrap=bootstrap, intent_factor=intent_factor)
    if response:
        location = response.headers["location"]
        raise HTTPException(409 if json_response else 303,
                            detail={"redirect": location} if json_response else "Требуется повторное подтверждение",
                            headers={"Location": location, "Cache-Control": "no-store"})


def session_binding(request: Request, user: User, *, create: bool = False) -> str | None:
    if request.session.get("user_id") != user.id:
        return None
    value = request.session.get(SESSION_KEY)
    if not isinstance(value, str) or len(value) < 32:
        if not create:
            return None
        value = random_token(32)
        request.session[SESSION_KEY] = value
    return hash_token(browser_binding(request) + ":" + value)


def account_fingerprint(db: Session, user: User) -> str:
    """Ignore mutable use counters; changes of actual credentials revoke the proof."""
    factors = db.scalars(select(MfaFactor).where(MfaFactor.user_id == user.id, MfaFactor.confirmed.is_(True))
                         .order_by(MfaFactor.id)).all()
    state = {"password": user.password_hash, "email": user.normalized_email,
             "email_verified": user.email_verified, "phone": user.phone, "phone_verified": user.phone_verified,
             "active": user.is_active, "mfa_required": user.mfa_required,
             "enabled": sorted(get_setting(db, "enabled_auth_methods", [])),
             "factors": [(f.id, f.factor_type, credential_marker(f.secret_ciphertext, "totp"), f.public_id,
                          (f.credential or {}).get("public_key")) for f in factors]}
    return hash_token(json.dumps(state, ensure_ascii=True, sort_keys=True))


def revoke_grant(db: Session, request: Request) -> None:
    value = request.session.pop(GRANT_KEY, None)
    user_id = request.session.get("user_id")
    query = update(OneTimeToken).where(OneTimeToken.purpose == GRANT_PURPOSE)
    if isinstance(user_id, str):
        query = query.where(OneTimeToken.user_id == user_id)
    elif not isinstance(value, str):
        return
    nonce, browser = request.session.get(SESSION_KEY), request.session.get("auth_browser")
    if isinstance(nonce, str) and isinstance(browser, str):
        query = query.where(OneTimeToken.destination == hash_token(hash_token(browser) + ":" + nonce))
    elif isinstance(value, str):
        query = query.where(OneTimeToken.token_hash.in_(token_digests(value)))
    else:
        return
    db.execute(query.where(OneTimeToken.consumed_at.is_(None)).values(consumed_at=utcnow()),
               execution_options={"synchronize_session": "fetch"})


def has_confirmation(db: Session, request: Request, user: User) -> bool:
    value, binding = request.session.get(GRANT_KEY), session_binding(request, user)
    if not isinstance(value, str) or not binding or not user.is_active:
        return False
    row = db.scalar(select(OneTimeToken).where(OneTimeToken.purpose == GRANT_PURPOSE,
        OneTimeToken.token_hash.in_(token_digests(value))).execution_options(populate_existing=True))
    return bool(row and is_one_time_token_active(row) and row.user_id == user.id and row.destination == binding
                and row.extra.get("fingerprint") == account_fingerprint(db, user))


def grant_confirmation(db: Session, request: Request, user: User, method: str) -> None:
    binding = session_binding(request, user, create=True)
    if not binding or not user.is_active:
        raise HTTPException(403, INVALID_PROOF)
    revoke_grant(db, request)
    request.session[GRANT_KEY] = create_one_time_token(db=db, purpose=GRANT_PURPOSE,
        destination=binding, user_id=user.id, ttl_seconds=WINDOW_SECONDS,
        extra={"fingerprint": account_fingerprint(db, user), "method": method})
    record_audit(db, action="ui.step_up", status="success", request=request, actor_user_id=user.id,
                 metadata={"method": method})
    db.flush()



def available_methods(db: Session, user: User) -> tuple[str, ...]:
    factors = set(db.scalars(select(MfaFactor.factor_type).where(
        MfaFactor.user_id == user.id, MfaFactor.confirmed.is_(True))))
    methods = []
    if "webauthn" in factors and auth_method_enabled(db, "webauthn_passkeys_adapter"):
        methods.append("passkey")
    if user.email_verified and user.normalized_email and auth_method_enabled(db, "email_otp"):
        methods.append("email")
    if user.password_hash and auth_method_enabled(db, "password"):
        methods.append("password")
    if "totp" in factors and auth_method_enabled(db, "totp"):
        methods.append("totp")
    return tuple(methods)


def check_rate(user: User, method: str, *, limit: int = 5, period: int = 300) -> None:
    from app.runtime_limits import limiter
    limiter.check_or_429(f"stepup:{user.id}:{method}", limit=limit, period_seconds=period)


def require_confirmation(db: Session, request: Request, user: User, next_path: str,
                         *, bootstrap: bool = False, intent_factor: str = "") -> RedirectResponse | None:

    if has_confirmation(db, request, user) or (bootstrap and not available_methods(db, user)):
        return None
    return no_store(RedirectResponse(confirmation_url(next_path, intent_factor=intent_factor), status_code=303))


def verify_local_method(db: Session, request: Request, user: User, method: str, value: str) -> bool:
    from app.services.ui_identity import reauth_ok
    if method not in {"password", "totp"} or method not in available_methods(db, user):
        raise HTTPException(403, "Этот способ входа сейчас недоступен")
    check_rate(user, method)
    valid = reauth_ok(db, user, value if method == "password" else None, value if method == "totp" else None)
    if valid:
        grant_confirmation(db, request, user, method)
    else:
        record_audit(db, action="ui.step_up", status="failed", request=request, actor_user_id=user.id,
                     metadata={"method": method})
    return valid
