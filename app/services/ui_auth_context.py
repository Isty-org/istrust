"""Browser-bound server-side continuation for independent hosted login tabs."""
from __future__ import annotations




from urllib.parse import urlencode

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.localization import current_locale
from app.models import OneTimeToken, UserSession
from app.services.credential_digests import token_digests
from app.security import hash_token, random_token, utcnow
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active
from app.services.ui_navigation import safe_next
from app.services.oauth_authorization import authorization_from_next, requires_new_login, validate_authorization

BROWSER_KEY = "auth_browser"
PURPOSE = "ui_auth_context"
EXPIRED = "Попытка входа завершена. Начните вход заново."


def browser_binding(request: Request) -> str:
    if not request.session.get(BROWSER_KEY):
        request.session[BROWSER_KEY] = random_token(32)
    return hash_token(request.session[BROWSER_KEY])


def create_auth_context(
    db: Session, request: Request, *, oauth: dict | None = None, next_path: str | None = None,
) -> str:

    next_path = safe_next(next_path)
    oauth = oauth or authorization_from_next(db, next_path)
    if oauth:
        validate_authorization(db, oauth)
    return create_one_time_token(
        db=db, purpose=PURPOSE, destination=browser_binding(request), ttl_seconds=900,
        extra={"oauth": oauth, "next": safe_next(next_path), "locale": current_locale(request)},
    )



def confirmed_continuation(db: Session, request: Request, root: UserSession, next_path: str) -> str:
    """Only a completed hosted login can bind a forced request to the new browser nonce."""
    if not next_path.startswith("/oauth/authorize?"):
        return next_path
    oauth = authorization_from_next(db, next_path, login_policy_only=True)
    if not oauth or not requires_new_login(oauth):
        return next_path
    value = create_one_time_token(
        db=db, purpose=PURPOSE, destination=browser_binding(request), user_id=root.user_id, ttl_seconds=300,
        extra={"oauth": oauth, "login_nonce": root.ui_nonce_hash, "locale": current_locale(request)},
    )
    return "/oauth/authorize?" + urlencode({"context": value})


def consume_login_confirmation(db: Session, request: Request, value: str, root: UserSession, oauth: dict) -> None:
    """Lock only after resolving the browser identity, which can commit an idle-time update."""
    row = load_auth_context(db, request, value, lock=True)
    if (row.user_id != root.user_id or not root.ui_nonce_hash
            or row.extra.get("login_nonce") != root.ui_nonce_hash or row.extra.get("oauth") != oauth):
        raise HTTPException(400, EXPIRED)
    row.consumed_at = utcnow()


def load_auth_context(db: Session, request: Request, value: str, *, lock: bool = False) -> OneTimeToken:
    query = select(OneTimeToken).where(
        OneTimeToken.purpose == PURPOSE, OneTimeToken.token_hash.in_(token_digests(value)),
    )
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    row = db.scalar(query)
    if not row or not is_one_time_token_active(row) or row.destination != browser_binding(request):
        raise HTTPException(400, EXPIRED)
    if row.extra.get("oauth"):
        validate_authorization(db, row.extra["oauth"])
    return row


def continuation(context: OneTimeToken) -> str:
    oauth = context.extra.get("oauth")
    if oauth:
        return "/oauth/authorize?" + urlencode({k: v for k, v in oauth.items() if v is not None})
    return safe_next(context.extra.get("next"))
