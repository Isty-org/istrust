"""One-time browser-bound account choice before the saved-consent fast path."""

from __future__ import annotations

import hashlib
import hmac
import json
from urllib.parse import parse_qsl, urlencode, urlsplit

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import OneTimeToken, User
from app.services.credential_digests import token_digests
from app.security import utcnow
from app.services.oauth_authorization import account_selection_notice, validate_authorization
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active
from app.services.ui_auth_context import EXPIRED, browser_binding, create_auth_context
from app.services.device_sessions import browser_session, lock_token_owner

PENDING = "ui_account_selection"
SELECTED = "ui_account_selected"
RESULT_TTL_SECONDS = 120
COOKIE_PATH = "/oauth/authorize"


def selection_required(values: dict) -> bool:
    return "select_account" in str(values.get("prompt") or "").split()


def authorization_path(values: dict) -> str:
    return "/oauth/authorize?" + urlencode({k: v for k, v in values.items() if v is not None})


def _selection_request(values: dict) -> dict:
    # Older in-flight requests predate this optional hint; all other fields stay exact.
    optional = {"account_selection_subject_hash", "regional_alternate"}
    return {key: value for key, value in values.items() if key not in optional or value is not None}


def selection_cookie_name(values: dict) -> str:
    digest = hashlib.sha256(json.dumps(_selection_request(values), sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return "istrust.selection-" + digest[:24]


def start_selection(db: Session, request: Request, values: dict, user: User | None) -> str:
    validate_authorization(db, values)
    return create_one_time_token(db=db, purpose=PENDING, destination=browser_binding(request),
                                 user_id=user.id if user else None, ttl_seconds=900,
                                 extra={"oauth": values})


def load_selection(db: Session, request: Request, value: str, *, lock: bool = False) -> OneTimeToken:
    if lock:
        db.flush()
        lock_token_owner(db, PENDING, value)
    query = select(OneTimeToken).where(OneTimeToken.purpose == PENDING,
                                      OneTimeToken.token_hash.in_(token_digests(value)))
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    row = db.scalar(query)
    if not row or not is_one_time_token_active(row) or row.destination != browser_binding(request):
        raise HTTPException(400, EXPIRED)
    validate_authorization(db, row.extra["oauth"])
    return row


def choose_current_account(db: Session, request: Request, value: str, user: User | None) -> tuple[str, dict]:
    row = load_selection(db, request, value, lock=True)
    if user is None or not user.is_active or row.user_id != user.id:
        raise HTTPException(400, EXPIRED)
    row.consumed_at = utcnow()
    token = create_one_time_token(db=db, purpose=SELECTED, destination=browser_binding(request),
        user_id=user.id, ttl_seconds=RESULT_TTL_SECONDS, extra={"oauth": row.extra["oauth"]})
    return token, row.extra["oauth"]


def choose_another_account(db: Session, request: Request, value: str) -> str:
    row = load_selection(db, request, value, lock=True)
    row.consumed_at = utcnow()
    # The common hosted entry owns proof/MFA. Opening it changes no browser identity.
    values = {**row.extra["oauth"], "account_selection_reason": None, "account_selection_subject_hash": None}
    return create_auth_context(db, request, oauth=values)


def service_registration_available(values: dict, user: User | None) -> bool:
    """A per-attempt display fingerprint says nothing about application access."""

    notice = account_selection_notice(values.get("account_selection_reason"), values.get("account_selection_subject_hash"))
    state = values.get("state")
    fingerprint = notice["account_selection_subject_hash"]
    if (notice["account_selection_reason"] != "account_not_registered" or not fingerprint
        or user is None or not user.is_active or not isinstance(state, str) or not state):
        return False
    expected = hashlib.sha256((state + ":" + user.id).encode("utf-8")).hexdigest()
    return hmac.compare_digest(fingerprint, expected)


def choose_service_registration(db: Session, request: Request, value: str, user: User | None) -> dict:
    """Consume only the pending decision; the application requires a fresh proof."""

    row = load_selection(db, request, value, lock=True)
    values = row.extra["oauth"]
    if (user is None or row.user_id != user.id or not service_registration_available(values, user)
        or browser_session(db, request, user, lock=True) is None):
        raise HTTPException(400, EXPIRED)
    service_registration_redirect(values)
    row.consumed_at = utcnow()
    return values


def service_registration_redirect(values: dict) -> str:
    """Retain the registered callback query while refusing ambiguous protocol keys."""

    redirect_uri = values["redirect_uri"]
    reserved = {"code", "error", "error_description", "error_uri", "service_action", "state"}
    if any(key in reserved for key, _ in parse_qsl(urlsplit(redirect_uri).query, keep_blank_values=True)):
        raise HTTPException(400, EXPIRED)
    separator = "&" if "?" in redirect_uri else "?"
    params = {"error": "access_denied", "service_action": "register", "state": values["state"]}
    return redirect_uri + separator + urlencode(params)


def consume_selection(db: Session, request: Request, values: dict, user: User | None) -> bool:
    value = request.cookies.get(selection_cookie_name(values))
    if not value:
        return False
    db.flush()
    lock_token_owner(db, SELECTED, value)
    row = db.scalar(select(OneTimeToken).where(OneTimeToken.purpose == SELECTED,
        OneTimeToken.token_hash.in_(token_digests(value))).with_for_update().execution_options(populate_existing=True))
    if (not row or not is_one_time_token_active(row) or row.destination != browser_binding(request)
        or user is None or not user.is_active or row.user_id != user.id
        or _selection_request(row.extra["oauth"]) != _selection_request(values)):
        raise HTTPException(400, EXPIRED)
    validate_authorization(db, values)
    row.consumed_at = utcnow()
    return True
