"""One validation boundary for authorization and hosted-login continuation."""


from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from urllib.parse import parse_qsl, urlencode, urlsplit

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ClientApplication, SystemSetting
from app.operator_runtime import enabled
from app.security import utcnow
from app.services.db_locks import sqlite_write_lock
from app.services.oauth_scopes import SERVICE_SCOPES, parse_scope, valid_scope_tokens, valid_service_scope_tokens

PKCE_REQUIRED = "PKCE S256 is required"
DEFAULT_USER_SCOPES = ("openid", "profile", "email")
SUPPORTED_PROMPTS = ("none", "login", "consent", "select_account")
OPTIONAL_PARAMETERS = {"max_age", "regional_alternate"}
DEFAULTS = {"response_type": "code", "client_id": "", "redirect_uri": "",
            "scope": None, "state": None, "nonce": None,
            "code_challenge": "", "code_challenge_method": "S256",
            "prompt": None, "max_age": None, "account_selection_reason": None, "account_selection_subject_hash": None,
            **({"regional_alternate": None} if enabled("regional") else {})}


def authorization_error_uri(redirect_uri: str, error: str, state: str | None = None,
                            description: str | None = None) -> str:
    """Format an error only after the caller validates the registered redirect URI."""

    params = {"error": error}
    if state:
        params["state"] = state
    if description:
        params["error_description"] = description
    separator = "&" if "?" in redirect_uri else "?"
    return f"{redirect_uri}{separator}{urlencode(params)}"


def account_selection_notice(reason: str | None, subject_hash: str | None) -> dict[str, str | None]:
    """Normalize display hints without turning them into authorization input."""

    return {
        "account_selection_reason": reason if reason in {"account_unavailable", "account_not_registered"} else None,
        "account_selection_subject_hash": subject_hash if subject_hash and re.fullmatch(r"[0-9a-f]{64}", subject_hash) else None,
    }


def authorization_error_code(detail: object) -> str | None:
    if not isinstance(detail, str):
        return None
    if detail == PKCE_REQUIRED:
        return "invalid_request"
    if detail == "invalid_scope" or detail.startswith("Запрошены недоступные scope"):
        return "invalid_scope"
    return str(detail) if detail in {
        "invalid_client", "invalid_redirect_uri", "invalid_request", "unsupported_response_type", "unauthorized_client",
    } else None



def require_oauth_method(db: Session, *, service: bool = False, lock: bool = False) -> None:
    """Pin the operator's current choice through issuance, independently of client grants."""
    # Registration also creates hosted contexts, so import its shared policy lazily.
    from app.services.registration import auth_method_enabled

    method = "client_credentials" if service else "oauth2_oidc_provider"
    if lock:
        row = db.get(SystemSetting, "enabled_auth_methods", with_for_update={"read": True}, populate_existing=True)
        if row is None:
            raise HTTPException(400, "unauthorized_client")
    if not auth_method_enabled(db, method):
        raise HTTPException(400, "unauthorized_client")


def validate_interaction(prompt: object, max_age: object = None) -> None:
    """Accept only prompts whose interaction the hosted flow can actually provide."""
    if prompt is not None and prompt not in SUPPORTED_PROMPTS:
        raise HTTPException(400, "invalid_request")
    if max_age is not None and (not isinstance(max_age, str)
            or not re.fullmatch(r"[0-9]{1,10}", max_age) or int(max_age) > 2_147_483_647):
        raise HTTPException(400, "invalid_request")



def has_login_policy(values: dict) -> bool:
    return values.get("prompt") == "login" or values.get("max_age") is not None


def requires_new_login(values: dict) -> bool:
    """Zero age always requires an interaction, including within the same second."""
    age = values.get("max_age")
    return values.get("prompt") == "login" or (age is not None and int(age) == 0)


def login_is_current(values: dict, authenticated_at: datetime | None, *, confirmed: bool) -> bool:
    """Use the last identity proof, independently of browser activity or token rotation."""
    age = values.get("max_age")
    if not has_login_policy(values):
        return True
    if authenticated_at is None or (requires_new_login(values) and not confirmed):
        return False
    if age is None or int(age) == 0:
        return True
    # PostgreSQL returns aware timestamps. SQLite stores the same UTC instant without a zone.
    proof = authenticated_at if authenticated_at.tzinfo else authenticated_at.replace(tzinfo=timezone.utc)
    elapsed = utcnow().replace(tzinfo=timezone.utc) - proof
    return timedelta(0) <= elapsed <= timedelta(seconds=int(age))


def valid_user_scopes(client: ClientApplication, scopes: list[str]) -> bool:
    return (valid_scope_tokens(scopes) and set(scopes) <= set(client.scopes)
            and not SERVICE_SCOPES.intersection(scopes)
            and ("offline_access" not in scopes or "refresh_token" in client.grant_types))


def valid_service_scopes(client: ClientApplication, scopes: list[str]) -> bool:
    return valid_service_scope_tokens(scopes) and set(scopes) <= set(client.scopes)


def scope_matches(value: object, scopes: list[str]) -> bool:
    requested = parse_scope(value)
    return requested is not None and set(requested) == set(scopes)


def bound_scopes(client: ClientApplication, saved: object, repeated: str | None = None) -> list[str]:
    """A challenge, consent or authorization code must carry its own explicit grant."""
    scopes = parse_scope(saved)
    if not scopes or not valid_user_scopes(client, scopes) or (repeated is not None and not scope_matches(repeated, scopes)):
        raise HTTPException(400, "invalid_scope")
    return scopes


def requested_scopes(client: ClientApplication, scope: str | None, *, allow_service_scopes: bool = False) -> list[str]:

    if allow_service_scopes:
        scopes = parse_scope(scope)
        if not scopes or not valid_service_scopes(client, scopes):
            raise HTTPException(400, "invalid_scope")
        return scopes
    if scope is None:
        scope = " ".join(token for token in DEFAULT_USER_SCOPES if token in client.scopes)
    return bound_scopes(client, scope)


def active_client(db: Session, client_id: str, *, lock: bool = False) -> ClientApplication:
    query = select(ClientApplication).where(
        ClientApplication.client_id == client_id, ClientApplication.is_active.is_(True))
    if lock:
        if not sqlite_write_lock(db):
            raise HTTPException(409, "temporarily_unavailable")
        query = query.with_for_update(read=True)
    client = db.scalar(query.execution_options(populate_existing=True))
    if not client:
        raise HTTPException(400, "invalid_client")
    return client


def validate_redirect(client: ClientApplication, redirect_uri: str) -> None:
    if redirect_uri not in client.redirect_uris:
        raise HTTPException(400, "invalid_redirect_uri")


def validate_authorization(db: Session, values: dict, *, lock: bool = False, initial: bool = False) -> ClientApplication:
    if values.get("response_type", "code") != "code":
        raise HTTPException(400, "unsupported_response_type")
    client = active_client(db, values.get("client_id", ""), lock=lock)
    validate_redirect(client, values.get("redirect_uri", ""))
    validate_interaction(values.get("prompt"), values.get("max_age"))
    require_oauth_method(db, lock=lock)
    if "authorization_code" not in client.grant_types:
        raise HTTPException(400, "unauthorized_client")
    if not values.get("code_challenge") or values.get("code_challenge_method", "S256") != "S256":
        raise HTTPException(400, PKCE_REQUIRED)
    if initial:
        # Freeze the exact grant before any redirect, even when the client omitted scope.
        values["scope"] = " ".join(requested_scopes(client, values.get("scope")))
    else:
        bound_scopes(client, values.get("scope"))
    return client


def authorization_values(values: dict) -> dict:
    """Preserve the exact request shape used by existing in-flight account choices."""
    return {key: value for key, value in values.items() if value is not None or key not in OPTIONAL_PARAMETERS}


def authorization_from_next(db: Session, next_path: str, *, login_policy_only: bool = False) -> dict | None:
    parsed = urlsplit(next_path)
    if parsed.path != "/oauth/authorize" or not parsed.query:
        return None
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if login_policy_only and not has_login_policy(dict(pairs)):
        return None
    if sum(key == "scope" for key, _ in pairs) > 1:
        raise HTTPException(400, "invalid_scope")
    if parsed.scheme or parsed.netloc or parsed.fragment or len({key for key, _ in pairs}) != len(pairs):
        raise HTTPException(400, "invalid_request")
    if any(key not in DEFAULTS for key, _ in pairs):
        raise HTTPException(400, "invalid_request")
    values = authorization_values({**DEFAULTS, **dict(pairs)})
    values.update(account_selection_notice(values.get("account_selection_reason"), values.get("account_selection_subject_hash")))
    validate_authorization(db, values, initial=True)
    return values
