
from __future__ import annotations






from datetime import timedelta
from typing import Annotated
from urllib.parse import urlencode

import jwt
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.ui_presentation import public_interface_context
from app.config import get_settings
from app.csrf import csrf_token, verify_csrf
from app.db import get_db
from app.localization import configure_templates
from app.models import AuthCode, ClientApplication, OneTimeToken, RefreshToken, User
from app.operator_runtime import component, enabled
from app.routers.auth import _issue_token_pair, _requested_scopes
from app.services.credential_digests import token_digest, token_digests
from app.security import (
    create_client_access_token,
    decode_token,
    is_expired,
    is_unexpired,
    random_token,
    utcnow,
    verify_pkce,
    key_store,
)
from app.token_policy import token_lifetime_policy
from app.services.ui_auth_context import create_auth_context, load_auth_context, consume_login_confirmation
from app.services.oauth_authorization import account_selection_notice, active_client, validate_redirect, validate_authorization, DEFAULTS, PKCE_REQUIRED
from app.services.oauth_authorization import bound_scopes, parse_scope, scope_matches, SUPPORTED_PROMPTS
from app.services.oauth_authorization import (
    authorization_values, has_login_policy, login_is_current, require_oauth_method, validate_interaction,
)
from app.services.db_locks import sqlite_write_lock
from app.services.login_presentation import prepare_login_presentation
from app.services.user_consents import access_version_matches, grant_consent, matching_consent
from app.services.device_sessions import browser_session, locked_session, lock_owner, refresh_session_is_current, touch_browser_session
from app.services.oauth_access import current_access
from app.services.oidc_claims import identity_claims, introspection_claims
from app.services.jwks_response import public_key_response
from app.services.service_signatures import service_signatures
from app.services.signature_profiles import signature_profiles
from app.services.user_signatures import id_algorithms, identity_jwks
from app.services.ui_identity import session_user
from app.services.auth_tokens import RefreshFailure, refresh_channel, refresh_is_live, rotate_refresh_token
from app.services.client_grants import authenticate_client
from app.services import oauth_account_selection as account_selection

router = APIRouter(tags=["oauth2-oidc"])
settings = get_settings()
templates = Jinja2Templates(directory="app/templates", context_processors=[public_interface_context])
configure_templates(templates)


def _oauth_error_redirect(redirect_uri: str, error: str, state: str | None = None, description: str | None = None) -> RedirectResponse:
    from app.services.oauth_authorization import authorization_error_uri
    return RedirectResponse(authorization_error_uri(redirect_uri, error, state, description),
                            status_code=status.HTTP_303_SEE_OTHER)


def _get_active_client(db: Session, client_id: str) -> ClientApplication:
    return active_client(db, client_id)


def _validate_redirect_uri(client: ClientApplication, redirect_uri: str) -> None:
    validate_redirect(client, redirect_uri)


def _session_user(request: Request, db: Session) -> User | None:
    return session_user(request, db)


def _authenticate_service_client(
    db: Session,
    request: Request,
    form_client_id: str | None,
    form_client_secret: str | None,
) -> ClientApplication:
    client = authenticate_client(db, request, form_client_id, form_client_secret).client
    if client.client_type != "confidential":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_client")
    return client


def _store_oauth_request(db: Session, user: User, oauth_request: dict[str, object], login_nonce: str | None) -> str:
    request_id = random_token(24)
    db.add(
        OneTimeToken(
            purpose="oauth_authorize_request",
            destination=login_nonce or user.id,
            token_hash=token_digest(request_id),
            user_id=user.id,
            expires_at=utcnow() + timedelta(seconds=settings.auth_code_ttl_seconds),
            extra=oauth_request,
        )
    )
    return request_id


def _load_oauth_request(db: Session, user: User, request_id: str, *, lock: bool = True) -> OneTimeToken:
    query = select(OneTimeToken).where(
        OneTimeToken.purpose == "oauth_authorize_request",
        OneTimeToken.token_hash.in_(token_digests(request_id)),
        OneTimeToken.user_id == user.id,
    )
    if lock:
        query = query.with_for_update()
    row = db.execute(query.execution_options(populate_existing=True)).scalar_one_or_none()
    if not row or row.consumed_at is not None or is_expired(row.expires_at):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid_request")
    return row


@router.get("/.well-known/openid-configuration")
def openid_configuration() -> dict[str, object]:
    base = settings.public_base_url
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "userinfo_endpoint": f"{base}/oauth/userinfo",
        "jwks_uri": f"{base}/.well-known/jwks.json",
        "introspection_endpoint": f"{base}/oauth/introspect",
        "revocation_endpoint": f"{base}/oauth/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": id_algorithms(key_store),
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "prompt_values_supported": list(SUPPORTED_PROMPTS),
        "scopes_supported": ["openid", "profile", "email", "phone", "offline_access"],
        "claims_supported": [
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "email",
            "email_verified",
            "phone_number",
            "phone_number_verified",
            "preferred_username",
            "name",
        ],
    }


@router.get("/.well-known/jwks.json")
def jwks(request: Request) -> Response:
    return public_key_response(request, identity_jwks(key_store))



@router.get("/.well-known/user-access-jwks.json", include_in_schema=False)
def user_access_jwks(request: Request) -> Response:
    if key_store.cfg.jwt_user_mldsa_profile_file is None:
        raise HTTPException(status_code=404)
    keys = signature_profiles(key_store).access.published
    if not keys:
        raise HTTPException(status_code=404)
    return public_key_response(request, {"keys": keys})



@router.get("/.well-known/service-jwks.json", include_in_schema=False)
def service_jwks(request: Request) -> Response:
    profile = service_signatures(key_store)
    if profile is None:
        raise HTTPException(status_code=404)
    return public_key_response(request, {"keys": profile.published})



def _authorization_response(request: Request, db: Session, user: User, oauth_request: dict[str, object],
                            version: int, request_row: OneTimeToken | None = None, *, login_nonce: str | None = None):
    # Keep the checked client stable through the code INSERT and its commit.
    client = validate_authorization(db, oauth_request, lock=True)
    scopes = bound_scopes(client, oauth_request.get("scope"))

    owner = lock_owner(db, user.id)
    if owner and owner.must_change_password:
        raise HTTPException(403, "Сначала смените временный пароль")
    root = browser_session(db, request, owner, lock=True) if owner and owner.is_active else None
    if not root:
        raise HTTPException(401, "Требуется вход")
    if has_login_policy(oauth_request):
        # Consent can be delayed. Bind approval to the same completed login, under the issuance lock.
        bound = request_row.destination if request_row is not None else login_nonce
        if bound != root.ui_nonce_hash or not login_is_current(oauth_request, root.authenticated_at, confirmed=True):
            db.rollback()
            return _oauth_error_redirect(str(oauth_request["redirect_uri"]), "login_required",
                                         str(oauth_request.get("state") or ""))
    touch_browser_session(root, request)
    code = random_token(32)
    redirect_uri = str(oauth_request["redirect_uri"])
    db.add(AuthCode(
        code_hash=token_digest(code, "code"), user_id=user.id, client_id=client.client_id,
        redirect_uri=redirect_uri, code_challenge=str(oauth_request["code_challenge"]),
        code_challenge_method=str(oauth_request.get("code_challenge_method") or "S256"),
        scope=" ".join(scopes), nonce=str(oauth_request.get("nonce") or "") or None,
        expires_at=utcnow() + timedelta(seconds=settings.auth_code_ttl_seconds), access_version=version,
        user_session_id=root.id, ui_nonce_hash=root.ui_nonce_hash, session_epoch=user.session_epoch,
    ))
    if request_row is not None:
        request_row.consumed_at = utcnow()
    record_audit(db, action="oauth.authorize", status="success", request=request, actor_user_id=user.id,
                 metadata={"client_id": client.client_id})
    db.commit()
    params = {"code": code}
    if oauth_request.get("state"):
        params["state"] = str(oauth_request["state"])
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=303, headers={"Cache-Control": "no-store"})


def _resume_authorization(saved: dict, scope: str | None) -> dict:
    if not saved:
        raise HTTPException(400, "invalid_request")
    scopes = parse_scope(saved.get("scope"))
    if not scopes or (scope is not None and not scope_matches(scope, scopes)):
        raise HTTPException(400, "invalid_scope")
    return authorization_values(saved)


@router.get("/oauth/authorize", response_class=HTMLResponse)
def authorize_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    response_type: Annotated[str, Query()] = "code",
    client_id: Annotated[str, Query()] = "",
    redirect_uri: Annotated[str, Query()] = "",
    scope: Annotated[str | None, Query()] = None,
    state: Annotated[str | None, Query()] = None,
    nonce: Annotated[str | None, Query()] = None,
    code_challenge: Annotated[str, Query()] = "",
    code_challenge_method: Annotated[str, Query()] = "S256",
    context: Annotated[str | None, Query()] = None,
    prompt: Annotated[str | None, Query()] = None,
    max_age: Annotated[str | None, Query()] = None,
    account_selection_reason: Annotated[str | None, Query()] = None,
    account_selection_subject_hash: Annotated[str | None, Query()] = None,
    regional_alternate: Annotated[str | None, Query(max_length=3072, include_in_schema=enabled("regional"))] = None,
):
    if len(request.query_params.getlist("scope")) > 1:
        raise HTTPException(400, "invalid_scope")
    if any(len(request.query_params.getlist(key)) > 1 for key in (*DEFAULTS, "context")):
        raise HTTPException(400, "invalid_request")
    validate_interaction(prompt, max_age)
    oauth_request = authorization_values({
        "response_type": response_type,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method,
        "prompt": prompt,
        "max_age": max_age,
        **account_selection_notice(account_selection_reason, account_selection_subject_hash),
    })

    confirmation = None
    if context:
        saved = load_auth_context(db, request, context)
        oauth_request = _resume_authorization(saved.extra.get("oauth") or {}, scope)
        if saved.extra.get("login_nonce"):
            confirmation = context
    elif not client_id and request.session.get("oauth_request"):
        oauth_request = _resume_authorization(request.session.pop("oauth_request"), scope)
    if context or not client_id:
        regional_alternate = oauth_request.get("regional_alternate")
    return _authorize(request, db, oauth_request, regional_alternate, confirmation)


def _authorize(request: Request, db: Session, oauth_request: dict, regional_alternate: str | None,
               confirmation: str | None):
    prompt, state = oauth_request.get("prompt"), oauth_request.get("state")
    redirect_uri = oauth_request.get("redirect_uri", "")
    try:
        client = validate_authorization(db, oauth_request, initial=True)
    except HTTPException as exc:
        if (account_selection.selection_required(oauth_request)
            and request.cookies.get(account_selection.selection_cookie_name(oauth_request))):
            from app.routers.hosted_login import expired_form
            db.rollback()
            response = expired_form(request, exc)
            response.delete_cookie(account_selection.selection_cookie_name(oauth_request), path=account_selection.COOKIE_PATH)
            return response
        if exc.detail == PKCE_REQUIRED:
            return _oauth_error_redirect(redirect_uri, "invalid_request", state, PKCE_REQUIRED)
        raise
    regional = component("regional")
    if regional is not None and prompt != "none" and not confirmation:
        response = regional.authorization_entry(request, db, oauth_request, regional_alternate)
        if response is not None:
            return response
    user = _session_user(request, db)
    if prompt == "none" and (not user or user.must_change_password):
        return _oauth_error_redirect(redirect_uri, "login_required", state)

    selected = False
    if account_selection.selection_required(oauth_request) and not confirmation:
        try:
            if user and request.cookies.get(account_selection.selection_cookie_name(oauth_request)):
                validate_authorization(db, oauth_request, lock=True)
            selected = account_selection.consume_selection(db, request, oauth_request, user)
        except HTTPException as exc:
            from app.routers.hosted_login import expired_form
            db.rollback()
            response = expired_form(request, exc)
            response.delete_cookie(account_selection.selection_cookie_name(oauth_request), path=account_selection.COOKIE_PATH)
            return response
        if not selected:
            value = account_selection.start_selection(db, request, oauth_request, user)
            db.commit()
            return RedirectResponse("/ui/select-account?" + urlencode({"context": value}), 303,
                                    headers={"Cache-Control": "no-store"})

    login_nonce = None
    if user and has_login_policy(oauth_request):
        if confirmation:
            validate_authorization(db, oauth_request, lock=True)
        root = browser_session(db, request, user)
        if root and confirmation:
            consume_login_confirmation(db, request, confirmation, root, oauth_request)
        if root and login_is_current(oauth_request, root.authenticated_at, confirmed=bool(confirmation)):
            login_nonce = root.ui_nonce_hash
        elif prompt == "none":
            return _oauth_error_redirect(redirect_uri, "login_required", state)
        else:
            user = None
    if not user:
        context_id = create_auth_context(db, request, oauth=oauth_request)
        db.commit()
        response = RedirectResponse("/ui/login?" + urlencode({"context": context_id}), 303,
                                    headers={"Cache-Control": "no-store"})
        if selected:
            response.delete_cookie(account_selection.selection_cookie_name(oauth_request), path=account_selection.COOKIE_PATH)
        return response
    if user.must_change_password:
        if selected:
            # No authorization outcome was committed. Clear the short proof and
            # resume with a fresh explicit choice after the existing password gate.
            db.rollback()
        request.session["oauth_request"] = oauth_request
        request.session["first_login_next"] = "/oauth/authorize"
        response = RedirectResponse("/ui/security/password", status_code=status.HTTP_303_SEE_OTHER)
        if selected:
            response.delete_cookie(account_selection.selection_cookie_name(oauth_request), path=account_selection.COOKIE_PATH)
        return response

    requested_scopes = bound_scopes(client, oauth_request["scope"])
    consent = None if prompt == "consent" else matching_consent(db, user, client, requested_scopes)
    if consent is not None:
        response = _authorization_response(request, db, user, oauth_request, consent.access_version, login_nonce=login_nonce)
        if selected:
            response.delete_cookie(account_selection.selection_cookie_name(oauth_request), path=account_selection.COOKIE_PATH)
        return response
    if prompt == "none":
        return _oauth_error_redirect(redirect_uri, "consent_required", state)
    request_id = _store_oauth_request(db, user, oauth_request, login_nonce)
    db.commit()
    request.state.locale_return_url = "/oauth/authorize?" + urlencode(
        {key: value for key, value in oauth_request.items() if value is not None}
    )
    prepare_login_presentation(request, db, client=client, compact=True, show_services=False)
    response = templates.TemplateResponse(
        request,
        "ui/consent.html",
        {
            "request": request,
            "client": client,
            "user": user,
            "oauth_request": oauth_request,
            "requested_scopes": requested_scopes,
            "request_id": request_id,
            "csrf_token": csrf_token(request),
        },
    )
    if selected:
        response.delete_cookie(account_selection.selection_cookie_name(oauth_request), path=account_selection.COOKIE_PATH)
        response.headers["Cache-Control"] = "no-store"
    return response


async def _form_scope(request: Request) -> str | None:
    # Form() maps an empty field to None and collapses repeated keys.
    values = (await request.form()).getlist("scope")
    if "scope" in request.query_params or len(values) > 1:
        raise HTTPException(400, "invalid_scope")
    if not values:
        return None
    scope = values[0]
    if not isinstance(scope, str) or parse_scope(scope) is None:
        raise HTTPException(400, "invalid_scope")
    return scope


@router.post("/oauth/authorize")
async def authorize_post(request: Request, db: Annotated[Session, Depends(get_db)]):
    form = await request.form()
    verify_csrf(request, form)
    user = _session_user(request, db)
    if not user:
        return RedirectResponse("/ui/login?next=/oauth/authorize", status_code=status.HTTP_303_SEE_OTHER)
    if user.must_change_password:
        raise HTTPException(status_code=403, detail="Сначала смените временный пароль")
    # Lock client before owner, then reload the server-held request under lock.
    request_id = str(form.get("request_id") or "")
    snapshot = dict(_load_oauth_request(db, user, request_id, lock=False).extra or {})
    client = validate_authorization(db, snapshot, lock=True)
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(401, "Требуется вход")
    request_row = _load_oauth_request(db, user, request_id)
    oauth_request = dict(request_row.extra or {})
    if oauth_request != snapshot:
        raise HTTPException(400, "invalid_request")
    redirect_uri = str(oauth_request["redirect_uri"])
    state = str(oauth_request.get("state") or "")
    scopes = bound_scopes(client, oauth_request.get("scope"), await _form_scope(request))
    if form.get("decision") != "approve":
        request_row.consumed_at = utcnow()
        db.commit()
        return _oauth_error_redirect(redirect_uri, "access_denied", state)

    consent = grant_consent(db, user, client, scopes, request)
    return _authorization_response(request, db, user, oauth_request, consent.access_version, request_row)


@router.post("/oauth/token", dependencies=[Depends(_form_scope)])
def token_endpoint(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    grant_type: Annotated[str, Form()],
    code: Annotated[str | None, Form()] = None,
    redirect_uri: Annotated[str | None, Form()] = None,
    code_verifier: Annotated[str | None, Form()] = None,
    refresh_token: Annotated[str | None, Form()] = None,
    scope: Annotated[str | None, Form()] = None,
    client_id: Annotated[str | None, Form()] = None,
    client_secret: Annotated[str | None, Form()] = None,
):
    verified = authenticate_client(db, request, client_id, client_secret)
    client = verified.client
    if grant_type in {"authorization_code", "refresh_token", "client_credentials"}:
        if not sqlite_write_lock(db):
            raise HTTPException(409, "temporarily_unavailable")
        require_oauth_method(db, service=grant_type == "client_credentials", lock=True)

    if grant_type == "authorization_code":
        if "authorization_code" not in client.grant_types:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="unauthorized_client")
        if not code or not redirect_uri or not code_verifier:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid_request")

        digests = token_digests(code, "code")
        snapshot = db.scalar(select(AuthCode).where(AuthCode.code_hash.in_(digests)))
        if not snapshot or snapshot.client_id != client.client_id:
            raise HTTPException(400, "invalid_grant")
        user = lock_owner(db, snapshot.user_id)
        if not user or not user.is_active:
            raise HTTPException(400, "invalid_grant")
        root = locked_session(db, user.id, snapshot.user_session_id) if snapshot.user_session_id else None
        auth_code = db.scalar(select(AuthCode).where(AuthCode.code_hash.in_(digests))
            .with_for_update().execution_options(populate_existing=True))
        if (
            not auth_code
            or auth_code.client_id != client.client_id
            or auth_code.redirect_uri != redirect_uri
            or redirect_uri not in client.redirect_uris
            or auth_code.consumed_at is not None
            or is_expired(auth_code.expires_at)
        ):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid_grant")
        if not verify_pkce(code_verifier, auth_code.code_challenge, auth_code.code_challenge_method):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid_grant")
        if auth_code.user_session_id:
            if (not root or root.revoked_at is not None or root.user_id != user.id
                or root.ui_nonce_hash != auth_code.ui_nonce_hash or not root.ui_expires_at
                or not is_unexpired(root.ui_expires_at)):
                raise HTTPException(400, "invalid_grant")
        elif auth_code.session_epoch != user.session_epoch:
            raise HTTPException(400, "invalid_grant")
        if not access_version_matches(db, user.id, client.client_id, auth_code.access_version):
            raise HTTPException(status_code=400, detail="invalid_grant")
        scopes = bound_scopes(client, auth_code.scope, scope)
        auth_code.consumed_at = utcnow()
        token_response = _issue_token_pair(
            db=db,
            user=user,
            client=client,
            request=request,
            scopes=scopes,
            nonce=auth_code.nonce,
            access_version=auth_code.access_version,
            user_session_id=auth_code.user_session_id,
            membership_source="oauth", client_auth_method=verified.method,
        )
        record_audit(db, action="oauth.token.authorization_code", status="success", request=request, actor_user_id=user.id, metadata={"client_id": client.client_id})
        db.commit()
        return token_response.model_dump(exclude_none=True)

    if grant_type == "refresh_token":
        if "refresh_token" not in client.grant_types:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="unauthorized_client")
        if not refresh_token:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid_request")

        outcome = rotate_refresh_token(db=db, refresh_token_value=refresh_token, requested_client_id=client.client_id,
            request=request, issue_pair=_issue_token_pair, resolve_client=lambda _db, _id: client,
            membership_source="oauth", audit_surface="oauth", client_auth_method=verified.method, requested_scope=scope)
        db.commit()
        if outcome.failure is RefreshFailure.SCOPE_MISMATCH:
            raise HTTPException(400, "invalid_scope")
        if outcome.failure or outcome.response is None:
            raise HTTPException(status_code=400, detail="invalid_grant")
        return outcome.response.model_dump(exclude_none=True)

    if grant_type == "client_credentials":
        if client.client_type != "confidential" or "client_credentials" not in client.grant_types:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="unauthorized_client")
        scopes = _requested_scopes(client, scope, allow_service_scopes=True)
        token_policy = token_lifetime_policy(db)
        access_token = create_client_access_token(client=client, scopes=scopes, ttl_minutes=token_policy.access_token_ttl_minutes)
        record_audit(db, action="oauth.token.client_credentials", status="success", request=request, metadata={"client_id": client.client_id})
        db.commit()
        return {
            "token_type": "Bearer",
            "access_token": access_token,
            "expires_in": token_policy.access_token_ttl_seconds,
            "scope": " ".join(scopes),
        }

    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="unsupported_grant_type")


@router.get("/oauth/userinfo")
def userinfo(request: Request, db: Annotated[Session, Depends(get_db)]):
    header = request.headers.get("authorization") or ""
    if not header.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_token")
    token = header.split(" ", 1)[1]
    try:
        payload = decode_token(token)
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_token") from exc
    grant = current_access(db, payload)
    if not grant or not grant.user:
        raise HTTPException(status_code=401, detail="invalid_token")
    if "openid" not in grant.scopes:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="insufficient_scope")
    return {"sub": grant.user.id, **identity_claims(grant.user, grant.scopes)}


@router.post("/oauth/introspect")
def introspect(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    token: Annotated[str, Form()],
    client_id: Annotated[str | None, Form()] = None,
    client_secret: Annotated[str | None, Form()] = None,
):
    client = _authenticate_service_client(db, request, client_id, client_secret)
    try:
        payload = decode_token(token, audience=client.client_id)
        grant = current_access(db, payload, client)
        if not grant:
            return {"active": False}
        return {"active": True, **introspection_claims(payload, grant.scopes, user=grant.user)}
    except jwt.PyJWTError:
        digests = token_digests(token, "refresh")
        row = db.execute(select(RefreshToken).where(RefreshToken.token_hash.in_(digests))).scalar_one_or_none()
        if (row and row.client_id == client.client_id and refresh_is_live(row)
                and refresh_channel(db, row, client) is not None
                and access_version_matches(db, row.user_id, row.client_id, row.access_version)
                and refresh_session_is_current(db, row)):
            return {"active": True, "sub": row.user_id, "client_id": row.client_id, "typ": "refresh"}
        return {"active": False}


@router.post("/oauth/revoke")
def revoke(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    token: Annotated[str, Form()],
    client_id: Annotated[str | None, Form()] = None,
    client_secret: Annotated[str | None, Form()] = None,
) -> JSONResponse:
    client = _authenticate_service_client(db, request, client_id, client_secret)
    row = db.execute(select(RefreshToken).where(RefreshToken.token_hash.in_(token_digests(token, "refresh")))).scalar_one_or_none()
    if row and row.client_id == client.client_id and row.revoked_at is None:
        row.revoked_at = utcnow()
        record_audit(db, action="oauth.revoke", status="success", request=request, actor_user_id=row.user_id)
        db.commit()
    return JSONResponse({}, status_code=status.HTTP_200_OK)
