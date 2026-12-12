"""Bind a provider round trip to its local policy, region and initiating browser."""

import json
from datetime import timedelta
from urllib.parse import parse_qsl, urlencode, urlsplit

from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.esia import is_esia_provider
from app.models import IdentityProvider, OneTimeToken, SystemSetting
from app.saml import saml_sp_acs_url, saml_sp_entity_id
from app.services.credential_digests import token_digest, token_digests
from app.security import constant_time_equal, hash_token, pkce_challenge_from_verifier, random_token, utcnow
from app.services.ciphertexts import credential_marker
from app.services.db_locks import sqlite_write_lock
from app.services.federation_common import PROVIDER_ADAPTERS, JsonMapping, list_value, uses_oidc
from app.services.one_time_tokens import is_one_time_token_active
from app.services.registration import auth_method_enabled
from app.services.ui_auth_context import browser_binding
from app.services.ui_navigation import safe_next

BAD_STATE = "Недействительный или истёкший state"
CHANGED = "Параметры провайдера изменились после выдачи state"
FIXED = {"state", "nonce", "scope", "response_type", "client_id", "redirect_uri", "code_challenge",
         "code_challenge_method", "request", "request_uri", "response_mode"}


def _fingerprint(value: object) -> str:
    return hash_token(json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")))


def provider_fingerprint(provider: IdentityProvider) -> str:
    return _fingerprint([get_settings().account_region, provider.id, provider.provider_type,
                         provider.enabled, provider.published, provider.environment, provider.schema_version,
                         provider.config, provider.secret_ref, credential_marker(provider.secret_ciphertext, "identity-provider")])


def adapter_enabled(db: Session, provider: IdentityProvider) -> bool:
    adapter = PROVIDER_ADAPTERS.get(provider.provider_type)
    return bool(adapter and auth_method_enabled(db, adapter))


def start_redirect(db: Session, request: Request, provider: IdentityProvider, metadata: JsonMapping, *,
                   purpose: str, redirect_uri: str, next_path: str | None, user_id: str | None = None,
                   link_proof: JsonMapping | None = None) -> RedirectResponse:
    endpoint, client = metadata.get("authorization_endpoint"), metadata.get("client_id")
    if not isinstance(endpoint, str) or not isinstance(client, str) or not client:
        raise HTTPException(400, "У провайдера не задан authorization_endpoint или client_id")
    scopes = list_value(metadata.get("scopes"), default=["openid", "email", "profile"])
    state = random_token(32)
    params = {"response_type": "code", "client_id": client, "redirect_uri": redirect_uri,
              "scope": str(metadata.get("scope_separator") or " ").join(scopes), "state": state}
    extra = {"provider_id": provider.id, "provider_fingerprint": provider_fingerprint(provider),
             "metadata_fingerprint": _fingerprint(metadata), "browser": browser_binding(request),
             "next": safe_next(next_path), "redirect_uri": redirect_uri,
             "issuer": str(metadata.get("issuer") or ""), "client_id": client,
             "authorization_endpoint": endpoint, "token_endpoint": str(metadata.get("token_endpoint") or "")}
    if uses_oidc(provider.provider_type, metadata) or metadata.get("send_nonce"):
        extra["nonce"] = params["nonce"] = random_token(24)
    if metadata.get("pkce", True):
        verifier = random_token(64)
        extra["code_verifier"] = verifier
        params.update(code_challenge=pkce_challenge_from_verifier(verifier), code_challenge_method="S256")
    for key in ("acr_values", "prompt"):
        if metadata.get(key):
            params[key] = str(metadata[key])
    additions = metadata.get("authorization_params") or {}
    existing = {key for key, _ in parse_qsl(urlsplit(endpoint).query, keep_blank_values=True)}
    if (not isinstance(additions, dict) or FIXED.intersection(additions) or FIXED.intersection(existing)
            or existing.intersection(params) or existing.intersection(additions)):
        raise HTTPException(400, "Параметры провайдера конфликтуют с параметрами запроса входа")
    params.update({key: str(value) for key, value in additions.items()})
    db.add(OneTimeToken(purpose=purpose, destination=provider.id, user_id=user_id, token_hash=token_digest(state),
                        expires_at=utcnow() + timedelta(seconds=min(600, max(1, int(metadata.get("state_ttl_seconds") or 600)))),
                        extra={**extra, "link_proof": link_proof, "protocol": metadata.get("protocol"),
                               "environment": metadata.get("environment")}))
    db.commit()
    sep = "&" if "?" in endpoint else "?"
    return RedirectResponse(f"{endpoint}{sep}{urlencode(params)}", status_code=303)


def active_provider(db: Session, provider_id: str) -> IdentityProvider | None:
    row = db.scalar(select(IdentityProvider).where(IdentityProvider.id == provider_id).with_for_update(read=True)
                    .execution_options(populate_existing=True))
    db.get(SystemSetting, "enabled_auth_methods", with_for_update={"read": True}, populate_existing=True)
    return row if row and row.enabled and row.published and adapter_enabled(db, row) else None


def check_provider(db: Session, provider: IdentityProvider, expected: object) -> None:
    row = active_provider(db, provider.id)
    if not row or expected != provider_fingerprint(row):
        raise HTTPException(400, CHANGED)


def claim_state(db: Session, request: Request, provider: IdentityProvider, purpose: str, value: str) -> OneTimeToken:
    if not sqlite_write_lock(db):
        raise HTTPException(400, BAD_STATE)
    challenge = db.scalar(select(OneTimeToken).where(OneTimeToken.purpose == purpose,
                          OneTimeToken.destination == provider.id, OneTimeToken.token_hash.in_(token_digests(value)))
                          .with_for_update().execution_options(populate_existing=True))
    if (not challenge or not is_one_time_token_active(challenge) or challenge.extra.get("provider_id") != provider.id
            or challenge.extra.get("browser") != browser_binding(request)):
        raise HTTPException(400, BAD_STATE)
    check_provider(db, provider, challenge.extra.get("provider_fingerprint"))
    challenge.consumed_at = utcnow()
    db.commit()
    return challenge


def check_metadata(challenge: OneTimeToken, metadata: JsonMapping, redirect_uri: str) -> None:
    if (challenge.extra.get("metadata_fingerprint") != _fingerprint(metadata)
            or redirect_uri != challenge.extra.get("redirect_uri")):
        raise HTTPException(400, CHANGED)



def saml_binding(provider: IdentityProvider, config: JsonMapping) -> dict[str, str]:
    binding = {
        "provider_id": provider.id,
        "provider_fingerprint": provider_fingerprint(provider),
        "idp_entity_id": str(config.get("idp_entity_id") or ""),
        "sp_entity_id": saml_sp_entity_id(provider, config),
        "sp_acs_url": saml_sp_acs_url(provider, config),
    }
    if is_esia_provider(provider):
        binding.update(protocol="esia_saml", environment=config["environment"])
    return binding


def saml_challenge(db: Session, request: Request, provider: IdentityProvider, config: JsonMapping, *,
                   purpose: str, relay_state: str | None) -> OneTimeToken:
    if not relay_state or not sqlite_write_lock(db):
        raise HTTPException(400, BAD_STATE)
    row = db.execute(select(OneTimeToken).where(
        OneTimeToken.purpose == purpose,
        OneTimeToken.destination == provider.id,
        OneTimeToken.token_hash.in_(token_digests(relay_state)),
    ).with_for_update().execution_options(populate_existing=True)).scalar_one_or_none()
    if not row or not is_one_time_token_active(row):
        raise HTTPException(400, BAD_STATE)
    expected = saml_binding(provider, config)
    if any(row.extra.get(key) != value for key, value in expected.items()):
        raise HTTPException(400, CHANGED)
    request_id = row.extra.get("request_id")
    if not isinstance(request_id, str) or not request_id.strip():
        raise HTTPException(400, BAD_STATE)
    require_saml_browser(request, row)
    return row


def _saml_cookie(state_hash: str) -> str:
    return "__Host-istrust-saml-" + state_hash.rsplit(".", 1)[-1][:24]


def saml_redirect(request: Request, url: str, state_hash: str, ttl: int) -> RedirectResponse:
    # The main SameSite=Lax cookie may be absent on the IdP's cross-site POST.
    response = RedirectResponse(url, status_code=303)
    response.set_cookie(_saml_cookie(state_hash), hash_token("saml-post:" + browser_binding(request) + state_hash),
                        max_age=ttl, httponly=True, secure=True, samesite="none", path="/")
    return response


def require_saml_browser(request: Request, row: OneTimeToken) -> None:
    origin = row.extra.get("browser")
    if isinstance(origin, str) and origin:
        if request.session.get("auth_browser") and constant_time_equal(origin, browser_binding(request)):
            return
        proof = request.cookies.get(_saml_cookie(row.token_hash))
        if proof and constant_time_equal(proof, hash_token("saml-post:" + origin + row.token_hash)):
            return
    raise HTTPException(400, BAD_STATE)


def clear_saml_cookie(response: RedirectResponse, row: OneTimeToken | None) -> RedirectResponse:
    if row:
        response.delete_cookie(_saml_cookie(row.token_hash), path="/", httponly=True, secure=True, samesite="none")
    return response
