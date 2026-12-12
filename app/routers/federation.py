from __future__ import annotations





from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.db import get_db
from app.esia import (
    ensure_esia_runtime,
    esia_oidc_metadata,
    esia_provider_config,
    esia_redirect_uri,
    esia_saml_config,
    esia_status,
    is_esia_provider,
)
from app.external_http import ExternalHttpPolicy
from app.localization import configure_templates
from app.ui_presentation import public_interface_context
from app.models import IdentityProvider, OneTimeToken, SamlAssertionReplay, User
from app.saml import (
    process_saml_response,
    redirect_url_with_relay_state,
    saml_auth,
    saml_claims,
    saml_errors,
    saml_metadata_xml,
    saml_provider_config,
    saml_replay_expires_at,
    validate_saml_response_payload,
)
from app.services.credential_digests import token_digest
from app.security import random_token, utcnow
from app.services.ui_auth_context import browser_binding
from app.settings_store import get_setting
from app.services import federation_identity, federation_link, federation_oidc, federation_state, mfa_writes
from app.services.ui_navigation import safe_next as _safe_next
from app.services.federation_login import check_recovery_cutoff as _check_recovery_cutoff, finish_federated_login

router = APIRouter(prefix="/api/v1/federation", tags=["federation"])
auth_external_router = APIRouter(prefix="/api/v1/auth/external", tags=["external-identities"])
templates = Jinja2Templates(directory="app/templates", context_processors=[public_interface_context])
configure_templates(templates)
settings = get_settings()
# Совместимый фасад для тестов и старых адаптеров; фактический кэш принадлежит OIDC-сервису.
_jwks_cache = federation_oidc._jwks_cache


def _endpoint_hosts(config: dict[str, Any], discovered: dict[str, Any] | None = None) -> set[str]:
    return federation_oidc.endpoint_hosts(config, discovered)


def _http_policy(metadata: dict[str, Any], discovered: dict[str, Any] | None = None) -> ExternalHttpPolicy:
    return federation_oidc.http_policy(metadata, discovered)


def _json_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    form: dict[str, str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return federation_oidc.request_json(
        url,
        method=method,
        headers=headers,
        form=form,
        metadata=metadata,
    )


def _provider_config(provider: IdentityProvider) -> dict[str, Any]:
    return dict(provider.config or {})


def _provider_failure(db: Session, request: Request, provider_id: str, state: str | None,
                      *, purpose: str, title: str, action: str):
    details = {"reason": "upstream_refused"}
    if state:
        provider = db.get(IdentityProvider, provider_id)
        if not provider:
            raise HTTPException(400, federation_state.BAD_STATE)
        federation_state.claim_state(db, request, provider, purpose, state)
        details["provider_id"] = provider.id
    record_audit(db, action=action, status="failed", request=request, metadata=details)
    db.commit()
    return templates.TemplateResponse(request, "ui/message.html", {"title": title,
                                      "message": "Попытка входа завершена. Начните вход заново."}, status_code=400)


def _list_value(value: object, *, default: list[str]) -> list[str]:
    return federation_oidc.list_value(value, default=default)


def _redirect_uri(provider: IdentityProvider, config: dict[str, Any]) -> str:
    return str(
        config.get("redirect_uri")
        or f"{settings.public_base_url}/api/v1/federation/{provider.id}/callback"
    )


def _require_published(provider: IdentityProvider) -> None:
    if not provider.published:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Провайдер не опубликован")


def _load_provider(db: Session, provider_id: str, *, require_published: bool = False) -> IdentityProvider:
    provider = db.get(IdentityProvider, provider_id)
    if not provider or not provider.enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Провайдер не найден или отключён")
    if provider.provider_type not in {"oidc", "oauth2", "custom"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Для этого типа провайдера callback не реализован")
    if require_published:
        _require_published(provider)
    return provider


def _load_saml_provider(db: Session, provider_id: str, *, require_published: bool = False) -> IdentityProvider:
    provider = db.get(IdentityProvider, provider_id)
    if not provider or not provider.enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SAML-провайдер не найден или отключён")
    if provider.provider_type != "saml":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Провайдер не является SAML 2.0")
    if require_published:
        _require_published(provider)
    return provider


def _load_esia_provider(db: Session, provider_id: str, *, require_published: bool = False) -> IdentityProvider:
    provider = db.get(IdentityProvider, provider_id)
    if not provider or not provider.enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="ЕСИА-провайдер не найден или отключён")
    if not is_esia_provider(provider):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Провайдер не является ЕСИА")
    if require_published:
        _require_published(provider)
    return provider


def _discovery(config: dict[str, Any]) -> dict[str, Any]:
    return federation_oidc.discovery(config, request_json_fn=_json_request)


def _metadata(provider: IdentityProvider) -> dict[str, Any]:
    return federation_oidc.provider_metadata(provider, request_json_fn=_json_request)


def _client_secret(provider: IdentityProvider) -> str | None:
    return federation_oidc.client_secret(provider)


def _claim(claims: dict[str, Any], mapping: dict[str, str], name: str, *fallbacks: str) -> Any:
    return federation_identity.claim(claims, mapping, name, *fallbacks)


def _allowed_algorithms(metadata: dict[str, Any]) -> list[str]:
    return federation_oidc.allowed_algorithms(metadata)


def _jwks(metadata: dict[str, Any]) -> dict[str, Any]:
    return federation_oidc.jwks(metadata, request_json_fn=_json_request)


def _signing_key_from_jwks(id_token: str, metadata: dict[str, Any]) -> Any:
    return federation_oidc.signing_key_from_jwks(id_token, metadata, jwks_loader=_jwks)


def _verify_id_token(id_token: str, metadata: dict[str, Any], nonce: str | None) -> dict[str, Any]:
    return federation_oidc.verify_id_token(
        id_token,
        metadata,
        nonce,
        signing_key_loader=_signing_key_from_jwks,
    )


def _fetch_userinfo(access_token: str, metadata: dict[str, Any]) -> dict[str, Any]:
    return federation_oidc.fetch_userinfo(access_token, metadata, request_json_fn=_json_request)


def _exchange_code(provider: IdentityProvider, metadata: dict[str, Any], challenge: OneTimeToken, code: str) -> dict[str, Any]:
    return federation_oidc.exchange_code(
        provider,
        metadata,
        challenge,
        code,
        client_secret_fn=_client_secret,
        request_json_fn=_json_request,
    )


def _claims_from_provider(
    *,
    provider: IdentityProvider,
    metadata: dict[str, Any],
    challenge: OneTimeToken,
    code: str,
) -> dict[str, Any]:
    return federation_oidc.claims_from_provider(
        provider=provider,
        metadata=metadata,
        challenge=challenge,
        code=code,
        exchange_code_fn=_exchange_code,
        verify_id_token_fn=_verify_id_token,
        fetch_userinfo_fn=_fetch_userinfo,
    )


def _external_subject(claims: dict[str, Any], metadata: dict[str, Any]) -> str:
    return federation_identity.external_subject(claims, metadata)


def _minimal_claims(claims: dict[str, Any], metadata: dict[str, Any]) -> dict[str, Any]:
    return federation_identity.minimal_claims(claims, metadata)


def _validate_assurance_level(claims: dict[str, Any], metadata: dict[str, Any]) -> None:
    federation_identity.validate_assurance_level(claims, metadata)


def _record_external_event(
    db: Session,
    *,
    provider_id: str,
    event_type: str,
    status_value: str,
    identity_id: str | None = None,
    user_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    federation_identity.record_external_event(
        db,
        provider_id=provider_id,
        identity_id=identity_id,
        user_id=user_id,
        event_type=event_type,
        status_value=status_value,
        metadata=metadata,
    )


@router.get("/{provider_id}/login")
def federation_login(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    next: Annotated[str | None, Query()] = None,
):
    if "external_oidc_adapter" not in set(get_setting(db, "enabled_auth_methods", [])):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Внешние провайдеры отключены")
    provider = _load_provider(db, provider_id, require_published=True)
    metadata = _metadata(provider)
    return federation_state.start_redirect(db, request, provider, metadata, purpose="federation_login",
                                           redirect_uri=_redirect_uri(provider, metadata), next_path=next)


@router.get("/{provider_id}/callback", response_class=HTMLResponse)
def federation_callback(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    code: Annotated[str | None, Query()] = None,
    state: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
    error_description: Annotated[str | None, Query()] = None,
):
    if error:
        return _provider_failure(db, request, provider_id, state, purpose="federation_login",
                                 title="Внешний вход не выполнен", action="federation.callback")
    if not code or not state:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Провайдер не вернул code/state")
    provider = _load_provider(db, provider_id, require_published=True)
    challenge = federation_state.claim_state(db, request, provider, "federation_login", state)
    metadata = _metadata(provider)
    federation_state.check_metadata(challenge, metadata, _redirect_uri(provider, metadata))
    claims = _claims_from_provider(provider=provider, metadata=metadata, challenge=challenge, code=code)
    return finish_federated_login(request, db, provider, metadata, claims, challenge,
        next_path=_safe_next(challenge.extra.get("next")), action="federation.login",
        audit_details={"provider_type": provider.provider_type})


@router.get("/{provider_id}/saml/login")
def saml_login(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    next: Annotated[str | None, Query()] = None,
):
    provider = _load_saml_provider(db, provider_id, require_published=True)
    return _start_saml(db, request, provider, saml_provider_config(provider), next)


def _start_saml(db: Session, request: Request, provider: IdentityProvider, config: dict[str, Any],
                next_path: str | None) -> RedirectResponse:
    if not federation_state.adapter_enabled(db, provider):
        raise HTTPException(403, "Внешние провайдеры отключены")
    state = random_token(32)
    auth = saml_auth(request, provider, config)
    redirect_url = redirect_url_with_relay_state(auth, state)
    request_id = auth.get_last_request_id()
    if not isinstance(request_id, str) or not request_id.strip():
        raise HTTPException(400, "SAML AuthnRequest не создан")
    ttl = min(600, max(1, int(config.get("state_ttl_seconds") or 600)))
    state_digest = token_digest(state)
    esia = is_esia_provider(provider)
    extra = {
        **federation_state.saml_binding(provider, config),
        "browser": browser_binding(request),
        "request_id": request_id,
        "next": _safe_next(next_path),
    }
    db.add(OneTimeToken(
        purpose="esia_saml_login" if esia else "saml_login",
        destination=provider.id, token_hash=state_digest,
        expires_at=utcnow() + timedelta(seconds=ttl), extra=extra,
    ))
    db.commit()
    return federation_state.saml_redirect(request, redirect_url, state_digest, ttl)


@router.post("/{provider_id}/saml/acs", response_class=HTMLResponse)
async def saml_acs(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    SAMLResponse: Annotated[str, Form()],
    RelayState: Annotated[str | None, Form()] = None,
):
    provider = _load_saml_provider(db, provider_id, require_published=True)
    return _complete_saml(db, request, provider, saml_provider_config(provider), SAMLResponse, RelayState)


def _complete_saml(db: Session, request: Request, provider: IdentityProvider, config: dict[str, Any],
                   response_value: str, relay_state: str | None) -> RedirectResponse:
    if not federation_state.adapter_enabled(db, provider):
        raise HTTPException(403, "Внешние провайдеры отключены")
    esia = is_esia_provider(provider)
    action = "esia.saml_callback" if esia else "saml.acs"
    validate_saml_response_payload(response_value, max_encoded_bytes=int(config.get("max_saml_response_bytes") or 256 * 1024))
    try:
        challenge = federation_state.saml_challenge(
            db, request, provider, config, purpose="esia_saml_login" if esia else "saml_login", relay_state=relay_state,
        )
    except HTTPException:
        record_audit(db, action=action, status="failed", request=request, metadata={"provider_id": provider.id, "reason": "state"})
        db.commit()
        raise
    try:
        auth = saml_auth(request, provider, config, form={"SAMLResponse": response_value, "RelayState": relay_state or ""})
        clock_skew = config.get("allowed_clock_skew_seconds")
        process_saml_response(
            auth, request_id=challenge.extra["request_id"],
            allowed_clock_skew_seconds=60 if clock_skew in (None, "") else int(clock_skew),
        )
    except Exception as exc:
        record_audit(db, action=action, status="failed", request=request, metadata={"provider_id": provider.id, "reason": "processing_error"})
        db.commit()
        raise HTTPException(400, "SAML Response не принят") from exc
    if auth.get_errors() or not auth.is_authenticated():
        details = saml_errors(auth)
        record_audit(db, action=action, status="failed", request=request, metadata={"provider_id": provider.id, **details})
        db.commit()
        raise HTTPException(400, {"message": "SAML Response не прошёл проверку", **details})

    assertion_id = auth.get_last_assertion_id()
    if not assertion_id:
        raise HTTPException(400, "SAML Assertion без ID не принимается")
    db.execute(delete(SamlAssertionReplay).where(SamlAssertionReplay.expires_at <= utcnow()))
    db.add(SamlAssertionReplay(
        provider_id=provider.id, assertion_id=str(assertion_id),
        response_id=auth.get_last_message_id(), expires_at=saml_replay_expires_at(auth, config),
    ))
    challenge.consumed_at = utcnow()
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        record_audit(db, action="esia.saml_replay" if esia else "saml.replay", status="failed", request=request,
                     metadata={"provider_id": provider.id, "assertion_id": assertion_id})
        db.commit()
        raise HTTPException(400, "SAML Assertion уже использовался") from exc

    claims = saml_claims(auth, config)
    audit_details = {"assertion_id": assertion_id}
    if esia:
        _validate_assurance_level(claims, config)
        audit_details.update(protocol="esia_saml", environment=config["environment"])
    response = finish_federated_login(
        request, db, provider, config, claims, challenge, next_path=_safe_next(challenge.extra.get("next")),
        action="esia.login" if esia else "saml.login", audit_details=audit_details,
    )
    return federation_state.clear_saml_cookie(response, challenge)


@router.get("/{provider_id}/saml/metadata")
def saml_metadata(provider_id: str, db: Annotated[Session, Depends(get_db)]):
    provider = _load_saml_provider(db, provider_id)
    xml = saml_metadata_xml(provider, saml_provider_config(provider))
    return Response(content=xml, media_type="application/samlmetadata+xml")


@router.get("/{provider_id}/esia/login")
def esia_login(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    next: Annotated[str | None, Query()] = None,
):
    if "esia_adapter" not in set(get_setting(db, "enabled_auth_methods", [])):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ЕСИА-вход отключён")
    provider = _load_esia_provider(db, provider_id, require_published=True)
    config = esia_provider_config(provider)
    ensure_esia_runtime(provider, config)
    if config["protocol"] == "esia_saml":
        return _start_saml(db, request, provider, esia_saml_config(provider), next)

    metadata = {**_metadata(provider), **esia_oidc_metadata(provider)}
    return federation_state.start_redirect(db, request, provider, metadata, purpose="esia_oidc_login",
                                           redirect_uri=esia_redirect_uri(provider, metadata), next_path=next)


@router.get("/{provider_id}/esia/callback", response_class=HTMLResponse)
def esia_oidc_callback(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    code: Annotated[str | None, Query()] = None,
    state: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
    error_description: Annotated[str | None, Query()] = None,
):
    if error:
        return _provider_failure(db, request, provider_id, state, purpose="esia_oidc_login",
                                 title="Вход через ЕСИА не выполнен", action="esia.callback")
    if not code or not state:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="ЕСИА не вернула code/state")
    provider = _load_esia_provider(db, provider_id, require_published=True)
    config = esia_provider_config(provider)
    ensure_esia_runtime(provider, config)
    if config["protocol"] != "esia_oidc":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="GET callback ЕСИА доступен только для OIDC-профиля")
    challenge = federation_state.claim_state(db, request, provider, "esia_oidc_login", state)
    metadata = {**_metadata(provider), **esia_oidc_metadata(provider)}
    federation_state.check_metadata(challenge, metadata, esia_redirect_uri(provider, metadata))
    claims = _claims_from_provider(provider=provider, metadata=metadata, challenge=challenge, code=code)
    _validate_assurance_level(claims, metadata)
    return finish_federated_login(request, db, provider, metadata, claims, challenge,
        next_path=_safe_next(challenge.extra.get("next")), action="esia.login",
        audit_details={"protocol": "esia_oidc", "environment": config["environment"]})


@router.post("/{provider_id}/esia/callback", response_class=HTMLResponse)
async def esia_saml_callback(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    SAMLResponse: Annotated[str, Form()],
    RelayState: Annotated[str | None, Form()] = None,
):
    provider = _load_esia_provider(db, provider_id, require_published=True)
    config = esia_provider_config(provider)
    ensure_esia_runtime(provider, config)
    if config["protocol"] != "esia_saml":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="POST callback ЕСИА доступен только для SAML-профиля")
    return _complete_saml(db, request, provider, esia_saml_config(provider), SAMLResponse, RelayState)


@router.get("/{provider_id}/esia/status")
def esia_provider_status(provider_id: str, db: Annotated[Session, Depends(get_db)]):
    provider = _load_esia_provider(db, provider_id)
    return esia_status(provider)


@router.get("/{provider_id}/esia/metadata")
def esia_saml_metadata(provider_id: str, db: Annotated[Session, Depends(get_db)]):
    provider = _load_esia_provider(db, provider_id)
    xml = saml_metadata_xml(provider, esia_saml_config(provider))
    return Response(content=xml, media_type="application/samlmetadata+xml")


@auth_external_router.post("/{provider_id}/link/start")
def external_link_start(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(mfa_writes.api_writer)],
    next: Annotated[str | None, Query()] = None,
):
    return _start_link(provider_id, request, db, user, next, federation_link.api_link_proof(request))


def _link_redirect_uri(provider: IdentityProvider, metadata: dict) -> str:
    return str(metadata.get("link_redirect_uri") or
               f"{settings.public_base_url}/api/v1/auth/external/{provider.id}/link/callback")


def _start_link(provider_id: str, request: Request, db: Session, user: User,
                next_path: str | None, proof: dict) -> RedirectResponse:
    provider = _load_provider(db, provider_id, require_published=True)
    if not federation_state.active_provider(db, provider_id):
        raise HTTPException(403, "Внешние провайдеры отключены")
    metadata = _metadata(provider)
    return federation_state.start_redirect(db, request, provider, metadata, purpose="federation_link",
                                           redirect_uri=_link_redirect_uri(provider, metadata), next_path=next_path,
                                           user_id=user.id, link_proof=proof)


def _link_owner(db: Session, request: Request, challenge: OneTimeToken) -> User:
    if not challenge.user_id:
        raise HTTPException(400, federation_state.BAD_STATE)
    _check_recovery_cutoff(db, challenge.user_id, challenge)
    owner = db.get(User, challenge.user_id)
    if not owner:
        raise HTTPException(403, mfa_writes.DENIED)
    federation_link.require_link_proof(db, request, owner, challenge.extra.get("link_proof") or {})
    return owner


@auth_external_router.get("/{provider_id}/link/callback", response_class=HTMLResponse)
def external_link_callback(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    code: Annotated[str | None, Query()] = None,
    state: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
):
    if error:
        return _provider_failure(db, request, provider_id, state, purpose="federation_link",
                                 title="Внешний вход не выполнен", action="federation.link")
    if not code or not state:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Провайдер не вернул code/state")
    provider = _load_provider(db, provider_id, require_published=True)
    challenge = federation_state.claim_state(db, request, provider, "federation_link", state)
    _link_owner(db, request, challenge)
    db.commit()
    metadata = _metadata(provider)
    federation_state.check_metadata(challenge, metadata, _link_redirect_uri(provider, metadata))
    claims = _claims_from_provider(provider=provider, metadata=metadata, challenge=challenge, code=code)
    owner = _link_owner(db, request, challenge)
    federation_state.check_provider(db, provider, challenge.extra.get("provider_fingerprint"))
    federation_identity.link_external_identity(
        db=db,
        provider=provider,
        metadata=metadata,
        claims=claims,
        user_id=owner.id,
        owner_reauthenticated=True,
    )
    record_audit(db, action="federation.link", status="success", request=request, actor_user_id=challenge.user_id, metadata={"provider_id": provider.id})
    db.commit()
    return RedirectResponse(_safe_next(str(challenge.extra.get("next") or "")), status_code=status.HTTP_303_SEE_OTHER)


@auth_external_router.delete("/{identity_id}", status_code=status.HTTP_204_NO_CONTENT)
def external_identity_delete(
    identity_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(mfa_writes.api_writer)],
):
    identity = federation_identity.removable_identity(db, user.id, identity_id)
    provider_id = identity.provider_id
    db.delete(identity)
    _record_external_event(db, provider_id=provider_id, user_id=user.id, event_type="unlink", status_value="success")
    record_audit(db, action="federation.unlink", status="success", request=request, actor_user_id=user.id, metadata={"provider_id": provider_id})
    db.commit()
    return None
