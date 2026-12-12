



"""Validated lifecycle operations for connected OAuth clients."""

from __future__ import annotations


import re
from urllib.parse import urlsplit

from fastapi import HTTPException
from sqlalchemy import delete, update
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session

from app.models import AuthCode, ClientAdminAssignment, ClientApplication, OneTimeToken, RefreshToken
from app.operator_runtime import component
from app.security import utcnow


_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*$")
_GRANTS = frozenset({"authorization_code", "refresh_token", "client_credentials", "direct_auth"})
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})


def _bad(detail: str) -> None:
    raise HTTPException(status_code=400, detail=detail)


def _lines(raw: str, *, field: str, limit: int = 20) -> list[str]:
    values = [item.strip() for item in raw.splitlines() if item.strip()]
    if len(values) > limit or len(set(values)) != len(values) or any(len(item) > 2048 for item in values):
        _bad(f"Поле «{field}»: слишком много значений, повтор или слишком длинный адрес")
    return values


def _web_location(value: str, *, origin: bool) -> bool:
    if any(char.isspace() for char in value) or "\\" in value:
        return False
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return False
    if not parsed.hostname or parsed.username or parsed.password or parsed.fragment or "*" in value:
        return False
    if parsed.scheme not in {"https", "http"} or (parsed.scheme == "http" and parsed.hostname not in _LOOPBACK):
        return False
    if origin and (parsed.path not in {"", "/"} or parsed.query or value.endswith("/")):
        return False
    return port is None or 0 < port <= 65535


def _redirect(value: str) -> bool:
    if _web_location(value, origin=False):
        return True
    if any(char.isspace() for char in value) or "\\" in value:
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return bool(
        _SCHEME_RE.fullmatch(parsed.scheme)
        and parsed.scheme not in {"http", "https", "javascript", "data", "file", "blob"}
        and not parsed.fragment
        and not parsed.username
        and not parsed.password
        and "*" not in value
        and (parsed.netloc or parsed.path)
    )


def _tokens(raw: str, *, field: str, limit: int = 32) -> list[str]:
    values = raw.split()
    if not values or len(values) > limit or len(set(values)) != len(values) or any(not _TOKEN_RE.fullmatch(v) for v in values):
        _bad(f"Поле «{field}»: укажите неповторяющиеся допустимые значения")
    return values


def validate_client_settings(
    *, name: str, client_type: str, redirect_uris: str, allowed_origins: str,
    scopes: str, grant_types: str, require_pkce: bool,
) -> dict[str, object]:
    name = name.strip()
    if not name or len(name) > 160:
        _bad("Название должно содержать от 1 до 160 символов")
    if client_type not in {"public", "confidential"}:
        _bad("Некорректный тип клиента")
    redirects = _lines(redirect_uris, field="Адреса возврата")
    origins = _lines(allowed_origins, field="Разрешённые источники")
    if any(not _redirect(value) for value in redirects):
        _bad("Адрес возврата: используйте HTTPS, HTTP для localhost или безопасный deep link без wildcard")
    if any(not _web_location(value, origin=True) for value in origins):
        _bad("Источник: укажите HTTPS origin без пути или HTTP для localhost")
    selected_scopes = _tokens(scopes, field="Права доступа")
    selected_grants = _tokens(grant_types, field="Способы получения токенов", limit=len(_GRANTS))
    if any(grant not in _GRANTS for grant in selected_grants):
        _bad("Недопустимый способ получения токенов")
    if "authorization_code" in selected_grants and not redirects:
        _bad("Для входа через authorization_code нужен адрес возврата")
    if "client_credentials" in selected_grants and client_type != "confidential":
        _bad("client_credentials доступен только серверному приложению")
    if client_type == "public" and not require_pkce:
        _bad("Публичное приложение обязано использовать PKCE")
    if "users.provision" in selected_scopes and (client_type != "confidential" or "client_credentials" not in selected_grants):
        _bad("users.provision доступен только серверному клиенту с client_credentials")

    mail_scopes = {"mail.send", "mail.bulk", "mail.invite", "subscriptions.write", "campaigns.write"}
    if mail_scopes.intersection(selected_scopes) and (
        client_type != "confidential" or "client_credentials" not in selected_grants
    ):
        _bad("Почтовые scopes доступны только confidential-клиенту с client_credentials")
    if "mail.bulk" in selected_scopes and "mail.send" not in selected_scopes:
        _bad("mail.bulk требует mail.send")
    return {
        "name": name, "redirect_uris": redirects, "allowed_origins": origins,
        "scopes": selected_scopes, "grant_types": selected_grants, "require_pkce": require_pkce,
    }


def revoke_client_grants(db: Session | Connection, client_id: str) -> None:
    # Serialize with issuance. Bump the epoch instead of waiting on direct proofs
    # that a login may already hold while checking this client.
    db.execute(update(ClientApplication).where(ClientApplication.client_id == client_id).values(
        grant_epoch=ClientApplication.grant_epoch + 1,
    ))
    now = utcnow()

    from app.services.mfa_writes import PROOF_PURPOSE
    db.execute(update(OneTimeToken).where(
        OneTimeToken.purpose == PROOF_PURPOSE, OneTimeToken.consumed_at.is_(None),
        OneTimeToken.extra["client_id"].as_string() == client_id,
    ).values(consumed_at=now), execution_options={"synchronize_session": "fetch"})
    db.execute(update(RefreshToken).where(RefreshToken.client_id == client_id, RefreshToken.revoked_at.is_(None)).values(revoked_at=now))
    db.execute(update(AuthCode).where(AuthCode.client_id == client_id, AuthCode.consumed_at.is_(None)).values(consumed_at=now))


def update_client(db: Session, client: ClientApplication, values: dict[str, object]) -> list[str]:
    previous_scopes = set(client.scopes)
    previous_grant_types = set(client.grant_types)
    changed = [field for field, value in values.items() if getattr(client, field) != value]
    if changed:
        # The mapper also covers credential rotation outside this service.
        if not {"client_type", "client_secret_hash"}.intersection(changed):
            revoke_client_grants(db, client.client_id)
        for field in changed:
            setattr(client, field, values[field])
        if data := component("data"):
            data.client_permissions_changed(
                db, client, previous_scopes.difference(client.scopes),
                previous_grant_types.difference(client.grant_types),
            )
    return changed


def set_client_active(db: Session, client: ClientApplication, active: bool) -> None:
    if client.is_active == active:
        _bad("Состояние приложения уже изменилось; обновите страницу")
    if not active:
        revoke_client_grants(db, client.client_id)
        if data := component("data"):
            data.client_disabled(db, client)
    client.is_active = active


def delete_client(db: Session, client: ClientApplication) -> None:
    if client.is_active:
        _bad("Сначала отключите приложение")
    db.execute(delete(AuthCode).where(AuthCode.client_id == client.client_id))
    db.execute(delete(RefreshToken).where(RefreshToken.client_id == client.client_id))
    db.execute(delete(ClientAdminAssignment).where(ClientAdminAssignment.client_application_id == client.id))
    db.delete(client)
