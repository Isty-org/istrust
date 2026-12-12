"""Validated, optional presentation data. OAuth authority stays with registered URIs."""

from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import urlsplit

from fastapi import HTTPException
from app.models import ClientApplication
from app.services.interface_assets import validate_static_logo
from app.static_assets import STATIC_ROOT

_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def normalized_host(raw: str) -> str:
    try:
        host = raw.strip().encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise HTTPException(400, "Укажите домен без протокола, пути и порта") from exc
    if not host or len(host) > 253 or any(not _HOST_LABEL.fullmatch(part) for part in host.split(".")):
        raise HTTPException(400, "Укажите домен без протокола, пути и порта")
    return host


def _logo(raw: str) -> str | None:
    try:
        return validate_static_logo(raw, STATIC_ROOT)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


def validate_display_domain(raw: str, redirect_uris: list[str]) -> str | None:
    domain = normalized_host(raw) if raw.strip() else None
    try:
        hosts = {(urlsplit(uri).hostname or "").encode("idna").decode("ascii").lower() for uri in redirect_uris}
    except (ValueError, UnicodeError) as exc:
        raise HTTPException(400, "Домен должен совпадать с хостом одного из адресов возврата") from exc
    if domain and domain not in hosts:
        raise HTTPException(400, "Домен должен совпадать с хостом одного из адресов возврата")
    return domain


def validate_login_branding(
    *, redirect_uris: list[str], display_domain: str = "", login_description: str = "",
    login_logo_dark: str = "", login_logo_light: str = "", show_on_login: bool = False,
    login_order: str | int = 0,
) -> dict[str, object]:
    domain = validate_display_domain(display_domain, redirect_uris)
    description = login_description.strip()
    if len(description) > 240:
        raise HTTPException(400, "Описание сервиса должно содержать не более 240 символов")
    try:
        order = int(login_order or 0)
        if not -2147483648 <= order <= 2147483647:
            raise ValueError
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, "Порядок показа должен быть целым числом") from exc
    return {"display_domain": domain, "login_description": description or None,
            "login_logo_dark": _logo(login_logo_dark), "login_logo_light": _logo(login_logo_light),
            "show_on_login": show_on_login, "login_order": order}


@dataclass(frozen=True)
class ServiceBrand:
    name: str
    display_domain: str | None
    login_description: str | None
    login_logo_dark: str | None
    login_logo_light: str | None
    operator_affiliated: bool
    id: str



def saved_service_brand(client: ClientApplication) -> ServiceBrand:
    """Project persisted branding only; legacy-invalid resources never load in preview."""
    try:
        domain = validate_display_domain(client.display_domain or "", client.redirect_uris)
    except HTTPException:
        domain = None
    logos: list[str | None] = []
    for value in (client.login_logo_dark, client.login_logo_light):
        try:
            logos.append(_logo(value or ""))
        except HTTPException:
            logos.append(None)
    return ServiceBrand(client.name, domain, client.login_description, logos[0], logos[1],
                        bool(client.is_operator_service), client.id)
