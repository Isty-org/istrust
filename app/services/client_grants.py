"""User-facing grants and authenticated client transport for both token endpoints."""


import base64
import json
from dataclasses import dataclass
from typing import Literal
from urllib.parse import unquote_plus

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import ClientApplication
from app.security import hash_token
from app.services.password_hashing import verify_secret

Channel = Literal["direct", "oauth"]


@dataclass(frozen=True)
class VerifiedClient:
    client: ClientApplication
    method: str


def allows_login(client: ClientApplication, channel: Channel) -> bool:
    if not client.is_active or client.client_type not in {"public", "confidential"}:
        return False
    grants = set(client.grant_types)
    if channel == "oauth":
        return "authorization_code" in grants
    # Only the configured first-party public client has a pre-existing REST contract.
    return "direct_auth" in grants or (
        client.client_type == "public" and client.client_id == get_settings().default_client_id
        and {"authorization_code", "refresh_token"} <= grants
    )


def direct_binding(client: ClientApplication) -> str:
    """Bind a pending REST proof to this client instance and its current permissions."""
    return hash_token(json.dumps([
        client.id, client.client_id, client.client_type, client.client_secret_hash,
        sorted(client.grant_types), sorted(client.scopes), client.grant_epoch,
    ], separators=(",", ":")))


def _basic_credentials(header: str) -> tuple[str, str]:
    scheme, _, encoded = header.partition(" ")
    if scheme.lower() != "basic":
        raise HTTPException(401, "invalid_client")
    try:
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
        identifier, secret = decoded.split(":", 1)
        return unquote_plus(identifier, errors="strict"), unquote_plus(secret, errors="strict")
    except ValueError:
        raise HTTPException(401, "invalid_client") from None


def authenticate_client(
    db: Session, request: Request, client_id: str | None, secret: str | None = None,
    *, channel: Channel = "oauth", refresh: bool = False,
) -> VerifiedClient:
    """Resolve exactly one credential source and pin the checked configuration until commit."""
    header = request.headers.get("authorization")
    if header is not None:
        if secret is not None or (hasattr(request.headers, "getlist")
                                  and len(request.headers.getlist("authorization")) != 1):
            raise HTTPException(401, "invalid_client")
        basic_id, secret = _basic_credentials(header)
        if not basic_id or (client_id is not None and basic_id != client_id):
            raise HTTPException(401, "invalid_client")
        client_id = basic_id
    elif channel == "direct" and not client_id:
        client_id = get_settings().default_client_id
    if not client_id:
        raise HTTPException(401, "invalid_client")
    client = db.scalar(select(ClientApplication).where(
        ClientApplication.client_id == client_id, ClientApplication.is_active.is_(True),
    ).with_for_update(read=True).execution_options(populate_existing=True))
    if not client:
        if channel == "direct" and not refresh:
            raise HTTPException(400, "Неизвестное приложение client_id")
        raise HTTPException(401, "invalid_client")
    if channel == "direct" and not allows_login(client, channel):
        raise HTTPException(401 if refresh else 400, "unauthorized_client")
    if client.client_type == "public":
        if secret is not None:
            raise HTTPException(401, "invalid_client")
        return VerifiedClient(client, "none")
    if (client.client_type != "confidential" or not secret or not client.client_secret_hash
            or (channel == "direct" and header is None)
            or not verify_secret(secret, client.client_secret_hash)):
        raise HTTPException(401, "invalid_client")
    return VerifiedClient(client, "client_secret_basic" if header is not None else "client_secret_post")
