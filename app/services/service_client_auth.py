


"""Authentication and scope checks for OAuth client-credentials callers."""

from __future__ import annotations


from collections.abc import Iterable
from dataclasses import dataclass

import jwt
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models import ClientApplication
from app.security import decode_token
from app.services.oauth_access import current_access


@dataclass(frozen=True)
class ServiceClientPrincipal:
    """Verified client-credentials identity plus scopes carried by its token."""

    client: ClientApplication
    token_scopes: frozenset[str]


def authenticate_service_client(db: Session, token: str) -> ServiceClientPrincipal:
    """Verify a service JWT and reload its active confidential client from storage."""
    try:
        claims = decode_token(token)
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Недействительный токен") from exc
    if claims["sub"] != f"client:{claims['aud']}":
        raise HTTPException(status_code=401, detail="Недействительный токен")
    grant = current_access(db, claims)
    if grant is None or grant.user is not None:
        raise HTTPException(status_code=403, detail="Недостаточно прав")
    return ServiceClientPrincipal(client=grant.client, token_scopes=frozenset(grant.scopes))


def require_client_scopes(principal: ServiceClientPrincipal, required_scopes: Iterable[str]) -> None:
    """Require scopes in both the bearer token and the client's current settings."""
    required = set(required_scopes)
    current = set(principal.client.scopes)
    if not required.issubset(principal.token_scopes) or not required.issubset(current):
        raise HTTPException(status_code=403, detail="Недостаточно прав")
