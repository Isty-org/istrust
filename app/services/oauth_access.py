"""Validate current OAuth access for the issuer's UserInfo and introspection endpoints."""


from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ClientApplication, User
from app.services.device_sessions import access_session_is_current
from app.services.oauth_authorization import valid_service_scopes, valid_user_scopes
from app.services.oauth_scopes import parse_scope
from app.services.user_consents import access_token_is_current


@dataclass(frozen=True)
class CurrentAccess:
    client: ClientApplication
    user: User | None
    scopes: list[str]


def access_client(db: Session, audience: str) -> ClientApplication | None:
    return db.scalar(select(ClientApplication).where(
        ClientApplication.client_id == audience,
    ).execution_options(populate_existing=True))


def current_access(db: Session, payload: dict, client: ClientApplication | None = None) -> CurrentAccess | None:
    """The JWT signature, issuer and time checks belong to the caller."""
    subject, audience = payload.get("sub"), payload.get("aud")
    scopes = parse_scope(payload.get("scope"))
    if (payload.get("typ") != "access" or not isinstance(subject, str) or not subject
            or not isinstance(audience, str) or not audience or not scopes):
        return None
    if client is None:
        client = access_client(db, audience)
    if not client or not client.is_active or audience != client.client_id:
        return None
    if subject.startswith("client:"):
        if (payload.get("roles") != ["service"] or "sid" in payload or "access_version" in payload
                or client.client_type != "confidential" or "client_credentials" not in client.grant_types
                or subject != f"client:{audience}" or not valid_service_scopes(client, scopes)):
            return None
        return CurrentAccess(client, None, scopes)
    if payload.get("roles") != ["user"] or not valid_user_scopes(client, scopes):
        return None
    user = db.get(User, subject, populate_existing=True)
    if (not user or not user.is_active or not access_token_is_current(db, payload)
            or not access_session_is_current(db, payload)):
        return None
    return CurrentAccess(client, user, scopes)
