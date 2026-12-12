
from __future__ import annotations




from collections.abc import Callable
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.db import get_db
from app.config import get_settings
from app.models import User
from app.security import decode_token
from app.services.admin_sessions import current_admin
from app.services.oauth_access import access_client, current_access

bearer_scheme = HTTPBearer(auto_error=False)
settings = get_settings()


def get_current_user_with_claims(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
    *,
    audience: str | None = None,
    required_scopes: set[str] | None = None,
) -> tuple[User, dict[str, object]]:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Требуется Bearer-токен")
    try:
        payload = decode_token(credentials.credentials, audience=audience)
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Недействительный токен") from exc
    client = access_client(db, payload["aud"])
    if not client or not client.is_active or not (required_scopes or set()).issubset(client.scopes):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Недостаточно прав токена")
    grant = current_access(db, payload, client)
    if grant is None or grant.user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Недействительный токен")
    if not (required_scopes or set()).issubset(grant.scopes):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Недостаточно прав токена")
    return grant.user, payload


def current_user_dependency(
    *,
    audience: str | None = settings.account_api_audience,
    required_scopes: set[str] | None = None,
) -> Callable[
    [HTTPAuthorizationCredentials | None, Session],
    User,
]:
    def dependency(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
        db: Annotated[Session, Depends(get_db)],
    ) -> User:
        user, _payload = get_current_user_with_claims(
            credentials,
            db,
            audience=audience,
            required_scopes=required_scopes,
        )
        return user

    return dependency


def get_account_identity(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> tuple[User, dict[str, object]]:

    return get_current_user_with_claims(
        credentials,
        db,
        audience=settings.account_api_audience,
        required_scopes={settings.account_api_scope},
    )


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    user, _payload = get_account_identity(credentials, db)
    return user


def get_current_admin(request: Request, db: Annotated[Session, Depends(get_db)]) -> User:


    user = current_admin(db, request)
    if not user.is_superuser:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Доступен только суперадминистратору")
    return user


def get_current_application_admin(request: Request, db: Annotated[Session, Depends(get_db)]) -> User:
    """A service admin can open the assigned-client console, never global pages."""


    return current_admin(db, request)
