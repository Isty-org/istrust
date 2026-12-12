"""Scoped server-to-server account provisioning for trusted applications."""
from __future__ import annotations







import re
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.db import get_db
from app.models import ClientApplication, User
from app.security import normalize_email
from app.services.account_locks import lock_account_administration
from app.services.credential_revocation import revoke_account_access
from app.services.password_assignment import temporary_password
from app.services.application_membership import ensure_application_user
from app.services.service_client_auth import authenticate_service_client, require_client_scopes

router = APIRouter(prefix="/api/v1/provisioning", tags=["provisioning"])
bearer = HTTPBearer(auto_error=False)
PROVISION_SCOPE = "users.provision"
USERNAME_RE = re.compile(r"^[a-z][a-z0-9._-]{2,63}$")


class ProvisionUserRequest(BaseModel):
    reference: str = Field(min_length=1, max_length=128)
    username: str | None = None
    email: EmailStr | None = None


class ProvisionUserResponse(BaseModel):
    subject: str
    login: str
    email: str | None
    temporary_password: str | None
    created: bool


def _service_client(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    db: Annotated[Session, Depends(get_db)],
) -> ClientApplication:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Требуется Bearer-токен")
    principal = authenticate_service_client(db, credentials.credentials)
    require_client_scopes(principal, {PROVISION_SCOPE})
    return principal.client


def _response(user: User, password: str | None, *, created: bool) -> ProvisionUserResponse:
    return ProvisionUserResponse(
        subject=user.id,
        login=user.username or user.email or "",
        email=user.email,
        temporary_password=password,
        created=created,
    )


@router.post("/users", response_model=ProvisionUserResponse)
def create_user(
    payload: ProvisionUserRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    client: Annotated[ClientApplication, Depends(_service_client)],
) -> ProvisionUserResponse:
    response.headers["Cache-Control"] = "no-store"
    username = payload.username.strip().lower() if payload.username else None
    email = normalize_email(str(payload.email)) if payload.email else None
    if not username and not email:
        raise HTTPException(status_code=400, detail="Укажите логин или email")
    if username and not USERNAME_RE.fullmatch(username):
        raise HTTPException(status_code=400, detail="Логин: 3–64 символа, латиница, цифры, точка, дефис или подчёркивание")
    reference = payload.reference.strip()
    if not reference:
        raise HTTPException(status_code=400, detail="Укажите reference")
    existing = db.scalar(select(User).where(
        User.provisioned_by_client == client.client_id,
        User.provisioned_reference == reference,
    ))
    if existing:
        if existing.username != username or existing.normalized_email != email:
            raise HTTPException(status_code=409, detail="Данные ранее созданной учётной записи отличаются")
        ensure_application_user(
            db,
            client_application_id=client.id,
            user_id=existing.id,
            source="provisioning",
        )
        db.commit()
        return _response(existing, None, created=False)
    conditions = []
    if username:
        conditions.append(User.username == username)
    if email:
        conditions.append(User.normalized_email == email)
    conflict = db.scalar(select(User).where(or_(*conditions)))
    if conflict:
        raise HTTPException(status_code=409, detail="Логин или email уже занят")
    password, replacement = temporary_password(email=email, username=username)
    user = User(
        username=username,
        email=email,
        normalized_email=email,
        password_hash=replacement,
        email_verified=True,
        phone_verified=True,
        must_change_password=True,
        provisioned_by_client=client.client_id,
        provisioned_reference=reference,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Логин или email уже занят") from exc
    ensure_application_user(
        db,
        client_application_id=client.id,
        user_id=user.id,
        source="provisioning",
    )
    record_audit(db, action="provisioning.user.create", status="success", request=request,
                 actor_user_id=user.id, metadata={"client_id": client.client_id, "reference": reference})
    db.commit()
    return _response(user, password, created=True)


@router.post("/users/{reference}/temporary-password", response_model=ProvisionUserResponse)
def reset_temporary_password(
    reference: str,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    client: Annotated[ClientApplication, Depends(_service_client)],
) -> ProvisionUserResponse:
    response.headers["Cache-Control"] = "no-store"
    # Serialize with changes of role before reading the owner's current authority.
    lock_account_administration(db)
    user = db.scalar(select(User).where(
        User.provisioned_by_client == client.client_id,
        User.provisioned_reference == reference,
    ).with_for_update().execution_options(populate_existing=True))
    if not user or not user.is_active or user.role != "user" or user.is_superuser:
        raise HTTPException(status_code=404, detail="Учётная запись не найдена")
    password, user.password_hash = temporary_password(email=user.normalized_email, username=user.username)
    user.must_change_password = True
    revoke_account_access(db, user.id)
    record_audit(db, action="provisioning.password.reset", status="success", request=request,
                 actor_user_id=user.id, metadata={"client_id": client.client_id, "reference": reference})
    db.commit()
    return _response(user, password, created=False)
