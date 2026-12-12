

"""Administrative WebAuthn transport; policy belongs to its domain services."""
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.csrf import verify_csrf
from app.db import get_db
from app.deps import get_current_application_admin
from app.localization import current_locale, translate_http_detail
from app.models import User
from app.schemas import WebAuthnCredentialUpdateRequest
from app.services.admin_sessions import lock_current_admin
from app.services.admin_passkey_login import admin_login_options, admin_login_verify
from app.services.admin_passkey_management import admin_registration_options, admin_registration_verify, recheck_admin


class AdminPasskeyRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def handle(request: Request):
            try:
                response = await handler(request)
            except (HTTPException, RequestValidationError) as exc:
                if request.headers.get("content-type", "").split(";", 1)[0] != "application/json":
                    raise
                code = exc.status_code if isinstance(exc, HTTPException) else 422
                detail = str(exc.detail) if isinstance(exc, HTTPException) else "Проверьте введённые данные"
                if code == 303:
                    code, detail = 401, "Требуется вход администратора"
                response = JSONResponse({"detail": translate_http_detail(detail, current_locale(request))},
                    status_code=code, headers=exc.headers if isinstance(exc, HTTPException) else None)
            response.headers["Cache-Control"] = "no-store"
            return response

        return handle


router = APIRouter(prefix="/admin", tags=["admin"], route_class=AdminPasskeyRoute)


class LoginOptions(BaseModel):
    identifier: str = Field(min_length=1, max_length=320)


class Assertion(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=128)
    credential: dict


class RegistrationOptions(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    current_password: str | None = Field(default=None, max_length=1024)
    mfa_code: str | None = Field(default=None, max_length=32)


def json_csrf(request: Request) -> None:
    verify_csrf(request, {"csrf_token": request.headers.get("x-csrf-token", "")})


@router.post("/login/passkey/options")
def login_options(payload: LoginOptions, request: Request, db: Annotated[Session, Depends(get_db)]):
    json_csrf(request)
    return admin_login_options(db, request, payload.identifier)


@router.post("/login/passkey/verify")
def login_verify(payload: Assertion, request: Request, db: Annotated[Session, Depends(get_db)]):
    json_csrf(request)
    return admin_login_verify(db, request, payload.challenge_token, payload.credential)


@router.post("/account/passkeys/options")
def registration_options(payload: RegistrationOptions, request: Request, db: Annotated[Session, Depends(get_db)],
                         admin: Annotated[User, Depends(get_current_application_admin)]):
    json_csrf(request)
    return admin_registration_options(db, request, admin, payload.name, payload.current_password, payload.mfa_code)


@router.post("/account/passkeys/verify")
def registration_verify(payload: Assertion, request: Request, db: Annotated[Session, Depends(get_db)],
                        admin: Annotated[User, Depends(get_current_application_admin)]):
    json_csrf(request)
    return admin_registration_verify(db, request, admin, payload.challenge_token, payload.credential)


@router.post("/account/passkeys/{factor_id}/rename")
async def rename(factor_id: str, request: Request, db: Annotated[Session, Depends(get_db)],
                 admin: Annotated[User, Depends(get_current_application_admin)],
                 name: Annotated[str, Form(min_length=1, max_length=120)],
                 current_password: Annotated[str | None, Form()] = None,
                 mfa_code: Annotated[str | None, Form()] = None):
    verify_csrf(request, await request.form())
    admin = lock_current_admin(db, request, admin)
    recheck_admin(db, request, admin, current_password, mfa_code)
    from app.routers.auth import webauthn_credential_update
    webauthn_credential_update(factor_id, WebAuthnCredentialUpdateRequest(name=name), request, admin, db)
    return RedirectResponse("/admin/account", status_code=303)


@router.post("/account/passkeys/{factor_id}/revoke")
async def revoke(factor_id: str, request: Request, db: Annotated[Session, Depends(get_db)],
                 admin: Annotated[User, Depends(get_current_application_admin)],
                 current_password: Annotated[str | None, Form()] = None,
                 mfa_code: Annotated[str | None, Form()] = None):
    verify_csrf(request, await request.form())
    admin = lock_current_admin(db, request, admin)
    recheck_admin(db, request, admin, current_password, mfa_code)
    from app.routers.auth import webauthn_credential_delete
    webauthn_credential_delete(factor_id, request, admin, db)
    return RedirectResponse("/admin/account", status_code=303)
