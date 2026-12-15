from __future__ import annotations












import json
import io
import zipfile
from collections.abc import Mapping
from datetime import datetime
from typing import Annotated, cast
from urllib.parse import urlencode

import pyotp
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.datastructures import FormData

from app.audit import normalize_metadata, record_audit
from app.admin_templates import console_templates
from app.services.admin_user_directory import load_directory_filter, membership_names
from app.services.totp_verification import verify_confirmed_totp
from app.services.admin_sessions import DISPLAY_KEY, lock_current_admin
from app.services.client_secret_display import prepare_display, take_display
from app.config import get_settings
from app.csrf import csrf_token, verify_csrf
from app.db import get_db
from app.deps import get_current_admin, get_current_application_admin
from app.document_templates import document_by_slug, merge_document_profile, render_organizational_documents
from app.esia import (
    ensure_esia_can_be_enabled_or_published,
    ensure_esia_runtime,
    esia_oidc_metadata,
    esia_readiness,
    esia_redirect_uri,
    esia_saml_config,
    esia_status,
    is_esia_provider,
    normalize_esia_environment,
    normalize_esia_protocol,
)
from app.external_http import json_request, validate_external_url
from app.services.federation_oidc import http_policy as federation_http_policy
from app.gost_crypto import (
    CRYPTO_ENVIRONMENTS,
    CRYPTO_PROFILE_TYPES,
    ensure_crypto_profile_has_successful_check,
    record_crypto_provider_check,
    validate_crypto_profile,
    validate_crypto_profile_enable_requirements,
)
from app.localization import current_locale, translate
from app.mailer import mail_readiness
from app.models import (
    AuditEvent,
    BackupCode,
    ClientApplication,
    ClientAdminAssignment,
    CryptoProfile,
    CryptoProviderCheck,
    ExternalIdentity,
    IdentityProvider,
    IdentityProviderCheck,
    MfaFactor,
    SignedOperation,
    SmsDeliveryEvent,
    SmsProvider,
    User,
)
from app.routers.federation import _jwks, _metadata
from app.saml import (
    parse_saml_metadata,
    saml_check_cert_expiration,
    saml_metadata_xml,
    saml_provider_config,
    saml_sp_acs_url,
    saml_sp_metadata_url,
)
from app.security import (
    PasswordPolicyError,
    signing_key_id_for_display,
    encrypt_secret,
    hash_password,
    new_totp_secret,
    normalize_email,
    random_token,
    utcnow,
    verify_user_password,
)
from app.settings_store import DEFAULT_SETTINGS, get_setting, set_setting
from app.sms import mask_phone, normalize_sms_phone, sms_text_for_code, test_sms_provider, validate_sms_provider
from app import ui_copy
from app.services.admin_configuration import (
    json_safe as _json_safe,
    optional_text as _optional_text,
    provider_snapshot as _provider_snapshot,
    record_admin_config_event as _record_admin_config_event,
    secret_storage as _secret_storage,
    sms_provider_snapshot as _sms_provider_snapshot,
)
from app.services.admin_users import delete_account, set_account_active, update_account
from app.services.password_assignment import new_password_hash
from app.services.admin_crypto_readiness import crypto_observations
from app.services.admin_dashboard import console_overview
from app.services.admin_access import managed_client, managed_clients, set_client_admin_assignments
from app.operator_runtime import component
from app.operator_trust import TrustConfigurationError
from app.webauthn import lock_webauthn_policy, policy_origins
from app.services.admin_forms import (
    claim_candidates as _claim_candidates,
    document_profile_from_form as _document_profile_from_form,
    hosts_from_text as _hosts_from_text,
    optional_datetime as _optional_datetime,
    preview_policy as _preview_policy,
    text_lines as _text_lines,
    text_list as _text_list,
)
from app.services.admin_readiness import (
    admin_readiness as _admin_readiness,
    auth_method_readiness as _auth_method_readiness,
    backup_code_admin_state as _backup_code_admin_state,
)
from app.services.admin_security import (
    admin_reauth_ok as _admin_reauth_ok,
    require_provider_change_mfa as _require_provider_change_mfa,
)
from app.services.audit_export import (
    MAX_AUDIT_EXPORT_EVENTS,
    audit_export_lines,
    load_audit_events,
)

router = APIRouter(prefix="/admin", tags=["admin"])
templates = console_templates()
settings = get_settings()

def _admin_exists(db: Session) -> bool:
    return bool(db.execute(select(User.id).where(User.is_superuser.is_(True))).first())


def _ensure_web_setup_allowed() -> None:
    if not settings.web_admin_setup_allowed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Первичная web-настройка отключена")
    if settings.is_production and not settings.admin_setup_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="В production для web-настройки нужен ADMIN_SETUP_TOKEN",
        )


def _flash(request: Request, message: str) -> None:
    request.session["flash"] = translate(message, current_locale(request))


def _pop_flash(request: Request) -> str | None:
    message = request.session.get("flash")
    if message:
        request.session.pop("flash", None)
    return message


ADMIN_USERS_DEFAULT_PAGE_SIZE = 25
ADMIN_USERS_MAX_PAGE_SIZE = 100


def _form_text(form: Mapping[str, object], name: str) -> str:
    value = form.get(name)
    return str(value).strip() if value is not None else ""


def _form_bool(form: Mapping[str, object], *names: str) -> bool:
    true_values = {"1", "true", "yes", "on", "да"}
    return any(_form_text(form, name).casefold() in true_values for name in names)


def _bounded_int(value: object, *, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(minimum, min(parsed, maximum))


def _user_page_args(form: Mapping[str, object]) -> tuple[str, int, int]:
    search = _form_text(form, "q") or _form_text(form, "search")
    page = _bounded_int(form.get("page"), default=1, minimum=1, maximum=100_000)
    page_size = _bounded_int(
        form.get("page_size") or form.get("per_page"),
        default=ADMIN_USERS_DEFAULT_PAGE_SIZE,
        minimum=1,
        maximum=ADMIN_USERS_MAX_PAGE_SIZE,
    )
    return search, page, page_size


def _user_filters(search: str):
    if not search:
        return ()
    pattern = f"%{search}%"
    return (
        or_(
            User.id.ilike(pattern),
            User.email.ilike(pattern),
            User.normalized_email.ilike(pattern),
            User.username.ilike(pattern),
            User.phone.ilike(pattern),
        ),
    )


def _load_user_security_state(db: Session, users: list[User]):
    user_ids = [user.id for user in users]
    webauthn_factors: list[MfaFactor] = []
    backup_code_rows: list[BackupCode] = []
    if user_ids:
        webauthn_factors = list(
            db.execute(
                select(MfaFactor).where(
                    MfaFactor.user_id.in_(user_ids),
                    MfaFactor.factor_type == "webauthn",
                    MfaFactor.confirmed.is_(True),
                )
            ).scalars().all()
        )
        backup_code_rows = list(
            db.execute(select(BackupCode).where(BackupCode.user_id.in_(user_ids))).scalars().all()
        )

    passkeys_by_user: dict[str, list[MfaFactor]] = {}
    for factor in webauthn_factors:
        passkeys_by_user.setdefault(factor.user_id, []).append(factor)

    backup_code_rows_by_user: dict[str, list[BackupCode]] = {}
    for row in backup_code_rows:
        backup_code_rows_by_user.setdefault(row.user_id, []).append(row)

    backup_codes_by_user = {
        user.id: _backup_code_admin_state(backup_code_rows_by_user.get(user.id, []))
        for user in users
    }
    return passkeys_by_user, backup_codes_by_user


def _user_edit_values(form: Mapping[str, object], target: User) -> dict[str, object]:
    account_level = _form_text(form, "account_level")
    if account_level:
        if account_level in {"user", "admin", "superadmin"}:
            is_superuser = account_level == "superadmin"
            role = "admin" if account_level != "user" else "user"
        else:
            # Пусть сервис отдаст согласованную человекочитаемую ошибку.
            is_superuser = False
            role = account_level
    else:
        # Совместимость с прямыми клиентами старого HTTP-контракта.
        legacy_role = _form_text(form, "role") or target.role
        is_superuser = _form_bool(form, "is_superuser", "superuser")
        role = legacy_role
    return {
        "email": _form_text(form, "email"),
        "username": _form_text(form, "username"),
        "phone": _form_text(form, "phone"),
        "account_level": account_level or ("superadmin" if is_superuser else role),
        "role": role,
        "is_superuser": is_superuser,
    }


def _human_user_error(exc: Exception) -> str:
    if isinstance(exc, HTTPException):
        detail = exc.detail if isinstance(exc.detail, str) else ""
        lowered_detail = detail.casefold()
        if detail and len(detail) <= 300 and not any(
            marker in lowered_detail for marker in ("password", "secret", "token", "ciphertext", "traceback")
        ):
            return detail
        return "Операция отклонена политикой управления учётными записями."
    if isinstance(exc, IntegrityError):
        return "Email, телефон или логин уже используется другой учётной записью."
    if isinstance(exc, PermissionError):
        return "Операция запрещена политикой управления учётными записями."
    message = str(exc).strip()
    lowered = message.casefold()
    if not message or len(message) > 300 or any(
        marker in lowered for marker in ("password", "secret", "token", "ciphertext", "traceback")
    ):
        return "Проверьте данные учётной записи и повторите попытку."
    return message


def _user_error_status(exc: Exception) -> int:
    if isinstance(exc, HTTPException) and exc.status_code in {400, 403, 409}:
        return exc.status_code
    return status.HTTP_400_BAD_REQUEST



def _users_url(
    search: str, page: int, page_size: int, client_id: str = "", view: str = "all", *, user_id: str = "",
) -> str:
    params = [("page", str(page)), ("page_size", str(page_size))]
    if search:
        params.insert(0, ("q", search))
    if client_id:
        params.append(("client", client_id))
    if view != "all":
        params.append(("view", view))
    path = f"/admin/users/{user_id}" if user_id else "/admin/users"
    return path + "?" + urlencode(params)


def _user_destination(form: FormData, user_id: str = "") -> str:
    return _users_url(
        *_user_page_args(form), client_id=_form_text(form, "client"), view=_form_text(form, "view") or "all",
        user_id=user_id,
    )



def _confirmation_context(db: Session, admin: User, submitted: FormData | None) -> dict[str, bool]:
    return {
        "can_confirm_password": bool(admin.password_hash),
        "can_confirm_code": verify_confirmed_totp(db, admin.id, None, admin=True).configured,
        "focus_code": bool(submitted and submitted.get("mfa_code") and not submitted.get("current_password")),
    }



def _render_users_page(
    request: Request,
    db: Session,
    admin: User,
    *,
    search: str = "",
    page: int = 1,
    page_size: int = ADMIN_USERS_DEFAULT_PAGE_SIZE,
    selected_user: User | None = None,
    edit_values: dict[str, object] | None = None,
    submitted: FormData | None = None,
    error_section: str = "",
    proof_error: bool = False,
    error: str | None = None,
    status_code: int = 200,
):
    if submitted is not None:
        search, page, page_size = _user_page_args(submitted)
        directory = load_directory_filter(db, {key: _form_text(submitted, key) for key in ("client", "view")})
    else:
        directory = load_directory_filter(db, request.query_params)
    filters = _user_filters(search) + directory.conditions()
    count_query = select(func.count(User.id))
    if filters:
        count_query = count_query.where(*filters)
    total_users = int(db.scalar(count_query) or 0)
    page_count = max(1, (total_users + page_size - 1) // page_size)
    page = min(max(page, 1), page_count)

    user_query = select(User)
    if filters:
        user_query = user_query.where(*filters)
    users = list(
        db.execute(
            user_query.order_by(User.created_at.desc(), User.id).offset((page - 1) * page_size).limit(page_size)
        ).scalars().all()
    )

    security_users = list(users)
    if selected_user and selected_user.id not in {user.id for user in security_users}:
        security_users.append(selected_user)
    passkeys_by_user, backup_codes_by_user = _load_user_security_state(db, security_users)
    available_clients = list(db.scalars(select(ClientApplication).order_by(ClientApplication.name, ClientApplication.id)).all()) if selected_user else []
    if submitted is not None and error_section == "access-update":
        assigned_client_ids = {str(value) for value in submitted.getlist("client_ids")}
    else:
        assigned_client_ids = set(db.scalars(select(ClientAdminAssignment.client_application_id).where(
            ClientAdminAssignment.user_id == selected_user.id
        )).all()) if selected_user else set()

    page_numbers = range(max(1, page - 2), min(page_count, page + 2) + 1)
    def list_url(number: int) -> str:
        return _users_url(search, number, page_size, directory.client_id, directory.view)

    page_urls = {page_number: list_url(page_number) for page_number in page_numbers}
    directory_query = list_url(page).partition("?")[2]
    response = templates.TemplateResponse(
        request,
        "admin/users.html",
        {
            "request": request,
            "admin": admin,
            "users": users,
            "selected_user": selected_user,
            **(_confirmation_context(db, admin, submitted) if selected_user else {}),
            "error_section": error_section,
            "proof_error": proof_error,
            "available_clients": available_clients,
            "assigned_client_ids": assigned_client_ids,
            "passkeys_by_user": passkeys_by_user,
            "backup_codes_by_user": backup_codes_by_user,
            "directory": directory,
            "memberships": membership_names(db, [user.id for user in security_users]),
            "directory_url": list_url(page),
            "user_detail_urls": {user.id: f"/admin/users/{user.id}?{directory_query}#user-summary" for user in users},
            "user_edit_url": f"/admin/users/{selected_user.id}?{directory_query}&edit=1#user-editor" if selected_user else None,
            "csrf_token": csrf_token(request),
            "flash": _pop_flash(request),
            "error": error,
            "edit_values": edit_values or {},
            "search": search,
            "page": page,
            "page_size": page_size,
            "total_users": total_users,
            "page_count": page_count,
            "page_numbers": page_numbers,
            "page_urls": page_urls,
            "previous_url": list_url(page - 1) if page > 1 else None,
            "next_url": list_url(page + 1) if page < page_count else None,
        },
        status_code=status_code,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("", include_in_schema=False)
def admin_root(user: Annotated[User, Depends(get_current_application_admin)]) -> RedirectResponse:

    destination = "/admin/dashboard" if user.is_superuser else "/admin/clients"
    return RedirectResponse(destination, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/setup", response_class=HTMLResponse)
def setup_get(request: Request, db: Annotated[Session, Depends(get_db)]):
    if _admin_exists(db):
        return RedirectResponse("/admin/login", status_code=status.HTTP_303_SEE_OTHER)
    _ensure_web_setup_allowed()
    return templates.TemplateResponse(
        request,
        "admin/setup.html",
        {"request": request, "csrf_token": csrf_token(request), "setup_token_required": bool(settings.admin_setup_token), "error": None},
    )


@router.post("/setup", response_class=HTMLResponse)
async def setup_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    email: Annotated[str, Form()],
    password: Annotated[str, Form()],
    username: Annotated[str | None, Form()] = None,
    setup_token: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    if _admin_exists(db):
        return RedirectResponse("/admin/login", status_code=status.HTTP_303_SEE_OTHER)
    _ensure_web_setup_allowed()
    if settings.admin_setup_token and setup_token != settings.admin_setup_token:
        return templates.TemplateResponse(
                request,
                "admin/setup.html",
            {"request": request, "csrf_token": csrf_token(request), "setup_token_required": True, "error": "Неверный setup-token"},
            status_code=403,
        )
    try:
        normalized = normalize_email(email)
        login_name = (username or "admin").strip().lower()
        user = User(
            email=email,
            normalized_email=normalized,
            username=login_name,
            password_hash=new_password_hash(password, email=normalized, username=login_name),
            role="admin",
            is_superuser=True,
            is_active=True,
            email_verified=True,
            phone_verified=True,
        )
        db.add(user)
        db.flush()
        record_audit(db, action="admin.setup", status="success", request=request, actor_user_id=user.id)
        db.commit()
    except (ValueError, IntegrityError) as exc:
        db.rollback()

        error = str(exc) if isinstance(exc, PasswordPolicyError) else ui_copy.human_error(None)
        return templates.TemplateResponse(
            request,
            "admin/setup.html",
            {"request": request, "csrf_token": csrf_token(request), "setup_token_required": bool(settings.admin_setup_token), "error": error},
            status_code=exc.status_code if isinstance(exc, PasswordPolicyError) else 400,
        )
    _flash(request, "Администратор создан. Выполните вход.")
    return RedirectResponse("/admin/login", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/login", response_class=HTMLResponse)
def login_get(request: Request, db: Annotated[Session, Depends(get_db)]):

    from app.services.admin_passkey_login import passkeys_enabled
    return templates.TemplateResponse(
        request,
        "admin/login.html",
        {"request": request, "csrf_token": csrf_token(request), "error": None, "flash": _pop_flash(request),
         "passkey_enabled": passkeys_enabled(db)},
    )


@router.post("/login", response_class=HTMLResponse)
async def login_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    identifier: Annotated[str, Form()],
    password: Annotated[str, Form()],
    totp_code: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    normalized = normalize_email(identifier)

    from app.services.admin_authentication import complete_admin_login, is_admin
    from app.services.admin_passkey_login import passkeys_enabled
    from app.services.admin_sessions import lock_login_owner
    from app.services.db_locks import sqlite_write_lock
    from app.services.login_policy import upgrade_verified_password
    if not sqlite_write_lock(db):
        raise HTTPException(409, "Состояние аккаунтов изменилось. Повторите действие.")
    user = db.execute(
        select(User).where(
            (User.normalized_email == normalized) | (User.username == identifier.strip().lower()),
            or_(User.is_superuser.is_(True), User.role == "admin"),
        )
    ).scalar_one_or_none()
    if user:
        user = lock_login_owner(db, request, user.id)
    original = user.password_hash if user else None
    password_valid = verify_user_password(password, original)
    if not password_valid or not is_admin(user) or not user or not original:
        record_audit(db, action="admin.login", status="failed", request=request, actor_user_id=user.id if user else None)
        db.commit()
        return templates.TemplateResponse(
                request,
                "admin/login.html",
            {"request": request, "csrf_token": csrf_token(request), "error": "Неверные учётные данные", "flash": None,
             "passkey_enabled": passkeys_enabled(db)},
            status_code=401,
        )
    mfa_required = bool(get_setting(db, "admin_require_mfa", False) or user.mfa_required)
    if mfa_required:
        if not verify_confirmed_totp(db, user.id, totp_code, admin=True).factor:
            record_audit(db, action="admin.login.mfa", status="failed", request=request, actor_user_id=user.id)
            db.commit()
            return templates.TemplateResponse(
                request,
                "admin/login.html",
                {"request": request, "csrf_token": csrf_token(request), "error": "Требуется корректный TOTP-код администратора", "flash": None,
                 "passkey_enabled": passkeys_enabled(db)},
                status_code=401,
            )
    if not upgrade_verified_password(db, user, password, original):
        raise HTTPException(401, "Неверные учётные данные")
    destination = complete_admin_login(db, request, user, method="password")
    return RedirectResponse(destination, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/logout")
def logout(request: Request, db: Annotated[Session, Depends(get_db)]):

    from app.services.admin_authentication import close_admin_proofs
    close_admin_proofs(db, request)
    return RedirectResponse("/admin/login", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/dashboard", response_class=HTMLResponse)

def dashboard(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    readiness = _admin_readiness(db)
    counts = {
        "users": db.scalar(select(func.count(User.id))) or 0,
        "clients": db.scalar(select(func.count(ClientApplication.id))) or 0,
        "providers": db.scalar(select(func.count(IdentityProvider.id))) or 0,
        "audit": db.scalar(select(func.count(AuditEvent.id))) or 0,
    }
    return templates.TemplateResponse(
        request,
        "admin/dashboard.html",
        {
            "request": request,
            "admin": admin,
            "counts": counts,
            "overview": console_overview(db),
            "signing_key_id": signing_key_id_for_display(),
            "signing_observation": crypto_observations(settings)["jwt"],
            "readiness": readiness,

            "mail_status": mail_readiness(db),
            "settings": settings.safe_public_dict(),
            "flash": _pop_flash(request),
        },
    )


@router.get("/start", response_class=HTMLResponse)
def start_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    current = {key: get_setting(db, key, value) for key, value in DEFAULT_SETTINGS.items()}
    enabled_methods = set(current.get("enabled_auth_methods", []))
    readiness = _admin_readiness(db)
    method_readiness = _auth_method_readiness(db, enabled_methods)
    clients = list(db.scalars(select(ClientApplication).order_by(ClientApplication.created_at.desc())))
    preview_client = next((client for client in clients if client.id == request.query_params.get("client")), None)
    preview_client = preview_client or (clients[0] if clients else None)
    from app.services.client_login_branding import saved_service_brand
    return templates.TemplateResponse(
        request,
        "admin/start.html",
        {
            "request": request,
            "admin": admin,
            "readiness": readiness,
            "method_groups": ui_copy.grouped_auth_method_cards(enabled_methods, method_readiness),
            "csrf_token": csrf_token(request),
            "enabled_methods": enabled_methods,
            "clients": clients,
            "preview_client": preview_client,
            "preview_brand": saved_service_brand(preview_client) if preview_client else None,
            "settings": settings,
            "flash": _pop_flash(request),
        },
    )






def _account_response(
    request: Request,
    db: Session,
    admin: User,
    *,
    setup: dict | None = None,
    error: str | None = None,
    flash: str | None = None,
    status_code: int = 200,
):
    from app.services.admin_passkey_login import passkeys_enabled
    from app.services.admin_sessions import list_admin_sessions
    from app.services.device_sessions import browser_session

    factors = select(MfaFactor).where(MfaFactor.user_id == admin.id).order_by(MfaFactor.created_at.desc())
    context = {
        "request": request,
        "admin": admin,
        "csrf_token": csrf_token(request),
        "factors": db.scalars(factors.where(MfaFactor.factor_type == "totp")).all(),
        "passkeys": db.scalars(
            factors.where(MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True))
        ).all(),
        "passkey_enabled": passkeys_enabled(db),
        "own_profile_open": browser_session(db, request, admin) is not None,
        "console_sessions": list_admin_sessions(db, request, admin),
        "setup": setup,
        "error": error,
        "flash": flash,
    }
    return templates.TemplateResponse(
        request, "admin/account.html", context, status_code=status_code, headers={"Cache-Control": "no-store"}
    )



@router.get("/account/sessions", response_class=HTMLResponse, name="account_sessions")
@router.get("/account", response_class=HTMLResponse)
def account_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
):
    return _account_response(request, db, admin, flash=_pop_flash(request))




@router.post("/account/sessions/{session_id}/revoke")
async def account_session_revoke_post(
    session_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
    current_password: Annotated[str | None, Form()] = None,
    mfa_code: Annotated[str | None, Form()] = None,
):
    from app.services.admin_sessions import revoke_admin_session

    verify_csrf(request, await request.form())
    current = revoke_admin_session(
        db, request, admin, session_id, current_password=current_password, mfa_code=mfa_code
    )
    if current:
        return RedirectResponse("/admin/login", status_code=status.HTTP_303_SEE_OTHER)
    _flash(request, "Сеанс консоли завершён")
    return RedirectResponse("/admin/account", status_code=status.HTTP_303_SEE_OTHER)



@router.post("/account/totp/setup/options")
def account_totp_bootstrap_options(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
):
    from app.services.admin_totp import bootstrap_options
    verify_csrf(request, {"csrf_token": request.headers.get("x-csrf-token", "")})
    admin = lock_current_admin(db, request, admin)
    result = bootstrap_options(db, request, admin)
    db.commit()
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@router.post("/account/totp/setup", response_class=HTMLResponse)
async def account_totp_setup_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
    current_password: Annotated[str | None, Form(max_length=1024)] = None,
    mfa_code: Annotated[str | None, Form(max_length=32)] = None,
    challenge_token: Annotated[str | None, Form(max_length=128)] = None,
    credential: Annotated[str | None, Form(max_length=16384)] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    from app.services.admin_totp import authorize_setup
    admin = lock_current_admin(db, request, admin)
    try:
        proof = authorize_setup(db, request, admin, current_password=current_password, mfa_code=mfa_code,
                                challenge_token=challenge_token, credential=credential)
    except HTTPException:
        # Persist failed WebAuthn attempts and any terminal challenge consumption.
        db.commit()
        raise
    secret = new_totp_secret()
    factor = MfaFactor(
        user_id=admin.id,
        factor_type="totp",
        name="TOTP администратора",
        secret_ciphertext=encrypt_secret(secret, purpose="totp"),
        credential=proof,
        confirmed=False,
    )
    db.add(factor)
    db.flush()
    record_audit(db, action="admin.account.totp.setup", status="success", request=request, actor_user_id=admin.id)
    db.commit()
    setup = {
        "factor_id": factor.id,
        "secret": secret,
        "provisioning_uri": pyotp.TOTP(secret).provisioning_uri(
            name=admin.email or admin.username or admin.id,
            issuer_name=settings.app_name,
        ),
    }
    return _account_response(request, db, admin, setup=setup)


@router.post("/account/totp/confirm", response_class=HTMLResponse)
async def account_totp_confirm_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
    factor_id: Annotated[str, Form()],
    code: Annotated[str, Form()],
):
    form = await request.form()
    verify_csrf(request, form)
    from app.services.admin_totp import require_pending_setup
    admin = lock_current_admin(db, request, admin)
    factor = db.execute(
        select(MfaFactor).where(
            MfaFactor.id == factor_id,
            MfaFactor.user_id == admin.id,
            MfaFactor.factor_type == "totp",
        )
        .with_for_update().execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if not factor or factor.confirmed or not factor.secret_ciphertext:
        raise HTTPException(status_code=404, detail="TOTP-фактор не найден")
    require_pending_setup(db, request, admin, factor)
    from app.services.totp_verification import consume_setup_totp
    if not consume_setup_totp(db, factor, code):
        return _account_response(request, db, admin, setup={"factor_id": factor.id},
                                 error="Неверный код из приложения", status_code=400)
    factor.confirmed = True
    factor.credential = {}
    admin.mfa_required = True
    record_audit(db, action="admin.account.totp.confirm", status="success", request=request, actor_user_id=admin.id)
    db.commit()
    _flash(request, "TOTP администратора включён. Для следующего действия дождитесь нового кода в приложении.")
    return RedirectResponse("/admin/account", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/account/totp/revoke", response_class=HTMLResponse)
async def account_totp_revoke_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
    factor_id: Annotated[str, Form()],
    current_password: Annotated[str | None, Form()] = None,
    mfa_code: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    admin = lock_current_admin(db, request, admin)
    factor = db.execute(
        select(MfaFactor).where(
            MfaFactor.id == factor_id,
            MfaFactor.user_id == admin.id,
            MfaFactor.factor_type == "totp",
        )
        .with_for_update().execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if not factor:
        raise HTTPException(status_code=404, detail="TOTP-фактор не найден")
    if not _admin_reauth_ok(admin, current_password, mfa_code, db):
        return _account_response(
            request, db, admin,
            error="Для отключения подтвердите действие текущим паролем или TOTP-кодом",
            status_code=403,
        )
    from app.services.mfa_writes import check_removal
    check_removal(db, admin, factor)
    factor.confirmed = False
    factor.secret_ciphertext = None
    factor.credential = {}
    record_audit(db, action="admin.account.totp.revoke", status="success", request=request, actor_user_id=admin.id)
    db.commit()
    _flash(request, "TOTP администратора отключён")
    return RedirectResponse("/admin/account", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/clients", response_class=HTMLResponse)

def clients_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
    q: Annotated[str, Query(max_length=120)] = "",
    view: str = "all",
):
    from app.services.client_login_branding import saved_service_brand

    secret_once = take_display(db, request, admin)
    clients = managed_clients(db, admin)
    total_clients = len(clients)
    query = q.strip()
    if query:
        needle = query.casefold()
        clients = [
            client for client in clients
            if needle in client.name.casefold() or needle in client.client_id.casefold()
        ]
    if view not in {"all", "active", "disabled"}:
        view = "all"
    if view != "all":
        clients = [client for client in clients if client.is_active == (view == "active")]
    filters = [{"key": key, "label": label, "href": "/admin/clients?" + urlencode(
        {"view": key, **({"q": query} if query else {})})}
        for key, label in [("all", "Все"), ("active", "Активные"), ("disabled", "Отключённые")]]
    return templates.TemplateResponse(
        request,
        "admin/clients.html",
        {"request": request, "admin": admin, "clients": clients, "csrf_token": csrf_token(request), "flash": _pop_flash(request),
         "secret_once": secret_once if admin.is_superuser else None,
         "client_brands": {client.id: saved_service_brand(client) for client in clients},
         "query": query, "view": view, "filters": filters, "total_clients": total_clients},
    )


@router.get("/integration-guide", response_class=HTMLResponse)
def integration_guide_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    clients = db.execute(select(ClientApplication).order_by(ClientApplication.created_at.desc())).scalars().all()
    selected_client = next((client for client in clients if client.client_id == request.query_params.get("client")), clients[0] if clients else None)
    current_settings = {key: get_setting(db, key, value) for key, value in DEFAULT_SETTINGS.items()}
    enabled_methods = set(current_settings.get("enabled_auth_methods", []))
    return templates.TemplateResponse(
        request,
        "admin/integration_guide.html",
        {
            "request": request,
            "admin": admin,
            "clients": clients,
            "selected_client": selected_client,
            "settings": settings,
            "current_settings": current_settings,
            "method_cards": ui_copy.auth_method_cards(enabled_methods, _auth_method_readiness(db, enabled_methods)),
            "flash": _pop_flash(request),
        },
    )


@router.post("/clients")
async def clients_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    name: Annotated[str, Form()],
    client_type: Annotated[str, Form()] = "public",
    redirect_uris: Annotated[str, Form()] = "",
    allowed_origins: Annotated[str, Form()] = "",
    scopes: Annotated[str, Form()] = "openid profile email",
    grant_types: Annotated[str, Form()] = "authorization_code refresh_token",
    require_pkce: Annotated[bool, Form()] = False,
):
    from app.services.admin_clients import validate_client_settings

    form = await request.form()
    verify_csrf(request, form)
    values = validate_client_settings(
        name=name, client_type=client_type, redirect_uris=redirect_uris,
        allowed_origins=allowed_origins, scopes=scopes, grant_types=grant_types,
        require_pkce=require_pkce,
    )
    client_id = "sa_" + random_token(18)
    admin = lock_current_admin(db, request, admin)
    if not admin.is_superuser:
        raise HTTPException(status_code=403, detail="Доступен только суперадминистратору")
    client_secret = None
    secret_hash = None
    if client_type == "confidential":
        client_secret = "sas_" + random_token(32)
        secret_hash = hash_password(client_secret)
    client = ClientApplication(
        name=str(values["name"]),
        client_id=client_id,
        client_secret_hash=secret_hash,
        client_type=client_type,
        redirect_uris=values["redirect_uris"],
        allowed_origins=values["allowed_origins"],
        scopes=values["scopes"],
        grant_types=values["grant_types"],
        require_pkce=values["require_pkce"],
        created_by_user_id=admin.id,
    )
    receipt = prepare_display(db, request, admin, client_secret) if client_secret else None
    db.add(client)
    record_audit(db, action="admin.client.create", status="success", request=request, actor_user_id=admin.id, metadata={"client_id": client_id})
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="client_id уже существует") from exc
    if receipt:
        request.session[DISPLAY_KEY] = receipt
    _flash(request, translate("Клиент создан: {client_id}", current_locale(request), client_id=client_id))
    return RedirectResponse("/admin/clients", status_code=status.HTTP_303_SEE_OTHER)


def _client_detail_response(
    request: Request, db: Session, admin: User, client: ClientApplication, *,
    error: str | None = None, status_code: int = 200, values: Mapping[str, object] | None = None,
    error_section: str = "", submitted: FormData | None = None,
) -> Response:
    from app.services.client_login_branding import saved_service_brand
    console = component("console")
    response = templates.TemplateResponse(
        request, "admin/client_detail.html",
        {"admin": admin, "client": client, "csrf_token": csrf_token(request),
         "flash": _pop_flash(request), "error": error, "edit_values": values or {},
         "error_section": error_section, "proof_error": bool(error_section),
         **_confirmation_context(db, admin, submitted),
         **(console.client_mail_context(db, admin, client) if console is not None else {}),
         "service_brand": saved_service_brand(client)},
        status_code=status_code,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/clients/{client_pk}", response_class=HTMLResponse)
def client_detail_get(
    client_pk: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
):
    client = managed_client(db, admin, client_pk)
    return _client_detail_response(request, db, admin, client)


@router.post("/clients/{client_pk}/update", response_class=HTMLResponse)
async def clients_update(
    client_pk: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
):
    from app.services.admin_clients import update_client, validate_client_settings

    from app.services.client_login_branding import validate_login_branding

    form = await request.form()
    verify_csrf(request, form)
    client = managed_client(db, admin, client_pk, lock=True)
    form_values = {field: str(form.get(field) or "") for field in (
        "name", "redirect_uris", "allowed_origins", "scopes", "grant_types",
    )}
    require_pkce = "require_pkce" in form
    display_values: dict[str, object] = {**form_values, "require_pkce": require_pkce}
    branding_fields = ("display_domain", "login_description", "login_logo_dark", "login_logo_light", "login_order")
    branding_values = {
        field: str(form[field]) if field in form else str(getattr(client, field) or "")
        for field in branding_fields
    }
    show_on_login = "show_on_login" in form if "login_branding" in form else client.show_on_login
    if not admin.is_superuser and "show_on_login" not in form:
        show_on_login = client.show_on_login
    display_values.update(branding_values)
    display_values["show_on_login"] = show_on_login
    console = component("console")
    if console is not None:
        operator_values = console.affiliation_values(admin, client, form)
    elif "operator_affiliation" in form or "is_operator_service" in form:
        if not admin.is_superuser:
            raise HTTPException(403, "Принадлежность {operator_name} подтверждает только суперадминистратор")
        operator_values = {"is_operator_service": "is_operator_service" in form}
    else:
        operator_values = {}
    display_values.update(operator_values)
    if not admin.is_superuser and (show_on_login != client.show_on_login or str(branding_values["login_order"] or "0") != str(client.login_order)):
        raise HTTPException(403, "Публикацию и порядок сервисов изменяет только суперадминистратор")
    if not admin.is_superuser and (
        form_values["scopes"].split() != client.scopes
        or form_values["grant_types"].split() != client.grant_types
        or require_pkce != client.require_pkce
    ):
        raise HTTPException(status_code=403, detail="Изменять права, grant types и PKCE может только суперадминистратор")
    if not _admin_reauth_ok(admin, str(form.get("current_password") or "") or None, str(form.get("mfa_code") or "") or None, db):
        return _client_detail_response(
            request, db, admin, client, error="Подтвердите изменение текущим паролем или MFA-кодом.",
            error_section="client-update", submitted=form,
            status_code=403, values=display_values,
        )
    try:
        values = validate_client_settings(
            name=form_values["name"], client_type=client.client_type,
            redirect_uris=form_values["redirect_uris"], allowed_origins=form_values["allowed_origins"],
            scopes=form_values["scopes"], grant_types=form_values["grant_types"], require_pkce=require_pkce,
        )
        values.update(validate_login_branding(
            redirect_uris=[str(uri) for uri in values["redirect_uris"]] if isinstance(values["redirect_uris"], list) else [],
            **branding_values, show_on_login=show_on_login,
        ))
        values.update(operator_values)
        changed = update_client(db, client, values)
        if changed:
            record_audit(db, action="admin.client.update", status="success", request=request,
                         actor_user_id=admin.id, metadata={"client_id": client.client_id, "changed_fields": changed})
        # Successful reauthentication consumes the TOTP step even on an unchanged form.
        db.commit()
    except HTTPException as exc:
        db.rollback()
        return _client_detail_response(request, db, admin, client, error=str(exc.detail), status_code=exc.status_code, values=display_values)
    _flash(request, "Настройки сервиса обновлены" if changed else "Изменений нет")
    return RedirectResponse(f"/admin/clients/{client.id}", status_code=303)




@router.post("/clients/{client_pk}/toggle")
async def clients_toggle(
    client_pk: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
):
    from app.services.admin_clients import set_client_active

    form = await request.form()
    verify_csrf(request, form)
    client = managed_client(db, admin, client_pk, lock=True)
    if not _admin_reauth_ok(admin, str(form.get("current_password") or "") or None, str(form.get("mfa_code") or "") or None, db):
        message = "Подтвердите действие текущим паролем или MFA-кодом"
        if "text/html" not in request.headers.get("accept", ""):
            raise HTTPException(status_code=403, detail=message)
        return _client_detail_response(
            request, db, admin, client, error=message, status_code=403, error_section="client-toggle", submitted=form,
        )
    intended = str(form.get("is_active") or "")
    if intended not in {"true", "false"} or str(form.get("confirm_action") or "") != "yes":
        raise HTTPException(status_code=400, detail="Явно подтвердите новое состояние сервиса")
    set_client_active(db, client, intended == "true")
    record_audit(db, action="admin.client.toggle", status="success", request=request, actor_user_id=admin.id, metadata={"client_id": client.client_id, "is_active": client.is_active})
    db.commit()
    _flash(request, "Сервис включён" if client.is_active else "Сервис отключён, коды и refresh-токены отозваны")
    return RedirectResponse(f"/admin/clients/{client.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/clients/{client_pk}/delete")
async def clients_delete(
    client_pk: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_application_admin)],
):
    from app.services.admin_clients import delete_client

    form = await request.form()
    verify_csrf(request, form)
    client = managed_client(db, admin, client_pk, lock=True)
    if not _admin_reauth_ok(admin, str(form.get("current_password") or "") or None, str(form.get("mfa_code") or "") or None, db):
        message = "Подтвердите удаление текущим паролем или MFA-кодом"
        if "text/html" not in request.headers.get("accept", ""):
            raise HTTPException(status_code=403, detail=message)
        return _client_detail_response(
            request, db, admin, client, error=message, status_code=403, error_section="client-delete", submitted=form,
        )
    if str(form.get("confirm_client_id") or "") != client.client_id:
        raise HTTPException(status_code=400, detail="Для удаления точно введите client_id сервиса")
    deleted_id = client.client_id
    delete_client(db, client)
    record_audit(db, action="admin.client.delete", status="success", request=request,
                 actor_user_id=admin.id, metadata={"client_id": deleted_id})
    db.commit()
    _flash(request, "Сервис удалён")
    return RedirectResponse("/admin/clients", status_code=303)


@router.get("/users", response_class=HTMLResponse)
def users_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    search = request.query_params.get("q") or request.query_params.get("search") or ""
    page = _bounded_int(request.query_params.get("page"), default=1, minimum=1, maximum=100_000)
    page_size = _bounded_int(
        request.query_params.get("page_size") or request.query_params.get("per_page"),
        default=ADMIN_USERS_DEFAULT_PAGE_SIZE,
        minimum=1,
        maximum=ADMIN_USERS_MAX_PAGE_SIZE,
    )
    return _render_users_page(request, db, admin, search=search.strip(), page=page, page_size=page_size)


@router.get("/users/{user_id}", response_class=HTMLResponse)
def user_detail(
    user_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    search = request.query_params.get("q") or request.query_params.get("search") or ""
    page = _bounded_int(request.query_params.get("page"), default=1, minimum=1, maximum=100_000)
    page_size = _bounded_int(
        request.query_params.get("page_size") or request.query_params.get("per_page"),
        default=ADMIN_USERS_DEFAULT_PAGE_SIZE,
        minimum=1,
        maximum=ADMIN_USERS_MAX_PAGE_SIZE,
    )
    return _render_users_page(
        request,
        db,
        admin,
        search=search.strip(),
        page=page,
        page_size=page_size,
        selected_user=target,
    )


@router.post("/users/{user_id}", response_class=HTMLResponse)
@router.post("/users/{user_id}/edit", response_class=HTMLResponse)
@router.post("/users/{user_id}/update", response_class=HTMLResponse)
async def user_update(
    user_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):

    form = await request.form()
    verify_csrf(request, form)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Пользователь не найден")

    values = _user_edit_values(form, target)
    current_password = _form_text(form, "current_password") or None
    mfa_code = _form_text(form, "mfa_code") or None
    if not _admin_reauth_ok(admin, current_password, mfa_code, db):
        return _render_users_page(
            request, db, admin, submitted=form, error_section="user-update",
            selected_user=target,
            edit_values=values,
            proof_error=True,
            error="Для изменения подтвердите действие текущим паролем или MFA-кодом.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    try:
        update_account(
            db,
            actor=admin,
            target=target,
            email=str(values["email"]),
            username=str(values["username"]),
            phone=str(values["phone"]),
            role=str(values["role"]),
            is_superuser=bool(values["is_superuser"]),
        )
        record_audit(
            db,
            action="admin.user.update",
            status="success",
            request=request,
            actor_user_id=admin.id,
            metadata={"target_user_id": target.id},
        )
        db.commit()
    except (HTTPException, PermissionError, ValueError, IntegrityError) as exc:
        db.rollback()
        return _render_users_page(
            request, db, admin, submitted=form, error_section="user-update",
            selected_user=db.get(User, user_id),
            edit_values=values,
            error=_human_user_error(exc),
            status_code=_user_error_status(exc),
        )

    _flash(request, "Данные пользователя обновлены")
    return RedirectResponse(_user_destination(form, target.id), status_code=status.HTTP_303_SEE_OTHER)


@router.post("/users/{user_id}/client-access")
async def user_client_access_update(
    user_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):

    form = await request.form()
    verify_csrf(request, form)
    target = db.scalar(select(User).where(User.id == user_id).with_for_update())
    if target is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if not _admin_reauth_ok(admin, str(form.get("current_password") or "") or None,
                            str(form.get("mfa_code") or "") or None, db):
        message = "Подтвердите изменение паролем или MFA-кодом"
        if "text/html" not in request.headers.get("accept", ""):
            raise HTTPException(status_code=403, detail=message)
        return _render_users_page(
            request, db, admin, selected_user=target, submitted=form, error_section="access-update",
            error=message, proof_error=True, status_code=403,
        )
    client_ids = [str(value) for value in form.getlist("client_ids")]
    try:
        added, removed = set_client_admin_assignments(db, actor=admin, target=target, client_ids=client_ids)
        if added or removed:
            record_audit(db, action="admin.user.client_access", status="success", request=request,
                         actor_user_id=admin.id,
                         metadata={"target_user_id": target.id, "granted_client_ids": added, "revoked_client_ids": removed})
        db.commit()
    except (HTTPException, IntegrityError):
        db.rollback()
        raise
    _flash(
        request,
        translate("Доступ обновлён: добавлено {added}, отозвано {removed}", current_locale(request), added=len(added), removed=len(removed)),
    )
    return RedirectResponse(_user_destination(form, target.id), status_code=303)


@router.post("/users/{user_id}/toggle-active")
async def user_toggle(
    user_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):

    form = await request.form()
    verify_csrf(request, form)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Пользователь не найден")

    if target.id == admin.id:
        return _render_users_page(
            request, db, admin, submitted=form, error_section="user-toggle",
            selected_user=target,
            error="Нельзя заблокировать или разблокировать текущего администратора.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    if not _form_bool(form, "confirm_action", "confirm", "confirmation"):
        return _render_users_page(
            request, db, admin, submitted=form, error_section="user-toggle",
            selected_user=target,
            error="Подтвердите изменение состояния учётной записи.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    current_password = _form_text(form, "current_password") or None
    mfa_code = _form_text(form, "mfa_code") or None
    if not _admin_reauth_ok(admin, current_password, mfa_code, db):
        return _render_users_page(
            request, db, admin, submitted=form, error_section="user-toggle",
            selected_user=target,
            proof_error=True,
            error="Для изменения состояния подтвердите действие текущим паролем или MFA-кодом.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    is_active = not target.is_active
    try:
        set_account_active(db, actor=admin, target=target, is_active=is_active)
        db.commit()
    except (HTTPException, PermissionError, ValueError, IntegrityError) as exc:
        db.rollback()
        return _render_users_page(
            request, db, admin, submitted=form, error_section="user-toggle",
            selected_user=db.get(User, user_id),
            error=_human_user_error(exc),
            status_code=_user_error_status(exc),
        )

    _flash(request, "Состояние учётной записи изменено")
    return RedirectResponse(_user_destination(form), status_code=status.HTTP_303_SEE_OTHER)


@router.post("/users/{user_id}/delete", response_class=HTMLResponse)
async def user_delete(
    user_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):

    form = await request.form()
    verify_csrf(request, form)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Пользователь не найден")

    confirmation = next(
        (
            _form_text(form, name)
            for name in ("delete_confirmation", "confirm_user_id", "confirmation_id", "confirm_id", "confirmation")
            if _form_text(form, name)
        ),
        "",
    )
    if confirmation != target.id:
        return _render_users_page(
            request, db, admin, submitted=form, error_section="user-delete",
            selected_user=target,
            error="Для удаления введите точный ID пользователя. Операция необратима.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    if target.id == admin.id:
        return _render_users_page(
            request, db, admin, submitted=form, error_section="user-delete",
            selected_user=target,
            error="Нельзя удалить текущего администратора.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    current_password = _form_text(form, "current_password") or None
    mfa_code = _form_text(form, "mfa_code") or None
    if not _admin_reauth_ok(admin, current_password, mfa_code, db):
        return _render_users_page(
            request, db, admin, submitted=form, error_section="user-delete",
            selected_user=target,
            proof_error=True,
            error="Для удаления подтвердите действие текущим паролем или MFA-кодом.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    try:
        target_user_id = target.id
        delete_account(db, actor=admin, target=target)
        record_audit(
            db,
            action="admin.user.delete",
            status="success",
            request=request,
            actor_user_id=admin.id,
            metadata={"target_user_id": target_user_id},
        )
        db.commit()
    except (HTTPException, PermissionError, ValueError, IntegrityError) as exc:
        db.rollback()
        return _render_users_page(
            request, db, admin, submitted=form, error_section="user-delete",
            selected_user=db.get(User, user_id),
            error=_human_user_error(exc),
            status_code=_user_error_status(exc),
        )

    _flash(request, "Учётная запись удалена без возможности восстановления")
    return RedirectResponse(_user_destination(form), status_code=status.HTTP_303_SEE_OTHER)



def _factor_confirmation_error(
    request: Request, db: Session, admin: User, user: User, form: FormData, section: str,
) -> Response | None:
    try:
        _require_provider_change_mfa(
            request=request, db=db, admin=admin, mfa_code=str(form.get("mfa_code") or "") or None, force=True,
        )
    except HTTPException as exc:
        if exc.status_code != 403 or "text/html" not in request.headers.get("accept", ""):
            raise
        return _render_users_page(
            request, db, admin, selected_user=user, submitted=form, error_section=section,
            error=str(exc.detail), proof_error=True, status_code=403,
        )
    return None


@router.post("/users/{user_id}/webauthn/{factor_id}/revoke")
async def user_webauthn_revoke(
    user_id: str,
    factor_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    from app.services.admin_sessions import lock_factor_target
    from app.services.mfa_writes import check_removal
    admin, user = lock_factor_target(db, request, admin, user_id)
    error = _factor_confirmation_error(request, db, admin, user, form, f"user-passkey-{factor_id}")
    if error is not None:
        return error
    factor = db.execute(
        select(MfaFactor).where(
            MfaFactor.id == factor_id,
            MfaFactor.user_id == user.id,
            MfaFactor.factor_type == "webauthn",
            MfaFactor.confirmed.is_(True),
        )
    ).scalar_one_or_none()
    if not factor:
        raise HTTPException(status_code=404, detail="Passkey не найден")
    check_removal(db, user, factor)
    factor.confirmed = False
    credential = dict(factor.credential or {})
    credential["revoked_at"] = utcnow().isoformat()
    credential["revoked_by_admin_id"] = admin.id
    factor.credential = credential
    record_audit(
        db,
        action="admin.webauthn.credential.revoke",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"target_user_id": user.id, "factor_id": factor.id},
    )
    db.commit()
    _flash(request, "Passkey пользователя отозван")
    return RedirectResponse(_user_destination(form), status_code=status.HTTP_303_SEE_OTHER)


@router.post("/users/{user_id}/backup-codes/revoke")
async def user_backup_codes_revoke(
    user_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    from app.services.admin_sessions import lock_factor_target
    admin, user = lock_factor_target(db, request, admin, user_id)
    error = _factor_confirmation_error(request, db, admin, user, form, "user-backup")
    if error is not None:
        return error
    now = utcnow()
    revoked_count = 0
    for row in db.execute(
        select(BackupCode).where(
            BackupCode.user_id == user.id,
            BackupCode.used_at.is_(None),
            BackupCode.revoked_at.is_(None),
        )
    ).scalars():
        row.revoked_at = now
        revoked_count += 1
    record_audit(
        db,
        action="admin.mfa.backup_codes.revoke",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"target_user_id": user.id, "revoked_count": revoked_count},
    )
    db.commit()
    _flash(request, "Резервные коды пользователя отозваны")
    return RedirectResponse(_user_destination(form), status_code=status.HTTP_303_SEE_OTHER)


@router.get("/providers", response_class=HTMLResponse)
def providers_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    providers = db.execute(select(IdentityProvider).order_by(IdentityProvider.created_at.desc())).scalars().all()
    linked_counts = {
        provider_id: count
        for provider_id, count in db.execute(
            select(ExternalIdentity.provider_id, func.count(ExternalIdentity.id)).group_by(ExternalIdentity.provider_id)
        ).all()
    }
    last_checks: dict[str, IdentityProviderCheck] = {}
    for row in db.execute(select(IdentityProviderCheck).order_by(IdentityProviderCheck.checked_at.desc())).scalars().all():
        last_checks.setdefault(row.provider_id, row)
    provider_examples = {
        "google": json.dumps(
            {
                "issuer": "https://accounts.google.com",
                "discovery_url": "https://accounts.google.com/.well-known/openid-configuration",
                "client_id": "ВАШ_CLIENT_ID.apps.googleusercontent.com",
                "scopes": ["openid", "email", "profile"],
                "token_auth_method": "client_secret_post",
                "auto_link_verified_email": False,
                "claim_mapping": {
                    "external_id": "sub",
                    "email": "email",
                    "email_verified": "email_verified",
                    "username": "email",
                    "name": "name",
                    "picture": "picture",
                },
            },
            ensure_ascii=False,
            indent=2,
        ),
        "yandex": json.dumps(
            {
                "issuer": "https://oauth.yandex.com",
                "authorization_endpoint": "https://oauth.yandex.com/authorize",
                "token_endpoint": "https://oauth.yandex.com/token",
                "userinfo_endpoint": "https://login.yandex.ru/info",
                "userinfo_auth_scheme": "OAuth",
                "client_id": "ВАШ_ID_ПРИЛОЖЕНИЯ",
                "scopes": ["login:info", "login:email", "login:avatar"],
                "scope_separator": ",",
                "token_auth_method": "client_secret_post",
                "auto_link_verified_email": False,
                "claim_mapping": {
                    "external_id": "id",
                    "email": "default_email",
                    "username": "login",
                    "picture": "default_avatar_id",
                },
            },
            ensure_ascii=False,
            indent=2,
        ),
        "vk": json.dumps(
            {
                "issuer": "https://id.vk.com",
                "authorization_endpoint": "https://id.vk.com/authorize",
                "token_endpoint": "https://id.vk.com/oauth2/auth",
                "userinfo_endpoint": "https://id.vk.com/oauth2/user_info",
                "client_id": "ВАШ_ID_ПРИЛОЖЕНИЯ",
                "scopes": ["email", "phone"],
                "token_auth_method": "client_secret_post",
                "fetch_userinfo": True,
                "auto_link_verified_email": False,
                "claim_mapping": {
                    "external_id": "sub",
                    "email": "email",
                    "phone": "phone",
                },
            },
            ensure_ascii=False,
            indent=2,
        ),
        "corporate_oidc": json.dumps(
            {
                "issuer": "https://idp.company.example",
                "discovery_url": "https://idp.company.example/.well-known/openid-configuration",
                "client_id": "istrust",
                "scopes": ["openid", "email", "profile"],
                "token_auth_method": "client_secret_basic",
                "allowed_jws_algorithms": ["RS256"],
                "jwks_cache_ttl_seconds": 3600,
                "http_timeout_seconds": 10,
                "allowed_endpoint_hosts": ["idp.company.example"],
                "auto_link_verified_email": False,
                "trust_email": False,
                "published": False,
                "claim_mapping": {
                    "external_id": "sub",
                    "email": "email",
                    "email_verified": "email_verified",
                    "username": "preferred_username",
                },
            },
            ensure_ascii=False,
            indent=2,
        ),
        "telegram": json.dumps(
            {
                "issuer": "https://oauth.telegram.org",
                "discovery_url": "https://oauth.telegram.org/.well-known/openid-configuration",
                "client_id": "CLIENT_ID_ИЗ_BOTFATHER",
                "scopes": ["openid", "profile"],
                "token_auth_method": "client_secret_post",
                "fetch_userinfo": False,
                "auto_link_verified_email": False,
                "claim_mapping": {
                    "external_id": "sub",
                    "username": "preferred_username",
                    "name": "name",
                    "picture": "picture",
                    "phone": "phone_number",
                },
            },
            ensure_ascii=False,
            indent=2,
        ),
    }
    return templates.TemplateResponse(
        request,
        "admin/providers.html",
        {
            "request": request,
            "admin": admin,
            "providers": providers,
            "provider_configs": {p.id: normalize_metadata(p.config if isinstance(p.config, dict) else {}) for p in providers},
            "linked_counts": linked_counts,
            "last_checks": last_checks,
            "provider_examples": provider_examples,
            "settings": settings,
            "csrf_token": csrf_token(request),
            "flash": _pop_flash(request),
        },
    )


@router.get("/sms", response_class=HTMLResponse)
def sms_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    providers = db.execute(select(SmsProvider).order_by(SmsProvider.priority.asc(), SmsProvider.created_at.desc())).scalars().all()
    events = db.execute(select(SmsDeliveryEvent).order_by(SmsDeliveryEvent.created_at.desc()).limit(200)).scalars().all()
    return templates.TemplateResponse(
        request,
        "admin/sms.html",
        {
            "request": request,
            "admin": admin,
            "providers": providers,
            "events": events,
            "csrf_token": csrf_token(request),
            "flash": _pop_flash(request),
        },
    )


@router.post("/sms/providers")
async def sms_provider_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    name: Annotated[str, Form()],
    adapter_type: Annotated[str, Form()] = "json_post",
    api_base_url: Annotated[str, Form()] = "",
    allowed_endpoint_hosts: Annotated[str, Form()] = "",
    sender_id: Annotated[str | None, Form()] = None,
    template_id: Annotated[str | None, Form()] = None,
    auth_method: Annotated[str, Form()] = "bearer",
    secret_ref: Annotated[str | None, Form()] = None,
    secret: Annotated[str | None, Form()] = None,
    allowed_regions: Annotated[str, Form()] = "RU",
    priority: Annotated[int, Form()] = 100,
    environment: Annotated[str, Form()] = "test",
    timeout_seconds: Annotated[int, Form()] = 10,
    daily_budget_limit: Annotated[int | None, Form()] = None,
    per_message_cost_limit: Annotated[int | None, Form()] = None,
    config_json: Annotated[str, Form()] = "{}",
    enabled: Annotated[bool, Form()] = False,
    published: Annotated[bool, Form()] = False,
    mfa_code: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=mfa_code, force=True)
    try:
        config = json.loads(config_json or "{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="config_json должен быть валидным JSON") from exc
    hosts = _hosts_from_text(allowed_endpoint_hosts)
    if hosts:
        config["allowed_endpoint_hosts"] = hosts
    normalized_secret_ref, secret_ciphertext = _secret_storage(secret, secret_ref, purpose="sms-provider")
    provider = SmsProvider(
        name=name.strip(),
        adapter_type=adapter_type,
        api_base_url=api_base_url.strip(),
        sender_id=_optional_text(sender_id),
        template_id=_optional_text(template_id),
        auth_method=auth_method,
        secret_ref=normalized_secret_ref,
        secret_ciphertext=secret_ciphertext,
        allowed_regions=[item.upper() for item in _text_lines(allowed_regions)],
        priority=priority,
        environment=environment,
        timeout_seconds=max(1, min(60, int(timeout_seconds))),
        daily_budget_limit=daily_budget_limit,
        per_message_cost_limit=per_message_cost_limit,
        enabled=enabled,
        published=published,
        config=config,
        retry_policy={},
        circuit_breaker={},
    )
    validate_sms_provider(provider)
    db.add(provider)
    db.flush()
    _record_admin_config_event(
        db,
        admin=admin,
        entity_type="sms_provider",
        entity_id=provider.id,
        action="admin.sms_provider.create",
        before=None,
        after=_sms_provider_snapshot(provider),
    )
    record_audit(
        db,
        action="admin.sms_provider.create",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"adapter_type": adapter_type, "environment": environment, "published": published},
    )
    db.commit()
    _flash(request, "SMS-провайдер создан")
    return RedirectResponse("/admin/sms", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/sms/providers/{provider_id}/toggle")
async def sms_provider_toggle(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=str(form.get("mfa_code") or "") or None, force=True)
    provider = db.get(SmsProvider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="SMS-провайдер не найден")
    before = _sms_provider_snapshot(provider)
    provider.enabled = not provider.enabled
    if not provider.enabled:
        provider.published = False
    validate_sms_provider(provider)
    _record_admin_config_event(
        db,
        admin=admin,
        entity_type="sms_provider",
        entity_id=provider.id,
        action="admin.sms_provider.toggle",
        before=before,
        after=_sms_provider_snapshot(provider),
    )
    record_audit(
        db,
        action="admin.sms_provider.toggle",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"provider_id": provider.id, "enabled": provider.enabled, "published": provider.published},
    )
    db.commit()
    _flash(request, "Статус SMS-провайдера изменён")
    return RedirectResponse("/admin/sms", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/sms/providers/{provider_id}/test")
async def sms_provider_test(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=str(form.get("mfa_code") or "") or None, force=True)
    phone = normalize_sms_phone(str(form.get("phone") or ""))
    provider = db.get(SmsProvider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="SMS-провайдер не найден")
    from app.services.admin_security import commit_test_authorization
    version = provider.updated_at
    admin = commit_test_authorization(db, request, admin)
    provider = db.get(SmsProvider, provider_id, populate_existing=True)
    if not provider or provider.updated_at != version:
        raise HTTPException(409, "Настройки SMS-провайдера изменились. Повторите проверку.")
    provider.last_checked_at = utcnow()
    text = sms_text_for_code("000000", language=current_locale(request))
    try:
        result = test_sms_provider(db, provider, phone, text)
        record_audit(
            db,
            action="admin.sms_provider.test",
            status="success" if result.sent else "failed",
            request=request,
            actor_user_id=admin.id,
            metadata={"provider_id": provider.id, "phone": mask_phone(phone), "status": result.status},
        )
        _flash(request, "Тестовая SMS отправлена" if result.sent else translate("Тестовая отправка не выполнена: {reason}", current_locale(request), reason=result.status))
    except HTTPException as exc:
        record_audit(
            db,
            action="admin.sms_provider.test",
            status="failed",
            request=request,
            actor_user_id=admin.id,
            metadata={"provider_id": provider.id, "phone": mask_phone(phone), "detail": exc.detail},
        )
        _flash(request, translate("Тестовая отправка не выполнена: {reason}", current_locale(request), reason=exc.detail))
    db.commit()
    return RedirectResponse("/admin/sms", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/providers")
async def providers_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    name: Annotated[str, Form()],
    provider_type: Annotated[str, Form()],
    enabled: Annotated[bool, Form()] = False,
    published: Annotated[bool, Form()] = False,
    environment: Annotated[str, Form()] = "production",
    config_json: Annotated[str, Form()] = "{}",
    secret_ref: Annotated[str | None, Form()] = None,
    secret: Annotated[str | None, Form()] = None,
    mfa_code: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=mfa_code, force=True)
    if provider_type not in {"oidc", "oauth2", "saml", "esia", "custom"}:
        raise HTTPException(status_code=400, detail="Некорректный тип провайдера")
    try:
        parsed_config = json.loads(config_json or "{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="config_json должен быть валидным JSON") from exc
    normalized_secret_ref, secret_ciphertext = _secret_storage(secret, secret_ref, purpose="identity-provider")
    provider = IdentityProvider(
        name=name.strip(),
        provider_type=provider_type,
        enabled=enabled,
        published=published,
        environment=environment if environment in {"production", "test", "development"} else "production",
        config=parsed_config,
        secret_ref=normalized_secret_ref,
        secret_ciphertext=secret_ciphertext,
    )
    if is_esia_provider(provider):
        provider.environment = normalize_esia_environment(str(parsed_config.get("environment") or provider.environment))
        provider.config = {**parsed_config, "environment": provider.environment, "protocol": normalize_esia_protocol(str(parsed_config.get("protocol") or "esia_oidc"))}
        ensure_esia_runtime(provider, provider.config)
        ensure_esia_can_be_enabled_or_published(provider, provider.config)
    db.add(provider)
    db.flush()
    _record_admin_config_event(
        db,
        admin=admin,
        entity_type="identity_provider",
        entity_id=provider.id,
        action="admin.provider.create",
        before=None,
        after=_provider_snapshot(provider),
    )
    record_audit(db, action="admin.provider.create", status="success", request=request, actor_user_id=admin.id, metadata={"provider_id": provider.id, "provider_type": provider_type})
    db.commit()
    _flash(request, "Провайдер сохранён. Callback-адаптер внешнего входа уже доступен по /api/v1/federation/{id}/callback.")
    return RedirectResponse("/admin/providers", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/providers/discovery-preview")
async def providers_discovery_preview(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    issuer = str(form.get("issuer") or "").strip()
    discovery_url = str(form.get("discovery_url") or "").strip()
    allowed_endpoint_hosts = str(form.get("allowed_endpoint_hosts") or "")
    if not discovery_url and issuer:
        discovery_url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    if not discovery_url:
        raise HTTPException(status_code=400, detail="Укажите discovery metadata или issuer")
    policy = federation_http_policy({"issuer": issuer, "discovery_url": discovery_url,
                                     "allowed_endpoint_hosts": _hosts_from_text(allowed_endpoint_hosts)})
    metadata = json_request(discovery_url, policy=policy)
    expected_issuer = issuer or str(metadata.get("issuer") or "")
    if expected_issuer and metadata.get("issuer") != expected_issuer:
        raise HTTPException(status_code=400, detail="Issuer metadata не совпадает с указанным issuer")
    endpoints = {
        "issuer": metadata.get("issuer"),
        "authorization_endpoint": metadata.get("authorization_endpoint"),
        "token_endpoint": metadata.get("token_endpoint"),
        "userinfo_endpoint": metadata.get("userinfo_endpoint"),
        "jwks_uri": metadata.get("jwks_uri"),
    }
    for value in endpoints.values():
        if value is not None:
            if not isinstance(value, str):
                raise HTTPException(400, "Внешний endpoint задан некорректно")
            validate_external_url(value, policy)
    jwks_status = "not_configured"
    if isinstance(metadata.get("jwks_uri"), str):
        json_request(str(metadata["jwks_uri"]), policy=policy)
        jwks_status = "success"
    record_audit(
        db,
        action="admin.provider.discovery_preview",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"issuer": endpoints.get("issuer"), "jwks_status": jwks_status},
    )
    db.commit()
    return JSONResponse(
        {
            "endpoints": endpoints,
            "scopes_supported": metadata.get("scopes_supported") or [],
            "claims_supported": _claim_candidates(metadata.get("claims_supported")),
            "response_types_supported": metadata.get("response_types_supported") or [],
            "subject_types_supported": metadata.get("subject_types_supported") or [],
            "id_token_signing_alg_values_supported": metadata.get("id_token_signing_alg_values_supported") or [],
            "jwks_status": jwks_status,
        }
    )


@router.post("/providers/userinfo-preview")
async def providers_userinfo_preview(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    userinfo_endpoint = str(form.get("userinfo_endpoint") or "").strip()
    access_token = str(form.get("access_token") or "").strip()
    auth_scheme = str(form.get("userinfo_auth_scheme") or "Bearer").strip() or "Bearer"
    allowed_endpoint_hosts = str(form.get("allowed_endpoint_hosts") or "")
    if not userinfo_endpoint:
        raise HTTPException(status_code=400, detail="Укажите userinfo endpoint")
    if not access_token:
        raise HTTPException(status_code=400, detail="Для проверки userinfo нужен временный access token провайдера")
    policy = _preview_policy(allowed_endpoint_hosts=allowed_endpoint_hosts)
    claims = json_request(userinfo_endpoint, headers={"Authorization": f"{auth_scheme} {access_token}"}, policy=policy)
    record_audit(
        db,
        action="admin.provider.userinfo_preview",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"userinfo_endpoint": userinfo_endpoint, "claim_count": len(claims)},
    )
    db.commit()
    return JSONResponse({"claims": claims, "claim_keys": _claim_candidates(claims)})


@router.post("/providers/wizard")
async def providers_wizard_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    name: Annotated[str, Form()],
    template: Annotated[str, Form()] = "corporate_oidc",
    issuer: Annotated[str, Form()] = "",
    discovery_url: Annotated[str, Form()] = "",
    authorization_endpoint: Annotated[str, Form()] = "",
    token_endpoint: Annotated[str, Form()] = "",
    userinfo_endpoint: Annotated[str, Form()] = "",
    jwks_uri: Annotated[str, Form()] = "",
    client_id: Annotated[str, Form()] = "",
    scopes: Annotated[str, Form()] = "openid email profile",
    scope_separator: Annotated[str, Form()] = " ",
    redirect_uri: Annotated[str, Form()] = "",
    acr_values: Annotated[str, Form()] = "",
    prompt: Annotated[str, Form()] = "",
    allowed_endpoint_hosts: Annotated[str, Form()] = "",
    token_auth_method: Annotated[str, Form()] = "client_secret_post",
    secret_ref: Annotated[str | None, Form()] = None,
    secret: Annotated[str | None, Form()] = None,
    mfa_code: Annotated[str | None, Form()] = None,
    userinfo_auth_scheme: Annotated[str, Form()] = "Bearer",
    claim_external_id: Annotated[str, Form()] = "sub",
    claim_email: Annotated[str, Form()] = "email",
    claim_email_verified: Annotated[str, Form()] = "email_verified",
    claim_phone: Annotated[str, Form()] = "phone_number",
    claim_phone_verified: Annotated[str, Form()] = "phone_number_verified",
    claim_username: Annotated[str, Form()] = "preferred_username",
    claim_name: Annotated[str, Form()] = "name",
    claim_picture: Annotated[str, Form()] = "picture",
    fetch_userinfo: Annotated[bool, Form()] = False,
    auto_link_verified_email: Annotated[bool, Form()] = False,
    trust_email: Annotated[bool, Form()] = False,
    trust_phone: Annotated[bool, Form()] = False,
    enabled: Annotated[bool, Form()] = False,
    published: Annotated[bool, Form()] = False,
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=mfa_code, force=True)
    provider_type = "oauth2" if template in {"yandex", "vk", "custom_oauth2"} else "oidc"
    config = {
        "issuer": issuer.strip(),
        "client_id": client_id.strip(),
        "scopes": [item.strip() for item in scopes.split() if item.strip()],
        "scope_separator": scope_separator,
        "token_auth_method": token_auth_method,
        "userinfo_auth_scheme": userinfo_auth_scheme,
        "fetch_userinfo": fetch_userinfo,
        "auto_link_verified_email": auto_link_verified_email,
        "trust_email": trust_email,
        "trust_phone": trust_phone,
        "allowed_jws_algorithms": ["RS256"],
        "jwks_cache_ttl_seconds": 3600,
        "http_timeout_seconds": 10,
        "claim_mapping": {},
    }
    claim_mapping = {
        "external_id": claim_external_id,
        "email": claim_email,
        "email_verified": claim_email_verified,
        "phone": claim_phone,
        "phone_verified": claim_phone_verified,
        "username": claim_username,
        "name": claim_name,
        "picture": claim_picture,
    }
    config["claim_mapping"] = {key: value.strip() for key, value in claim_mapping.items() if value.strip()}
    optional_values = {
        "discovery_url": discovery_url,
        "authorization_endpoint": authorization_endpoint,
        "token_endpoint": token_endpoint,
        "userinfo_endpoint": userinfo_endpoint,
        "jwks_uri": jwks_uri,
    }
    config.update({key: value.strip() for key, value in optional_values.items() if value.strip()})
    if redirect_uri.strip():
        config["redirect_uri"] = redirect_uri.strip()
    if acr_values.strip():
        config["acr_values"] = acr_values.strip()
    if prompt.strip():
        config["prompt"] = prompt.strip()
    hosts = _hosts_from_text(allowed_endpoint_hosts)
    if hosts:
        config["allowed_endpoint_hosts"] = hosts
    normalized_secret_ref, secret_ciphertext = _secret_storage(secret, secret_ref, purpose="identity-provider")
    provider = IdentityProvider(
        name=name.strip(),
        provider_type=provider_type,
        enabled=enabled,
        published=published,
        config=config,
        secret_ref=normalized_secret_ref,
        secret_ciphertext=secret_ciphertext,
    )
    db.add(provider)
    db.flush()
    _record_admin_config_event(
        db,
        admin=admin,
        entity_type="identity_provider",
        entity_id=provider.id,
        action="admin.provider.create.wizard",
        before=None,
        after=_provider_snapshot(provider),
    )
    record_audit(
        db,
        action="admin.provider.create.wizard",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"provider_type": provider_type, "template": template},
    )
    db.commit()
    _flash(request, "Провайдер создан через мастер. Запустите проверку metadata/JWKS перед публикацией.")
    return RedirectResponse("/admin/providers", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/providers/saml-wizard")
async def providers_saml_wizard_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    name: Annotated[str, Form()],
    idp_metadata_xml: Annotated[str, Form()] = "",
    idp_entity_id: Annotated[str, Form()] = "",
    idp_sso_url: Annotated[str, Form()] = "",
    idp_slo_url: Annotated[str, Form()] = "",
    idp_x509_certificates: Annotated[str, Form()] = "",
    nameid_format: Annotated[str, Form()] = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    claim_external_id: Annotated[str, Form()] = "",
    claim_email: Annotated[str, Form()] = "email",
    claim_email_verified: Annotated[str, Form()] = "",
    claim_phone: Annotated[str, Form()] = "",
    claim_username: Annotated[str, Form()] = "",
    sign_authn_requests: Annotated[bool, Form()] = False,
    want_response_signed: Annotated[bool, Form()] = True,
    want_assertions_signed: Annotated[bool, Form()] = True,
    want_assertions_encrypted: Annotated[bool, Form()] = False,
    auto_link_verified_email: Annotated[bool, Form()] = False,
    trust_email: Annotated[bool, Form()] = False,
    enabled: Annotated[bool, Form()] = False,
    published: Annotated[bool, Form()] = False,
    mfa_code: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=mfa_code, force=True)
    metadata_config: dict[str, object] = {}
    if idp_metadata_xml.strip():
        metadata_config = parse_saml_metadata(idp_metadata_xml.strip())
    metadata_certificates = metadata_config.get("idp_x509_certificates")
    certificates = _text_lines(idp_x509_certificates) or (
        [str(item) for item in metadata_certificates] if isinstance(metadata_certificates, list) else []
    )
    config = {
        "idp_entity_id": idp_entity_id.strip() or metadata_config.get("idp_entity_id"),
        "idp_sso_url": idp_sso_url.strip() or metadata_config.get("idp_sso_url"),
        "idp_slo_url": idp_slo_url.strip() or metadata_config.get("idp_slo_url"),
        "idp_x509_certificates": certificates,
        "nameid_format": nameid_format.strip(),
        "sign_authn_requests": sign_authn_requests,
        "want_assertions_signed": want_assertions_signed,
        "want_response_signed": want_response_signed,
        "want_assertions_encrypted": want_assertions_encrypted,
        "allowed_clock_skew_seconds": 60,
        "auto_link_verified_email": auto_link_verified_email,
        "trust_email": trust_email,
        "allow_idp_initiated": False,
        "metadata_valid_until": metadata_config.get("metadata_valid_until"),
        "certificate_rollover": [],
        "attribute_mapping": {
            key: value.strip()
            for key, value in {
                "external_id": claim_external_id,
                "email": claim_email,
                "email_verified": claim_email_verified,
                "phone": claim_phone,
                "username": claim_username,
            }.items()
            if value.strip()
        },
    }
    provider = IdentityProvider(
        name=name.strip(),
        provider_type="saml",
        enabled=enabled,
        published=published,
        config=config,
    )
    db.add(provider)
    db.flush()
    provider.config = {
        **config,
        "sp_entity_id": f"{settings.public_base_url}/api/v1/federation/{provider.id}/saml/metadata",
        "sp_acs_url": f"{settings.public_base_url}/api/v1/federation/{provider.id}/saml/acs",
        "sp_metadata_url": f"{settings.public_base_url}/api/v1/federation/{provider.id}/saml/metadata",
    }
    _record_admin_config_event(
        db,
        admin=admin,
        entity_type="identity_provider",
        entity_id=provider.id,
        action="admin.provider.create.saml_wizard",
        before=None,
        after=_provider_snapshot(provider),
    )
    record_audit(
        db,
        action="admin.provider.create.saml_wizard",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"provider_id": provider.id},
    )
    db.commit()
    _flash(request, "SAML-провайдер создан. Передайте SP metadata владельцу IdP и выполните тестовый вход.")
    return RedirectResponse("/admin/providers", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/providers/esia-wizard")
async def providers_esia_wizard_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    name: Annotated[str, Form()] = "ЕСИА",
    protocol: Annotated[str, Form()] = "esia_oidc",
    environment: Annotated[str, Form()] = "test",
    connection_basis: Annotated[str, Form()] = "",
    application_ref: Annotated[str, Form()] = "",
    personal_data_purpose: Annotated[str, Form()] = "",
    personal_data_retention: Annotated[str, Form()] = "",
    rkn_notice_ref: Annotated[str, Form()] = "",
    data_subject_request_procedure: Annotated[str, Form()] = "",
    org_oid: Annotated[str, Form()] = "",
    department: Annotated[str, Form()] = "",
    esia_doc_version: Annotated[str, Form()] = "",
    client_id: Annotated[str, Form()] = "",
    system_mnemonic: Annotated[str, Form()] = "",
    issuer: Annotated[str, Form()] = "",
    authorization_endpoint: Annotated[str, Form()] = "",
    token_endpoint: Annotated[str, Form()] = "",
    userinfo_endpoint: Annotated[str, Form()] = "",
    jwks_uri: Annotated[str, Form()] = "",
    saml_sso_url: Annotated[str, Form()] = "",
    idp_x509_certificates: Annotated[str, Form()] = "",
    redirect_uri: Annotated[str, Form()] = "",
    scopes: Annotated[str, Form()] = "openid",
    requested_claims: Annotated[str, Form()] = "",
    certificate_ref: Annotated[str, Form()] = "",
    private_key_ref: Annotated[str, Form()] = "",
    signature_algorithm: Annotated[str, Form()] = "RS256",
    digest_algorithm: Annotated[str, Form()] = "SHA-256",
    allowed_assurance_levels: Annotated[str, Form()] = "",
    claim_external_id: Annotated[str, Form()] = "sub",
    claim_email: Annotated[str, Form()] = "email",
    claim_email_verified: Annotated[str, Form()] = "email_verified",
    claim_phone: Annotated[str, Form()] = "phone_number",
    claim_phone_verified: Annotated[str, Form()] = "phone_number_verified",
    enabled: Annotated[bool, Form()] = False,
    published: Annotated[bool, Form()] = False,
    mfa_code: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=mfa_code, force=True)
    normalized_protocol = normalize_esia_protocol(protocol)
    normalized_environment = normalize_esia_environment(environment)
    config: dict[str, object] = {
        "protocol": normalized_protocol,
        "environment": normalized_environment,
        "connection_basis": _optional_text(connection_basis),
        "application_ref": _optional_text(application_ref),
        "personal_data_purpose": _optional_text(personal_data_purpose),
        "personal_data_retention": _optional_text(personal_data_retention),
        "rkn_notice_ref": _optional_text(rkn_notice_ref),
        "data_subject_request_procedure": _optional_text(data_subject_request_procedure),
        "org_oid": _optional_text(org_oid),
        "department": _optional_text(department),
        "esia_doc_version": _optional_text(esia_doc_version),
        "client_id": _optional_text(client_id),
        "system_mnemonic": _optional_text(system_mnemonic),
        "issuer": _optional_text(issuer),
        "redirect_uri": _optional_text(redirect_uri),
        "scopes": _text_lines(scopes.replace(" ", "\n")) or ["openid"],
        "requested_claims": _text_lines(requested_claims),
        "certificate_ref": _optional_text(certificate_ref),
        "private_key_ref": _optional_text(private_key_ref),
        "signature_algorithm": _optional_text(signature_algorithm),
        "digest_algorithm": _optional_text(digest_algorithm),
        "allowed_assurance_levels": _text_lines(allowed_assurance_levels),
        "data_minimization_policy": {
            "store_only": ["external_id", "email", "email_verified", "phone", "phone_verified"],
            "blocked_sensitive_claims": ["snils", "passport", "address", "birth_date"],
        },
        "claim_mapping": {
            key: value.strip()
            for key, value in {
                "external_id": claim_external_id,
                "email": claim_email,
                "email_verified": claim_email_verified,
                "phone": claim_phone,
                "phone_verified": claim_phone_verified,
            }.items()
            if value.strip()
        },
        "auto_link_verified_email": False,
        "trust_email": False,
        "trust_phone": False,
        "http_timeout_seconds": 10,
    }
    if normalized_protocol == "esia_oidc":
        config.update(
            {
                "authorization_endpoint": _optional_text(authorization_endpoint),
                "token_endpoint": _optional_text(token_endpoint),
                "userinfo_endpoint": _optional_text(userinfo_endpoint),
                "jwks_uri": _optional_text(jwks_uri),
                "allowed_jws_algorithms": [signature_algorithm.strip() or "RS256"],
                "fetch_userinfo": bool(userinfo_endpoint.strip()),
            }
        )
    else:
        config.update(
            {
                "saml_sso_url": _optional_text(saml_sso_url),
                "idp_x509_certificates": _text_lines(idp_x509_certificates),
                "want_response_signed": True,
                "want_assertions_signed": True,
                "sign_authn_requests": True,
            }
        )
    config = {key: value for key, value in config.items() if value not in (None, "", [])}
    provider = IdentityProvider(
        name=name.strip(),
        provider_type="esia",
        enabled=enabled,
        published=published,
        environment=normalized_environment,
        config=config,
    )
    db.add(provider)
    db.flush()
    provider.config = {**config, "redirect_uri": str(config.get("redirect_uri") or esia_redirect_uri(provider, config))}
    ensure_esia_runtime(provider, provider.config)
    ensure_esia_can_be_enabled_or_published(provider, provider.config)
    _record_admin_config_event(
        db,
        admin=admin,
        entity_type="identity_provider",
        entity_id=provider.id,
        action="admin.provider.create.esia_wizard",
        before=None,
        after=_provider_snapshot(provider),
    )
    record_audit(
        db,
        action="admin.provider.create.esia_wizard",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"provider_id": provider.id, "protocol": normalized_protocol, "environment": normalized_environment},
    )
    db.commit()
    _flash(request, "ЕСИА-провайдер создан. Запустите проверку, выполните тестовый вход и публикуйте только после промышленного согласования.")
    return RedirectResponse("/admin/providers", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/providers/{provider_id}/toggle")
async def providers_toggle(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=str(form.get("mfa_code") or "") or None, force=True)
    provider = db.get(IdentityProvider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Провайдер не найден")
    before = _provider_snapshot(provider)
    provider.enabled = not provider.enabled
    if not provider.enabled:
        provider.published = False
    if provider.enabled and is_esia_provider(provider):
        ensure_esia_runtime(provider)
        ensure_esia_can_be_enabled_or_published(provider)
    _record_admin_config_event(
        db,
        admin=admin,
        entity_type="identity_provider",
        entity_id=provider.id,
        action="admin.provider.toggle",
        before=before,
        after=_provider_snapshot(provider),
    )
    record_audit(
        db,
        action="admin.provider.toggle",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"provider_id": provider.id, "enabled": provider.enabled, "published": provider.published},
    )
    db.commit()
    _flash(request, "Провайдер включён" if provider.enabled else "Провайдер отключён без удаления связей")
    return RedirectResponse("/admin/providers", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/providers/{provider_id}/check")
async def providers_check(
    provider_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=str(form.get("mfa_code") or "") or None, force=True)
    provider = db.get(IdentityProvider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Провайдер не найден")
    provider.last_checked_at = utcnow()
    try:
        if is_esia_provider(provider):
            ensure_esia_runtime(provider)
            status_payload = esia_status(provider)
            config = dict(provider.config or {})
            if config.get("protocol") == "esia_saml":
                saml_config = esia_saml_config(provider)
                saml_metadata_xml(provider, saml_config)
                cert_result = saml_check_cert_expiration(saml_config)
                result = {**status_payload, **cert_result, "sp_metadata_url": f"{settings.public_base_url}/api/v1/federation/{provider.id}/esia/metadata"}
            else:
                metadata = {**_metadata(provider), **esia_oidc_metadata(provider)}
                if metadata.get("jwks_uri"):
                    _jwks(metadata)
                result = {
                    **status_payload,
                    "issuer": metadata.get("issuer"),
                    "authorization_endpoint": metadata.get("authorization_endpoint"),
                    "token_endpoint": metadata.get("token_endpoint"),
                    "userinfo_endpoint": metadata.get("userinfo_endpoint"),
                    "jwks_uri": metadata.get("jwks_uri"),
                }
            readiness = esia_readiness(provider)
            if readiness["warnings"]:
                raise HTTPException(status_code=400, detail={"message": "Конфигурация ЕСИА содержит предупреждения", **readiness})
        elif provider.provider_type == "saml":
            config = saml_provider_config(provider)
            saml_metadata_xml(provider, config)
            cert_result = saml_check_cert_expiration(config)
            result = {
                "idp_entity_id": config.get("idp_entity_id"),
                "idp_sso_url": config.get("idp_sso_url"),
                "sp_metadata_url": saml_sp_metadata_url(provider, config),
                "sp_acs_url": saml_sp_acs_url(provider, config),
                **cert_result,
            }
        else:
            metadata = _metadata(provider)
            if metadata.get("jwks_uri"):
                _jwks(metadata)
            result = {
                "issuer": metadata.get("issuer"),
                "authorization_endpoint": metadata.get("authorization_endpoint"),
                "token_endpoint": metadata.get("token_endpoint"),
                "userinfo_endpoint": metadata.get("userinfo_endpoint"),
                "jwks_uri": metadata.get("jwks_uri"),
            }
        provider.last_success_at = provider.last_checked_at
        db.add(IdentityProviderCheck(provider_id=provider.id, check_type="metadata", status="success", details=result))
        record_audit(db, action="admin.provider.check", status="success", request=request, actor_user_id=admin.id, metadata={"provider_id": provider.id})
        _flash(request, "Проверка провайдера прошла успешно")
    except HTTPException as exc:
        db.add(IdentityProviderCheck(provider_id=provider.id, check_type="metadata", status="failed", details={"detail": exc.detail}))
        record_audit(db, action="admin.provider.check", status="failed", request=request, actor_user_id=admin.id, metadata={"provider_id": provider.id, "detail": exc.detail})
        _flash(request, translate("Проверка не прошла: {reason}", current_locale(request), reason=exc.detail))
    db.commit()
    return RedirectResponse("/admin/providers", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/documents", response_class=HTMLResponse)
def documents_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    profile = merge_document_profile(
        get_setting(
            db,
            "organizational_document_profile",
            DEFAULT_SETTINGS["organizational_document_profile"],
        )
    )
    documents = render_organizational_documents(profile)
    return templates.TemplateResponse(
        request,
        "admin/documents.html",
        {
            "request": request,
            "admin": admin,
            "profile": profile,
            "documents": documents,
            "csrf_token": csrf_token(request),
            "flash": _pop_flash(request),
        },
    )


@router.post("/documents")
async def documents_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(
        request=request,
        db=db,
        admin=admin,
        mfa_code=str(form.get("mfa_code") or "") or None,
        force=True,
    )
    before = merge_document_profile(
        get_setting(
            db,
            "organizational_document_profile",
            DEFAULT_SETTINGS["organizational_document_profile"],
        )
    )
    after = _document_profile_from_form(form)
    set_setting(db, "organizational_document_profile", after)
    _record_admin_config_event(
        db,
        admin=admin,
        entity_type="documents",
        entity_id="organizational_package",
        action="admin.documents.update",
        before=before,
        after=after,
    )
    record_audit(db, action="admin.documents.update", status="success", request=request, actor_user_id=admin.id)
    db.commit()
    _flash(request, "Профиль документов сохранён")
    return RedirectResponse("/admin/documents", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/documents/{slug}.md", response_class=PlainTextResponse)
def documents_download(
    slug: str,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    profile = get_setting(
        db,
        "organizational_document_profile",
        DEFAULT_SETTINGS["organizational_document_profile"],
    )
    document = document_by_slug(profile, slug)
    if document is None:
        raise HTTPException(status_code=404, detail="Документ не найден")
    return PlainTextResponse(
        document["body"],
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{document["filename"]}"'},
    )


@router.get("/documents/archive.zip")
def documents_archive(
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    profile = get_setting(
        db,
        "organizational_document_profile",
        DEFAULT_SETTINGS["organizational_document_profile"],
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for document in render_organizational_documents(profile):
            archive.writestr(document["filename"], document["body"])
    return Response(
        buffer.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="istrust-organizational-docs.zip"'},
    )


@router.get("/settings", response_class=HTMLResponse)
def settings_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    current = {key: get_setting(db, key, value) for key, value in DEFAULT_SETTINGS.items()}
    enabled_methods = set(current.get("enabled_auth_methods", []))
    return templates.TemplateResponse(
        request,
        "admin/settings.html",
        {
            "request": request,
            "admin": admin,
            "csrf_token": csrf_token(request),
            "current": current,
            "flash": _pop_flash(request),
            "available_methods": DEFAULT_SETTINGS["enabled_auth_methods"],
            "method_groups": ui_copy.grouped_auth_method_cards(
                enabled_methods, _auth_method_readiness(db, enabled_methods)
            ),
        },
    )


@router.get("/auth-methods", response_class=HTMLResponse)
def auth_methods_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    current = {key: get_setting(db, key, value) for key, value in DEFAULT_SETTINGS.items()}
    enabled_methods = set(current.get("enabled_auth_methods", []))
    return templates.TemplateResponse(
        request,
        "admin/auth_methods.html",
        {
            "request": request,
            "admin": admin,
            "csrf_token": csrf_token(request),
            "current": current,
            "method_groups": ui_copy.grouped_auth_method_cards(
                enabled_methods, _auth_method_readiness(db, enabled_methods)
            ),
            "flash": _pop_flash(request),
        },
    )



@router.post("/auth-methods")
async def auth_methods_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    previous = get_setting(db, "enabled_auth_methods", DEFAULT_SETTINGS["enabled_auth_methods"])
    methods = list(dict.fromkeys(str(value) for value in form.getlist("enabled_auth_methods")))
    if set(methods) - (set(ui_copy.AUTH_METHODS) | set(previous)):
        raise HTTPException(status_code=400, detail="Неизвестный способ входа")
    _require_provider_change_mfa(request=request, db=db, admin=admin,
                                mfa_code=str(form.get("mfa_code") or ""), force=True)
    set_setting(db, "enabled_auth_methods", methods)
    _record_admin_config_event(db, admin=admin, entity_type="settings", entity_id="global",
                               action="admin.settings.update",
                               before={"enabled_auth_methods": previous},
                               after={"enabled_auth_methods": methods})
    record_audit(db, action="admin.settings.update", status="success", request=request, actor_user_id=admin.id)
    db.commit()
    _flash(request, "Способы входа сохранены")
    destination = "/admin/auth-methods"
    if form.get("return_to") == "start":
        return_client = db.get(ClientApplication, str(form.get("return_client") or "")) if form.get("return_client") else None
        parameters = {"step": "methods", **({"client": return_client.id} if return_client else {})}
        destination = "/admin/start?" + urlencode(parameters) + "#step-panel-methods"
    return RedirectResponse(destination, status_code=303)


@router.post("/settings")
async def settings_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin,
                                 mfa_code=str(form.get("mfa_code") or "") or None, force=True)
    lock_webauthn_policy(db, shared=False)
    current_settings = {key: get_setting(db, key, value) for key, value in DEFAULT_SETTINGS.items()}
    previous_policy = current_settings["webauthn_policy"]
    try:
        max_credentials = int(str(form.get("webauthn_max_credentials_per_user") or "10"))
    except ValueError:
        max_credentials = 10
    new_webauthn_policy = {
        "rp_id": str(form.get("webauthn_rp_id") or previous_policy.get("rp_id") or
                     DEFAULT_SETTINGS["webauthn_policy"]["rp_id"]).strip(),
        "rp_name": str(form.get("webauthn_rp_name") or "").strip() or settings.app_name,
        "allowed_origins": (_text_list(form.get("webauthn_allowed_origins"))
                            if "webauthn_allowed_origins" in form else previous_policy.get("allowed_origins")),
        "require_user_verification": form.get("webauthn_require_user_verification") == "on",
        "resident_key_policy": str(form.get("webauthn_resident_key_policy") or "preferred"),
        "attestation_policy": str(form.get("webauthn_attestation_policy") or "none"),
        "allowed_aaguids": [item.lower() for item in _text_list(form.get("webauthn_allowed_aaguids"))],
        "blocked_aaguids": [item.lower() for item in _text_list(form.get("webauthn_blocked_aaguids"))],
        "allow_passwordless": form.get("webauthn_allow_passwordless") == "on",
        "allow_synced_passkeys": form.get("webauthn_allow_synced_passkeys") == "on",
        "max_credentials_per_user": max(1, min(50, max_credentials)),
        "challenge_ttl_seconds": 300,
    }
    if not any(key.startswith("webauthn_") for key in form):
        new_webauthn_policy = dict(previous_policy)
    elif "webauthn_form" not in form:
        # Partial clients send only the fields they intend to change. The
        # complete browser form also conveys unchecked HTML switches by omission.
        new_webauthn_policy = {
            **previous_policy, **{k: value for k, value in new_webauthn_policy.items() if "webauthn_" + k in form}
        }
    if "webauthn_allowed_origins" in form and not new_webauthn_policy["allowed_origins"]:
        raise HTTPException(400, "Укажите разрешённый адрес для ключей входа.")
    try:
        next_rp, _ = policy_origins(new_webauthn_policy)
    except TrustConfigurationError as exc:
        raise HTTPException(400, "Проверьте домен и адреса для ключей входа.") from exc
    previous_rp = str(previous_policy.get("rp_id") or DEFAULT_SETTINGS["webauthn_policy"]["rp_id"]).lower()
    if next_rp.lower() != previous_rp and db.scalar(select(MfaFactor.id).where(
            MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True)).limit(1)):
        raise HTTPException(409, "Смена домена требует переноса зарегистрированных ключей входа.")
    try:
        backup_code_count = int(str(form.get("backup_code_count") or "10"))
    except ValueError:
        backup_code_count = 10
    try:
        backup_code_ttl_days = int(str(form.get("backup_code_ttl_days") or "365"))
    except ValueError:
        backup_code_ttl_days = 365
    try:
        backup_code_low_warning = int(str(form.get("backup_code_low_remaining_warning") or "3"))
    except ValueError:
        backup_code_low_warning = 3
    new_backup_code_policy = {
        "enabled": form.get("backup_codes_enabled") == "on",
        "count": max(1, min(50, backup_code_count)),
        "ttl_days": max(1, min(3650, backup_code_ttl_days)),
        "low_remaining_warning": max(0, min(50, backup_code_low_warning)),
        "require_on_mfa_enable": form.get("backup_codes_require_on_mfa_enable") == "on",
        "allow_admin_login": form.get("backup_codes_allow_admin_login") == "on",
    }
    try:
        delayed_apply_minutes = int(str(form.get("dangerous_delayed_apply_minutes") or "30"))
    except ValueError:
        delayed_apply_minutes = 30
    new_dangerous_policy = {
        "require_qualified_signature": form.get("dangerous_require_qualified_signature") == "on",
        "require_two_admins": form.get("dangerous_require_two_admins") == "on",
        "require_delayed_apply": form.get("dangerous_require_delayed_apply") == "on",
        "delayed_apply_minutes": max(1, min(10080, delayed_apply_minutes)),
    }
    methods = form.getlist("enabled_auth_methods")
    try:
        retention = int(str(form.get("audit_retention_days") or "365"))
    except ValueError:
        retention = 365
    try:
        access_token_ttl_minutes = int(str(form.get("access_token_ttl_minutes") or "15"))
    except ValueError:
        access_token_ttl_minutes = 15
    try:
        refresh_token_ttl_days = int(str(form.get("refresh_token_ttl_days") or "30"))
    except ValueError:
        refresh_token_ttl_days = 30
    new_token_policy = {
        "access_token_ttl_minutes": max(1, min(1440, access_token_ttl_minutes)),
        "refresh_token_ttl_days": max(1, min(365, refresh_token_ttl_days)),
    }
    new_settings = {
        "allow_registration": form.get("allow_registration") == "on",
        "require_personal_data_consent": form.get("require_personal_data_consent") == "on",
        "admin_require_mfa": form.get("admin_require_mfa") == "on",
        "token_lifetime_policy": new_token_policy,
        "webauthn_policy": new_webauthn_policy,
        "backup_code_policy": new_backup_code_policy,
        "dangerous_operation_policy": new_dangerous_policy,
        "enabled_auth_methods": methods,
        "audit_retention_days": max(30, retention),
    }
    for key, value in new_settings.items():
        set_setting(db, key, value)
    _record_admin_config_event(
        db,
        admin=admin,
        entity_type="settings",
        entity_id="global",
        action="admin.settings.update",
        before=cast(dict[str, object], _json_safe(current_settings)),
        after=cast(dict[str, object], _json_safe({**current_settings, **new_settings})),
    )
    record_audit(db, action="admin.settings.update", status="success", request=request, actor_user_id=admin.id)
    db.commit()
    _flash(request, "Настройки сохранены")
    return RedirectResponse("/admin/settings", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/crypto", response_class=HTMLResponse)
def crypto_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    profiles = db.execute(select(CryptoProfile).order_by(CryptoProfile.created_at.desc())).scalars().all()
    signed_operations = db.execute(select(SignedOperation).order_by(SignedOperation.created_at.desc()).limit(100)).scalars().all()
    ranked_checks = select(CryptoProviderCheck.id, func.row_number().over(
        partition_by=CryptoProviderCheck.profile_id,
        order_by=(CryptoProviderCheck.checked_at.desc(), CryptoProviderCheck.id.desc()),
    ).label("rank")).subquery()
    last_checks = {row.profile_id: row for row in db.scalars(select(CryptoProviderCheck).join(
        ranked_checks, ranked_checks.c.id == CryptoProviderCheck.id,
    ).where(ranked_checks.c.rank == 1)).all()}
    return templates.TemplateResponse(
        request,
        "admin/crypto.html",
        {
            "request": request,
            "admin": admin,
            "profiles": profiles,
            "signed_operations": signed_operations,
            "last_checks": last_checks,
            "check_details": {row.id: normalize_metadata(row.details) for row in last_checks.values()},
            "signing_key_id": signing_key_id_for_display(),
            "observations": crypto_observations(settings),
            "observations_configured": bool(settings.crypto_observations_file),
            "mldsa_configured": bool(settings.jwt_mldsa_profile_file),
            "user_mldsa_configured": bool(settings.jwt_user_mldsa_profile_file),
            "profile_types": sorted(CRYPTO_PROFILE_TYPES),
            "environments": sorted(CRYPTO_ENVIRONMENTS),
            "csrf_token": csrf_token(request),
            "flash": _pop_flash(request),
        },
    )


@router.post("/crypto/profiles")
async def crypto_profiles_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    name: Annotated[str, Form()],
    profile_type: Annotated[str, Form()],
    provider_name: Annotated[str, Form()],
    certification_info: Annotated[str | None, Form()] = None,
    key_ref: Annotated[str | None, Form()] = None,
    certificate_ref: Annotated[str | None, Form()] = None,
    environment: Annotated[str, Form()] = "production",
    expires_at: Annotated[str | None, Form()] = None,
    config_json: Annotated[str, Form()] = "{}",
    enabled: Annotated[bool, Form()] = False,
    mfa_code: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(request=request, db=db, admin=admin, mfa_code=mfa_code, force=True)
    try:
        config = json.loads(config_json or "{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="config_json должен быть валидным JSON") from exc
    profile = CryptoProfile(
        name=name.strip(),
        profile_type=profile_type,
        provider_name=provider_name.strip(),
        certification_info=_optional_text(certification_info),
        key_ref=_optional_text(key_ref),
        certificate_ref=_optional_text(certificate_ref),
        enabled=enabled,
        environment=environment,
        expires_at=_optional_datetime(expires_at),
        config=config,
    )
    if profile.enabled:
        raise HTTPException(status_code=409, detail="Сначала сохраните профиль и запишите успешную проверку СКЗИ")
    validate_crypto_profile(profile)
    db.add(profile)
    record_audit(
        db,
        action="admin.crypto.profile.create",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"profile_type": profile.profile_type, "environment": profile.environment},
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Криптопрофиль с таким именем и окружением уже существует") from exc
    _flash(request, "Криптопрофиль создан")
    return RedirectResponse("/admin/crypto", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/crypto/profiles/{profile_id}/toggle")
async def crypto_profile_toggle(
    profile_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    _require_provider_change_mfa(
        request=request,
        db=db,
        admin=admin,
        mfa_code=str(form.get("mfa_code") or "") or None,
        force=True,
    )
    profile = db.get(CryptoProfile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Криптопрофиль не найден")
    validate_crypto_profile(profile)
    next_enabled = not profile.enabled
    if next_enabled:
        validate_crypto_profile_enable_requirements(profile)
        ensure_crypto_profile_has_successful_check(db, profile)
    profile.enabled = next_enabled
    record_audit(
        db,
        action="admin.crypto.profile.toggle",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"profile_id": profile.id, "enabled": profile.enabled},
    )
    db.commit()
    _flash(request, "Статус криптопрофиля изменён")
    return RedirectResponse("/admin/crypto", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/crypto/profiles/{profile_id}/checks")
async def crypto_profile_check_post(
    profile_id: str,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
):
    form = await request.form()
    verify_csrf(request, form)
    profile = db.get(CryptoProfile, profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Криптопрофиль не найден")
    validate_crypto_profile(profile)
    check_type = str(form.get("check_type") or "provider_status")
    status_value = str(form.get("status") or "manual").strip() or "manual"
    details_text = str(form.get("details_json") or "{}")
    try:
        details = json.loads(details_text)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="details_json должен быть валидным JSON") from exc
    record_crypto_provider_check(db, profile=profile, check_type=check_type, status_value=status_value, details=details)
    record_audit(
        db,
        action="admin.crypto.profile.check",
        status="success",
        request=request,
        actor_user_id=admin.id,
        metadata={"profile_id": profile.id, "check_type": check_type, "check_status": status_value},
    )
    db.commit()
    _flash(request, "Результат проверки СКЗИ записан")
    return RedirectResponse("/admin/crypto", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/audit", response_class=HTMLResponse)
def audit_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    action: Annotated[str | None, Query()] = None,
    actor: Annotated[str | None, Query()] = None,
    since: Annotated[str | None, Query()] = None,
    until: Annotated[str | None, Query()] = None,
):
    since_time, until_time = _optional_datetime(since), _optional_datetime(until)
    events = load_audit_events(db, status_filter=status_filter, action=action,
                              actor=actor, since=since_time, until=until_time, limit=300)
    filters = {"status": status_filter or "", "action": action or "", "actor": actor or "",
               "since": since_time.isoformat() if since_time else "", "until": until_time.isoformat() if until_time else ""}
    failed_count = sum(1 for event in events if event.status == "failed")
    admin_count = sum(1 for event in events if event.action.startswith("admin."))
    actor_ids = {event.actor_user_id for event in events if event.actor_user_id}
    actor_labels = {actor_id: email or username or actor_id for actor_id, email, username in db.execute(
        select(User.id, User.email, User.username).where(User.id.in_(actor_ids))
    ).all()}
    return templates.TemplateResponse(
        request,
        "admin/audit.html",
        {
            "request": request,
            "admin": admin,
            "events": events,
            "failed_count": failed_count,
            "admin_count": admin_count,
            "filters": filters,
            "event_metadata": {event.id: normalize_metadata(event.metadata_json) for event in events},
            "event_actors": actor_labels,
            "export_url": "/admin/audit/export?" + urlencode({key: value for key, value in filters.items() if value}),
            "flash": _pop_flash(request),
        },
    )

@router.get("/audit/export", name="audit_export")
def audit_export(
    db: Annotated[Session, Depends(get_db)],
    admin: Annotated[User, Depends(get_current_admin)],
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    action: Annotated[str | None, Query()] = None,
    actor: Annotated[str | None, Query()] = None,
    since: Annotated[datetime | None, Query()] = None,
    until: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_AUDIT_EXPORT_EVENTS)] = MAX_AUDIT_EXPORT_EVENTS,
) -> StreamingResponse:
    """Отдать ограниченную выборку аудита для внешнего коллектора."""
    events = load_audit_events(
        db,
        status_filter=status_filter,
        action=action,
        actor=actor,
        since=since,
        until=until,
        limit=limit,
    )
    return StreamingResponse(
        audit_export_lines(events),
        media_type="application/x-ndjson",
        headers={
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": 'attachment; filename="audit.ndjson"',
        },
    )
