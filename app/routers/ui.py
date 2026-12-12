from __future__ import annotations









from time import time
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.backup_codes import active_backup_code_count, backup_code_policy, backup_code_status, generate_backup_code_set, revoke_unused_backup_codes
from app.operator_runtime import component
from app.ui_presentation import public_interface_context
from app.config import get_settings
from app.csrf import csrf_token, verify_csrf
from app.db import get_db
from app.localization import configure_templates, current_locale
from app.models import AuditEvent, ExternalIdentity, ExternalIdentityEvent, IdentityProvider, MfaFactor, OneTimeToken, RefreshToken, User
from app.routers import auth as auth_api
from app.schemas import MfaTotpConfirmRequest, WebAuthnCredentialUpdateRequest, WebAuthnRegisterOptionsRequest, WebAuthnRegisterVerifyRequest
from app.services.credential_digests import token_digests
from app.security import PasswordPolicyError, decrypt_secret, encrypt_secret, normalize_email, normalize_phone, utcnow
from app.services.password_assignment import new_password_hash
from app.services.login_policy import authenticate_password
from app.services import federation_identity, mfa_writes
from app.services.mfa_notifications import notify_mfa_factor_changed
from app.services.recovery import NEUTRAL_RECOVERY_MESSAGE, confirm_password_reset, request_email_verification, request_magic_link, request_otp, request_password_reset
from app.services.registration import RegistrationInput, auth_method_enabled, create_implicit_account, register_user
from app.services import registration_documents
from app.services.registration_ownership import confirm_email_owner, separate_subject, validate_target
from app.settings_store import get_setting
from app.services.ui_identity import clear_hosted_state, close_hosted_identity, complete_hosted_login, current_user, find_user_by_identifier, reauth_ok
from app.services.ui_step_up import WINDOW_SECONDS, available_methods, confirmation_url, enforce_confirmation, has_confirmation, verify_local_method
from app.services.ui_navigation import no_store, render_message, safe_next
from app.services.ui_options import AuthOptions, render_auth_options
from app.services.ui_login_mfa import (
    PendingMfaLogin,
    backup_login_available,
    cancel_pending_login,
    pending_mfa_login,
    verify_mfa_login,
)
from app.services.login_presentation import prepare_login_presentation
from app.services.device_sessions import revoke_other_sessions, revoke_session
from app.services.device_session_presentation import session_page
from app.services.account_presentation import browser_description
from app.services import profile_changes
from app.services.profile_changes import ContactField
from app import ui_copy

router = APIRouter(prefix="/ui", tags=["user-ui"])
templates = Jinja2Templates(directory="app/templates", context_processors=[public_interface_context])
configure_templates(templates)
templates.env.globals["copy"] = ui_copy
templates.env.globals["browser_description"] = browser_description
settings = get_settings()

# Совместимый фасад сохраняет прежние имена для маршрутов и интеграционных
# monkeypatch-тестов. Предметные операции находятся в типизированных сервисах.
def _safe_next(value: str | None, default: str = "/ui/profile") -> str:
    return safe_next(value, default)


def _no_store(response: HTMLResponse) -> HTMLResponse:
    return no_store(response)



def _public_form_error(exc: Exception) -> str:
    if isinstance(exc, HTTPException) and isinstance(exc.detail, str):
        return ui_copy.human_error(exc.detail)
    if isinstance(exc, PasswordPolicyError):
        return str(exc)
    return ui_copy.human_error(None)


def _message(request: Request, title: str, message: str, *, status_code: int = 200) -> HTMLResponse:
    return render_message(request, templates, title, message, status_code=status_code)


def _render_auth_options(db: Session) -> AuthOptions:
    return render_auth_options(db)


def _find_user_by_identifier(db: Session, identifier: str) -> User | None:
    return find_user_by_identifier(db, identifier)


def _current_user(request: Request, db: Session) -> User | RedirectResponse:
    user = current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    if user.must_change_password and request.url.path != "/ui/security/password":
        return RedirectResponse("/ui/security/password", status_code=status.HTTP_303_SEE_OTHER)
    request.state.step_up_confirmed = has_confirmation(db, request, user)
    return user


def _reauth_ok(db: Session, user: User, current_password: str | None, mfa_code: str | None, request: Request) -> bool:
    return reauth_ok(db, user, current_password, mfa_code, request=request)


def _notify_mfa_factor_changed(db: Session, user: User, action_text: str, request: Request | None = None) -> None:
    notify_mfa_factor_changed(
        user, action_text, db=db, language=current_locale(request)
    )


@router.get("/login", response_class=HTMLResponse)
def login_get(request: Request, db: Annotated[Session, Depends(get_db)], next: Annotated[str | None, Query()] = None,
              context: Annotated[str | None, Query()] = None, method: Annotated[str, Query()] = "",
              attempt: Annotated[str | None, Query()] = None):
    regional = component("regional")
    if regional is not None:
        response = regional.login_entry(request, db, next, context, method, attempt)
        if response is not None:
            return response

    from app.routers.hosted_login import entry_form, expired_form
    from app.services.ui_auth_context import create_auth_context, load_auth_context, continuation
    if request.session.pop("logged_out", False) and not context and not next:
        return _message(request, "Вы вышли из {provider_name}", "Чтобы продолжить, войдите снова. На общем устройстве закройте окно браузера.")
    if auth_method_enabled(db, "email_otp") and method not in {"password", "passkey"}:
        try:
            return entry_form(request, db, context=context, next_path=next)
        except HTTPException as exc:
            return expired_form(request, exc)
    identifier = ""
    try:
        if attempt:
            from app.services.hosted_email_login import load_email_login
            row = load_email_login(db, request, attempt)
            identifier, next = ("" if row.extra.get("hide_destination") else row.destination), row.extra.get("next")
        if context:
            next = continuation(load_auth_context(db, request, context))
        else:
            context = create_auth_context(db, request, next_path=next)
        prepare_login_presentation(request, db, next, form_height=840)
    except HTTPException as exc:
        return expired_form(request, exc)
    cancel_pending_login(request, db)
    db.commit()
    return _no_store(templates.TemplateResponse(
        request,
        "ui/login_passkey.html" if method == "passkey" and auth_method_enabled(db, "webauthn_passkeys_adapter") else "ui/login.html",
        {
            "request": request,
            "csrf_token": csrf_token(request),
            "next": _safe_next(next),
            "context": context, "identifier": identifier,
            "error": None,
            **_render_auth_options(db),
        },
    ))


@router.post("/login")
async def login_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    identifier: Annotated[str, Form()],
    password: Annotated[str, Form()],
    next: Annotated[str, Form()] = "/ui/profile",
    context: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    cancel_pending_login(request, db)
    next = _safe_next(next)

    oauth = None
    try:
        if context:
            from app.services.ui_auth_context import load_auth_context, continuation
            login_context = load_auth_context(db, request, context)
            next = continuation(login_context)
            oauth = login_context.extra.get("oauth")
        prepare_login_presentation(request, db, next, form_height=840)
    except HTTPException as exc:
        from app.routers.hosted_login import expired_form
        return expired_form(request, exc)
    options = _render_auth_options(db)
    user = _find_user_by_identifier(db, identifier)

    denial = authenticate_password(db, user, password)
    if denial or user is None:
        record_audit(db, action="ui.login", status="failed", request=request, actor_user_id=user.id if user else None)
        db.commit()
        regional = component("regional")
        headers = regional.password_retry_headers(request, oauth, next) if regional is not None else {}
        return _no_store(templates.TemplateResponse(
            request,
            "ui/login.html",
            {"request": request, "csrf_token": csrf_token(request), "next": next, "context": context, "identifier": identifier, "error": "Неверные учётные данные", **options},
            status_code=401, headers=headers,
        ))
    location = complete_hosted_login(request, db, user, next, first_factor="password")
    if location == "/ui/login/mfa":
        db.commit()
        return no_store(RedirectResponse(location, status_code=303))
    record_audit(db, action="ui.login", status="success", request=request, actor_user_id=user.id)
    db.commit()
    return no_store(RedirectResponse(location, status_code=status.HTTP_303_SEE_OTHER))



def _mfa_form(
    request: Request, db: Session, pending: PendingMfaLogin, method: str,
    *, error: str | None = None, status_code: int = 200,
) -> HTMLResponse:
    backup_available = backup_login_available(db, pending.user)
    from app.routers.hosted_passkey import passkey_available
    has_passkey = passkey_available(db, pending.user.id)
    has_totp = db.scalar(select(MfaFactor.id).where(
        MfaFactor.user_id == pending.user.id, MfaFactor.factor_type == "totp", MfaFactor.confirmed.is_(True),
    )) is not None
    methods = {"totp": has_totp, "passkey": has_passkey, "backup": backup_available}
    selected_method = method if methods.get(method) else next((key for key in ("totp", "passkey", "backup") if methods[key]), "totp")
    prepare_login_presentation(request, db, pending.challenge.extra.get("next"), compact=True,
                               show_services=False)
    return _no_store(templates.TemplateResponse(
        request, "ui/login_mfa.html",
        {
            "request": request, "csrf_token": csrf_token(request),
            "method": selected_method, "totp_available": has_totp,
            "backup_available": backup_available,
            "passkey_available": has_passkey, "context": "", "mfa_passkey": True,
            "account_email": pending.user.email or pending.user.username or "",
            "next": _safe_next(pending.challenge.extra.get("next")), "error": error,
        },
        status_code=status_code,
    ))


def _expired_mfa_login(request: Request, db: Session) -> HTMLResponse:
    if auth_method_enabled(db, "email_otp"):
        from app.routers.hosted_login import entry_form
        token = request.session.get("login_mfa_challenge")
        row = db.scalar(select(OneTimeToken).where(
            OneTimeToken.purpose == "ui_mfa_login", OneTimeToken.token_hash.in_(token_digests(token)),
        )) if isinstance(token, str) else None
        next_path = _safe_next(row.extra.get("next")) if row else "/ui/profile"
        cancel_pending_login(request, db)
        return entry_form(request, db, context=None, next_path=next_path,
                          error="Попытка входа завершена. Начните вход заново.", status_code=401)
    cancel_pending_login(request, db)
    db.commit()
    return _no_store(templates.TemplateResponse(
        request, "ui/login.html",
        {
            "request": request, "csrf_token": csrf_token(request),
            "next": "/oauth/authorize" if request.session.get("oauth_request") else "/ui/profile",
            "error": "Проверка входа завершена. Введите логин и пароль ещё раз.",
            **_render_auth_options(db),
        },
        status_code=401,
    ))


@router.get("/login/mfa", response_class=HTMLResponse)
def login_mfa_get(
    request: Request, db: Annotated[Session, Depends(get_db)],
    method: Annotated[str, Query()] = "totp",
):
    pending = pending_mfa_login(request, db)
    if pending is None:
        return _expired_mfa_login(request, db)
    return _mfa_form(request, db, pending, method)


@router.post("/login/mfa")
async def login_mfa_post(
    request: Request, db: Annotated[Session, Depends(get_db)],
    code: Annotated[str, Form()] = "", method: Annotated[str, Form()] = "totp",
):
    verify_csrf(request, await request.form())
    pending = pending_mfa_login(request, db)
    if pending is None:
        return _expired_mfa_login(request, db)
    from app.services.oauth_authorization import authorization_from_next
    authorization_from_next(db, _safe_next(pending.challenge.extra.get("next")))
    if not verify_mfa_login(request, db, pending, code, method):
        db.commit()
        if pending.challenge.consumed_at:
            return _expired_mfa_login(request, db)
        error = (
            "Резервный код не подошёл. Попробуйте другой неиспользованный код."
            if method == "backup" else "Код не подошёл. Введите текущий код из приложения."
        )
        return _mfa_form(request, db, pending, method, error=error, status_code=401)
    user = pending.user
    next_path = _safe_next(pending.challenge.extra.get("next"))
    location = complete_hosted_login(request, db, user, next_path, mfa_verified=True)
    record_audit(db, action="ui.login", status="success", request=request, actor_user_id=user.id)
    db.commit()
    return no_store(RedirectResponse(
        location, status_code=303,
    ))


@router.get("/logout")
def logout(request: Request, db: Annotated[Session, Depends(get_db)]):

    from app.services.device_sessions import lock_owner
    identity = request.session.get("user_id")
    if isinstance(identity, str):
        lock_owner(db, identity)
    close_hosted_identity(request, db)
    db.commit()
    clear_hosted_state(request)
    request.session["logged_out"] = True
    return RedirectResponse("/ui/login", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/register", response_class=HTMLResponse)
def register_get(request: Request, db: Annotated[Session, Depends(get_db)], next: Annotated[str | None, Query()] = None, client_id: Annotated[str | None, Query()] = None,
                 legacy: Annotated[bool, Query()] = False):
    if not get_setting(db, "allow_registration", True):
        return RedirectResponse("/ui/login?" + urlencode({"next": _safe_next(next)}), 303)
    regional = component("regional")
    if regional is not None:
        response = regional.registration_entry(request, next, client_id)
        if response is not None:
            return response
    if auth_method_enabled(db, "email_otp") and not legacy:
        return RedirectResponse("/ui/login?" + urlencode({"next": _safe_next(next)}), 303)
    documents = registration_documents.for_registration(db)
    return templates.TemplateResponse(
        request,
        "ui/register.html",
        {"request": request, "csrf_token": csrf_token(request), "next": _safe_next(next), "client_id": client_id,
         "error": None, "documents": documents, "documents_version": registration_documents.version(documents),
         "document_links": registration_documents.document_links(current_locale(request)), **_render_auth_options(db)},
    )


@router.post("/register", response_class=HTMLResponse)
async def register_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    email: Annotated[str | None, Form()] = None,
    phone: Annotated[str | None, Form()] = None,
    username: Annotated[str | None, Form()] = None,
    display_name: Annotated[str | None, Form()] = None,
    password: Annotated[str, Form()] = "",
    password_confirm: Annotated[str, Form()] = "",
    consent_personal_data: Annotated[str | None, Form()] = None,
    documents_version: Annotated[str | None, Form(max_length=64)] = None,
    client_id: Annotated[str | None, Form()] = None,
    next: Annotated[str, Form()] = "/ui/profile",
):
    form = await request.form()
    verify_csrf(request, form)
    if not get_setting(db, "allow_registration", True):
        return _message(request, "Регистрация", "Регистрация сейчас недоступна", status_code=400)
    documents = registration_documents.for_registration(db)
    options: dict[str, object] = {**_render_auth_options(db), "documents": documents,
                                  "documents_version": registration_documents.version(documents),
                                  "document_links": registration_documents.document_links(current_locale(request))}
    if password != password_confirm:
        return templates.TemplateResponse(request, "ui/register.html", {"request": request, "csrf_token": csrf_token(request), "next": _safe_next(next), "client_id": client_id, "error": "Пароли не совпадают", **options}, status_code=400)
    try:
        register_user(
            db,
            RegistrationInput(
                email=email or None,
                phone=phone or None,
                username=username or None,
                display_name=display_name,
                password=password,
                client_id=client_id,
                consent_personal_data=consent_personal_data in {"yes", "on", "true", "1"},
                documents_version=documents_version,
            ),
            request,
            audit_action="ui.register",
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        return templates.TemplateResponse(request, "ui/register.html", {"request": request, "csrf_token": csrf_token(request), "next": _safe_next(next), "client_id": client_id, "error": _public_form_error(exc), **options}, status_code=exc.status_code if isinstance(exc, (HTTPException, PasswordPolicyError)) else 400)
    if email:
        return _message(request, "Проверьте почту", "Если адрес доступен для регистрации, мы отправили письмо со ссылкой. Если у вас уже есть аккаунт, войдите в него.")
    return _message(request, "Учётная запись создана", "Проверьте email, если подтверждение требуется. После этого можно войти.")


@router.get("/recovery", response_class=HTMLResponse)
def recovery_get(request: Request, db: Annotated[Session, Depends(get_db)], next: Annotated[str | None, Query()] = None):
    prepare_login_presentation(request, db, next, compact=True, show_services=False)
    return templates.TemplateResponse(request, "ui/recovery.html", {"request": request, "csrf_token": csrf_token(request), "next": _safe_next(next), "message": None, "error": None, **_render_auth_options(db)})


@router.post("/recovery", response_class=HTMLResponse)
async def recovery_post(request: Request, db: Annotated[Session, Depends(get_db)], channel: Annotated[str, Form()] = "password", destination: Annotated[str, Form()] = "", next: Annotated[str, Form()] = "/ui/profile"):
    form = await request.form()
    verify_csrf(request, form)
    next = _safe_next(next)
    try:
        if channel == "backup":
            pending = pending_mfa_login(request, db)
            if pending is None:
                cancel_pending_login(request, db)
                db.commit()
            return RedirectResponse("/ui/login/mfa?method=backup" if pending and backup_login_available(db, pending.user) else "/ui/login?" + urlencode({"next": next}), status_code=303)
        if channel == "magic":
            message = request_magic_link(db, destination, request, client_id=None, redirect_to=next, audit_action="ui.magic_link.request")
        elif channel == "email_verification":
            message = request_email_verification(
                db,
                destination,
                request,
                audit_action="ui.email.verification.request",
            )
        elif channel in {"email_otp", "sms_otp"}:
            request_otp(db, destination=destination, channel="email" if channel == "email_otp" else "sms", client_id=None, request=request, audit_action=f"ui.otp.{channel}.request")
            db.commit()
            params = urlencode(
                {
                    "channel": "email" if channel == "email_otp" else "sms",
                    "destination": destination,
                    "next": next,
                }
            )
            return RedirectResponse(f"/ui/otp?{params}", status_code=status.HTTP_303_SEE_OTHER)
        else:
            message = request_password_reset(db, destination, request, audit_action="ui.password_reset.request")
        db.commit()
    except Exception:
        db.rollback()
        message = NEUTRAL_RECOVERY_MESSAGE
    return templates.TemplateResponse(request, "ui/recovery.html", {"request": request, "csrf_token": csrf_token(request), "next": next, "message": message, "error": None, **_render_auth_options(db)})


@router.get("/magic-request", response_class=HTMLResponse)
def magic_request_get(request: Request, next: Annotated[str | None, Query()] = None):
    return templates.TemplateResponse(request, "ui/magic_request.html", {"request": request, "csrf_token": csrf_token(request), "next": _safe_next(next), "message": None})


@router.post("/magic-request", response_class=HTMLResponse)
async def magic_request_post(request: Request, db: Annotated[Session, Depends(get_db)], email: Annotated[str, Form()], next: Annotated[str, Form()] = "/ui/profile"):
    form = await request.form()
    verify_csrf(request, form)
    message = request_magic_link(db, email, request, client_id=None, redirect_to=_safe_next(next), audit_action="ui.magic_link.request")
    db.commit()
    return templates.TemplateResponse(request, "ui/magic_request.html", {"request": request, "csrf_token": csrf_token(request), "next": _safe_next(next), "message": message})


@router.get("/otp", response_class=HTMLResponse)
def otp_get(request: Request, channel: Annotated[str, Query()] = "email", destination: Annotated[str | None, Query()] = None, next: Annotated[str | None, Query()] = None):
    return _no_store(templates.TemplateResponse(request, "ui/otp.html", {"request": request, "csrf_token": csrf_token(request), "channel": channel, "destination": destination or "", "next": _safe_next(next), "message": None, "error": None}))


@router.post("/otp/request", response_class=HTMLResponse)
async def otp_request_post(request: Request, db: Annotated[Session, Depends(get_db)], channel: Annotated[str, Form()] = "email", destination: Annotated[str, Form()] = "", next: Annotated[str, Form()] = "/ui/profile"):
    form = await request.form()
    verify_csrf(request, form)
    result = request_otp(db, destination=destination, channel=channel, client_id=None, request=request, audit_action=f"ui.otp.{channel}.request")
    db.commit()
    return _no_store(templates.TemplateResponse(request, "ui/otp.html", {"request": request, "csrf_token": csrf_token(request), "channel": result.channel, "destination": result.destination, "next": _safe_next(next), "message": result.status, "error": None}))


@router.post("/otp/confirm", response_class=HTMLResponse)
async def otp_confirm_post(request: Request, db: Annotated[Session, Depends(get_db)], channel: Annotated[str, Form()] = "email", destination: Annotated[str, Form()] = "", code: Annotated[str, Form()] = "", next: Annotated[str, Form()] = "/ui/profile"):
    form = await request.form()
    verify_csrf(request, form)
    normalized = normalize_email(destination) if channel == "email" else normalize_phone(destination)
    if not auth_method_enabled(db, "email_otp" if channel == "email" else "sms_otp"):
        raise HTTPException(403, "Этот способ входа сейчас недоступен")
    from app.services.otp_attempts import UI_ATTEMPT, consume_attempt
    selector = form.get("attempt_id", request.session.get(UI_ATTEMPT))
    row = consume_attempt(
        db, request, channel=channel, destination=normalized or "", code=code,
        client_id=None, attempt_id=selector if isinstance(selector, str) else None, browser=True,
    )
    if not row:
        db.commit()
        return _no_store(templates.TemplateResponse(request, "ui/otp.html", {"request": request, "csrf_token": csrf_token(request), "channel": channel, "destination": destination, "next": _safe_next(next), "message": None, "error": "Код не принят. Проверьте его или запросите новый."}, status_code=400))
    if request.session.get(UI_ATTEMPT) == selector:
        request.session.pop(UI_ATTEMPT, None)
    if channel == "email":
        user = db.execute(select(User).where(User.normalized_email == normalized)).scalar_one_or_none()
        validate_target(row, user)
        if not user or separate_subject(db, request, user):
            if not get_setting(db, "allow_registration", True):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Регистрация сейчас недоступна")
            from app.services.hosted_email_login import adopt_email_proof
            attempt = adopt_email_proof(db, request, row, _safe_next(next))
            db.commit()
            return no_store(RedirectResponse("/ui/login/email?" + urlencode({"attempt": attempt}), 303))
        user = confirm_email_owner(db, request, user, row)
    else:
        user = db.execute(select(User).where(User.phone == normalized)).scalar_one_or_none()
        if not user:
            if not get_setting(db, "allow_registration", True):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Регистрация сейчас недоступна")
            user = create_implicit_account(db, User(phone=normalized, phone_verified=True, email_verified=True),
                                           language=current_locale(request))
        user.phone_verified = True
    location = complete_hosted_login(request, db, user, _safe_next(next),
                                     first_factor="email_otp" if channel == "email" else "sms_otp")
    record_audit(db, action=f"ui.otp.{channel}.confirm", status="success", request=request, actor_user_id=user.id)
    db.commit()
    return no_store(RedirectResponse(location, status_code=status.HTTP_303_SEE_OTHER))



@router.get("", response_class=HTMLResponse)
@router.get("/", response_class=HTMLResponse, include_in_schema=False)
def services_get(request: Request, db: Annotated[Session, Depends(get_db)]):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    from app.services.account_presentation import account_security, account_services
    return _no_store(templates.TemplateResponse(request, "ui/services.html", {
        "request": request, "user": user, "services": account_services(db, user), **account_security(db, user),
        "services_notice": request.session.pop("services_notice", None),
    }))




def _service_access_page(request: Request, db: Session, user: User, service, *, error=None, status_code=200):
    from app.services.account_presentation import service_access_details

    return no_store(templates.TemplateResponse(request, "ui/service_access.html", {
        "user": user, "service": service, **service_access_details(db, user, service),
        "csrf_token": csrf_token(request), "error": error,
    }, status_code=status_code))


@router.get("/services/{service_id}/access", response_class=HTMLResponse)
def service_access_get(request: Request, db: Annotated[Session, Depends(get_db)], service_id: str):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    from app.services.user_consents import owned_service
    return _service_access_page(request, db, user, owned_service(db, user, service_id))


@router.post("/services/{service_id}/revoke", response_class=HTMLResponse)
async def service_revoke_post(request: Request, db: Annotated[Session, Depends(get_db)], service_id: str,
                              current_password: Annotated[str, Form()] = "", mfa_code: Annotated[str, Form()] = ""):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    verify_csrf(request, await request.form())
    from app.services.user_consents import owned_service, revoke_consent
    service = owned_service(db, user, service_id)
    if not reauth_ok(db, user, current_password, mfa_code, request=request):
        return _service_access_page(request, db, user, service,
            error="Подтвердите действие паролем или кодом из приложения.", status_code=403)
    revoke_consent(db, user, service, request)
    db.commit()
    request.session["services_notice"] = "Доступ отозван"
    return no_store(RedirectResponse("/ui", status_code=303))




_DRAFT_BYTES = {"name": 400, "username": 64, "email": 320, "phone": 32}


def _confirm_profile_edit(request: Request, user: User, field: str, value: str) -> RedirectResponse:
    """Carry a single bounded profile field across C05, never the submitted form."""
    request.session.pop("profile_email_draft", None)
    request.session.pop("profile_draft", None)
    if len(value.encode("utf-8")) <= _DRAFT_BYTES[field]:
        request.session["profile_draft"] = {
            "field": field, "owner": user.id, "expires": time() + WINDOW_SECONDS,
            "value": encrypt_secret(value, purpose="contact-draft"),
        }
    return no_store(RedirectResponse(confirmation_url(f"/ui/profile?edit={field}"), status_code=303))


def _take_profile_draft(request: Request, user: User, field: str | None) -> str | None:
    draft = request.session.pop("profile_draft", None)
    # An email editor opened before this deployment had its own session key.
    legacy_email = request.session.pop("profile_email_draft", None)
    if draft is None and legacy_email:
        draft = {**legacy_email, "field": "email"}
    if not draft or draft["field"] != field or draft["owner"] != user.id or draft["expires"] <= time():
        return None
    try:
        return decrypt_secret(draft["value"], purpose="contact-draft")
    except ValueError:
        return None



def _profile_page(request: Request, db: Session, user: User, *, edit_name=False, error=None,
                  name_value=None, edit_field=None, contact_value=None, username_value=None, resume_edit=False, status_code=200):
    email_methods: tuple[str, ...] = ()
    if edit_field == "email" and not request.state.step_up_confirmed:
        email_methods = available_methods(db, user)
    events = db.execute(select(AuditEvent).where(AuditEvent.actor_user_id == user.id).order_by(AuditEvent.created_at.desc()).limit(8)).scalars().all()
    return _no_store(templates.TemplateResponse(request, "ui/profile.html", {
        "request": request, "user": user, "events": events, "csrf_token": csrf_token(request),
        "edit_name": edit_name, "profile_error": error, "resume_edit": resume_edit,
        "edit_field": edit_field, "contact_value": contact_value, "email_methods": email_methods,
        "username_value": user.username if username_value is None else username_value,
        "email_pending": profile_changes.pending_contact(db, user, "email", request),
        "phone_pending": profile_changes.pending_contact(db, user, "phone", request),
        "sms_enabled": auth_method_enabled(db, "sms_otp"),
        "name_value": user.display_name if name_value is None else name_value,
        "profile_notice": request.session.pop("profile_notice", None),
    }, status_code=status_code))


@router.get("/profile", response_class=HTMLResponse)
def profile(request: Request, db: Annotated[Session, Depends(get_db)], edit: Annotated[str | None, Query()] = None):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    draft = _take_profile_draft(request, user, edit)
    return _profile_page(request, db, user, edit_name=edit == "name", resume_edit=draft is not None,
                         name_value=draft if edit == "name" else None,
                         username_value=draft if edit == "username" else None,
                         contact_value=draft if edit in {"email", "phone"} else None,
                         edit_field=edit if edit in {"email", "phone", "username"} else None)



@router.post("/profile/name", response_class=HTMLResponse)
async def profile_name_post(request: Request, db: Annotated[Session, Depends(get_db)],
                            display_name: Annotated[str, Form()] = "",
                            current_password: Annotated[str, Form()] = "",
                            mfa_code: Annotated[str, Form()] = ""):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    form = await request.form()
    verify_csrf(request, form)
    if form.get("choose_proof") or (not request.state.step_up_confirmed and not (current_password or mfa_code)):
        return _confirm_profile_edit(request, user, "name", display_name)
    if not reauth_ok(db, user, current_password, mfa_code, request=request):
        return _profile_page(request, db, user, edit_name=True, name_value=display_name,
                             error="Подтвердите действие паролем или кодом из приложения.", status_code=403)
    from app.services.account_profile import change_display_name
    try:
        change_display_name(db, user, display_name, request)
    except HTTPException as exc:
        return _profile_page(request, db, user, edit_name=True, name_value=display_name,
                             error=exc.detail, status_code=exc.status_code)
    db.commit()
    request.session["profile_notice"] = "Имя сохранено"
    return no_store(RedirectResponse("/ui/profile", status_code=303))



def _confirmed_profile_owner(request: Request, db: Session, user: User, field: str) -> User:
    from app.services.device_sessions import lock_owner
    from app.services.ui_step_up import require_confirmation
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(403, "Пользователь не найден")
    if response := require_confirmation(db, request, owner, f"/ui/profile?edit={field}"):
        raise HTTPException(303, headers={"Location": response.headers["location"], "Cache-Control": "no-store"})
    return owner


def _profile_saved(request: Request, notice: str) -> RedirectResponse:
    request.session["profile_notice"] = notice
    return no_store(RedirectResponse("/ui/profile", status_code=303))


@router.post("/profile/username", response_class=HTMLResponse)
async def profile_username_post(request: Request, db: Annotated[Session, Depends(get_db)],
                                username: Annotated[str, Form()] = ""):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    form = await request.form()
    verify_csrf(request, form)
    if form.get("choose_proof") or not request.state.step_up_confirmed:
        return _confirm_profile_edit(request, user, "username", username)
    user = _confirmed_profile_owner(request, db, user, "username")
    from app.services.account_profile import change_username
    try:
        change_username(db, user, username, request)
        db.commit()
    except (HTTPException, IntegrityError) as exc:
        db.rollback()
        return _profile_page(request, db, user, edit_field="username", username_value=username,
            error=exc.detail if isinstance(exc, HTTPException) else "Один из идентификаторов уже используется",
            status_code=exc.status_code if isinstance(exc, HTTPException) else 409)
    return _profile_saved(request, "Логин сохранён")



def _email_request_proof(request: Request, db: Session, user: User, address: str, password: str):
    from app.services.device_sessions import lock_owner
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(403, "Пользователь не найден")
    try:
        valid = verify_local_method(db, request, owner, "password", password)
    except HTTPException as exc:
        response = _profile_page(request, db, user, edit_field="email", contact_value=address,
                                 error=exc.detail, status_code=exc.status_code)
        response.headers.update(exc.headers or {})
        return response
    db.commit()
    if not valid:
        return _profile_page(request, db, user, edit_field="email", contact_value=address,
                             error="Пароль не принят. Попробуйте ещё раз.", status_code=403)
    request.state.step_up_confirmed = True
    return None


@router.post("/profile/{field}/request", response_class=HTMLResponse)
async def profile_contact_request(request: Request, db: Annotated[Session, Depends(get_db)], field: ContactField):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    form = await request.form()
    verify_csrf(request, form)
    value = str(form.get(field, ""))
    password = str(form.get("current_password", "")) if field == "email" else ""
    if form.get("choose_proof") or (not request.state.step_up_confirmed and not password):
        return _confirm_profile_edit(request, user, field, value)
    if field == "email" and not request.state.step_up_confirmed:
        if response := _email_request_proof(request, db, user, value, password):
            return response
    user = _confirmed_profile_owner(request, db, user, field)
    try:
        result = profile_changes.request_contact_change(db, user, field, value, request)
        db.commit()
    except (HTTPException, IntegrityError, ValueError) as exc:
        db.rollback()
        code = exc.status_code if isinstance(exc, HTTPException) else 503
        response = _profile_page(request, db, user, edit_field=field, contact_value=value, status_code=code,
            error=exc.detail if isinstance(exc, HTTPException) else "Не удалось начать подтверждение. Попробуйте позже.")
        if isinstance(exc, HTTPException) and exc.headers:
            response.headers.update(exc.headers)
        return response
    request.session[f"profile_{field}_pending"] = result.pending.id
    if field == "email":
        request.session.pop(profile_changes.EMAIL_PROOF_KEY, None)
    if result.error:
        return _profile_page(request, db, user, edit_field=field, contact_value=value,
                             error=result.error, status_code=503)
    return no_store(RedirectResponse(f"/ui/profile?edit={field}", status_code=303))


@router.get("/profile/email/verify", response_class=HTMLResponse)
def profile_email_verify(request: Request, db: Annotated[Session, Depends(get_db)],
                         token: Annotated[str, Query()] = ""):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        if token:
            return no_store(RedirectResponse("/ui/profile/email/verify", status_code=303))
        return _message(request, "Подтверждение новой почты",
            "Войдите в свой аккаунт, затем снова откройте ссылку из письма.", status_code=401)
    try:
        profile_changes.accept_email_link(db, user, token, request)
    except HTTPException as exc:
        if token:
            return no_store(RedirectResponse("/ui/profile/email/verify", status_code=303))
        return _profile_page(request, db, user, edit_field="email", error=exc.detail, status_code=exc.status_code)
    return no_store(RedirectResponse("/ui/profile?edit=email", status_code=303))


@router.post("/profile/{field}/confirm", response_class=HTMLResponse)
async def profile_contact_confirm(request: Request, db: Annotated[Session, Depends(get_db)], field: ContactField,
                                  attempt_id: Annotated[str, Form()] = "", code: Annotated[str, Form()] = ""):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    verify_csrf(request, await request.form())
    user = _confirmed_profile_owner(request, db, user, field)
    try:
        if field == "email":
            profile_changes.confirm_email_change(db, user, attempt_id, request)
        elif not profile_changes.confirm_phone_change(db, user, attempt_id, code, request):
            db.commit()
            return _profile_page(request, db, user, edit_field=field, status_code=400,
                error="Код не принят. Проверьте его или запросите новый.")
        db.commit()
    except (HTTPException, IntegrityError) as exc:
        db.rollback()
        if isinstance(exc, HTTPException):
            return _profile_page(request, db, user, edit_field=field, error=exc.detail, status_code=exc.status_code)
        column = "normalized_email" if field == "email" else "phone"
        if (getattr(getattr(exc.orig, "diag", None), "constraint_name", None) == f"uq_users_{column}"
                or str(exc.orig) == f"UNIQUE constraint failed: users.{column}"):
            return _profile_page(request, db, user, edit_field=field, error=profile_changes.contact_conflict(field),
                                 status_code=409)
        return _profile_page(request, db, user, edit_field=field, status_code=503,
                             error="Не удалось сохранить изменение. Попробуйте позже.")
    profile_changes.clear_pending(request, field, attempt_id)
    return _profile_saved(request, "Почта сохранена" if field == "email" else "Телефон сохранён")


@router.post("/profile/contact/cancel", response_class=HTMLResponse)
async def profile_contact_cancel(request: Request, db: Annotated[Session, Depends(get_db)],
                                 attempt_id: Annotated[str, Form()] = ""):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    verify_csrf(request, await request.form())
    field = profile_changes.cancel_contact_change(db, user, attempt_id, request)
    db.commit()
    profile_changes.clear_pending(request, field, attempt_id)
    return no_store(RedirectResponse("/ui/profile", status_code=303))


@router.get("/security", response_class=HTMLResponse)
def security_overview(request: Request, db: Annotated[Session, Depends(get_db)]):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    return _security_page(request, db, user)



def _security_page(request: Request, db: Session, user: User, *, error=None, status_code=200):
    from app.services.account_presentation import account_security
    from app.services.mfa_policy import mfa_readiness
    return no_store(templates.TemplateResponse(request, "ui/security.html", {
        "request": request, "user": user, "csrf_token": csrf_token(request),
        "mfa_readiness": mfa_readiness(db, user), "security_error": error,
        "security_notice": request.session.pop("security_notice", None), **account_security(db, user),
    }, status_code=status_code))


@router.post("/security/mfa-required", response_class=HTMLResponse)
async def mfa_required_post(request: Request, db: Annotated[Session, Depends(get_db)],
                            enabled: Annotated[str, Form()] = ""):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    verify_csrf(request, await request.form())
    if enabled not in {"yes", "no"}:
        return _security_page(request, db, user, error="Некорректное состояние второго шага.", status_code=400)
    from app.services.mfa_policy import set_mfa_required
    try:
        set_mfa_required(db, request, user, enabled == "yes")
        db.commit()
    except HTTPException as exc:
        if exc.status_code == 303:
            raise
        db.rollback()
        return _security_page(request, db, user, error=exc.detail, status_code=exc.status_code)
    request.session["security_notice"] = "Второй шаг включён" if enabled == "yes" else "Второй шаг выключен"
    return no_store(RedirectResponse("/ui/security", status_code=303))


@router.get("/security/password", response_class=HTMLResponse)
def password_get(request: Request, db: Annotated[Session, Depends(get_db)]):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    return templates.TemplateResponse(request, "ui/password.html", {"request": request, "user": user, "csrf_token": csrf_token(request), "error": None, "message": None})


@router.post("/security/password", response_class=HTMLResponse)
async def password_post(request: Request, db: Annotated[Session, Depends(get_db)], new_password: Annotated[str, Form()], new_password_confirm: Annotated[str, Form()], current_password: Annotated[str, Form()] = ""):
    form = await request.form()
    verify_csrf(request, form)
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user

    if not current_password:
        enforce_confirmation(db, request, user)
    error = None
    try:
        if new_password != new_password_confirm:
            raise HTTPException(400, "Новые пароли не совпадают")
        if current_password and not _reauth_ok(db, user, current_password, None, request):
            raise HTTPException(400, "Текущий пароль указан неверно")
        user.password_hash = new_password_hash(new_password, email=user.normalized_email, username=user.username)
        user.must_change_password = False
        user.failed_login_count = 0
        for token in db.execute(select(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))).scalars():
            token.revoked_at = utcnow()
        record_audit(db, action="ui.password_change", status="success", request=request, actor_user_id=user.id)
        db.commit()
        if request.session.get("first_login_next"):
            return RedirectResponse(_safe_next(request.session.pop("first_login_next")), status_code=status.HTTP_303_SEE_OTHER)
        return templates.TemplateResponse(request, "ui/password.html", {"request": request, "user": user, "csrf_token": csrf_token(request), "error": None, "message": "Пароль изменён. Сохранённые входы на других устройствах отозваны."})
    except Exception as exc:
        db.rollback()
        error = _public_form_error(exc)
        return templates.TemplateResponse(request, "ui/password.html", {"request": request, "user": user, "csrf_token": csrf_token(request), "error": error, "message": None}, status_code=exc.status_code if isinstance(exc, PasswordPolicyError) else 400)


@router.get("/security/totp", response_class=HTMLResponse)
def totp_get(request: Request, db: Annotated[Session, Depends(get_db)], confirm: Annotated[str, Query(max_length=64)] = ""):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    factors = db.execute(select(MfaFactor).where(MfaFactor.user_id == user.id, MfaFactor.factor_type == "totp").order_by(MfaFactor.created_at.desc())).scalars().all()
    pending = next((factor for factor in factors if factor.id == confirm and not factor.confirmed), None)
    if confirm and pending is None:
        raise HTTPException(404, "Фактор MFA не найден")
    return _no_store(templates.TemplateResponse(request, "ui/totp.html", {"request": request, "user": user, "csrf_token": csrf_token(request), "factors": factors, "setup": None, "backup_codes": None, "error": None, "pending_factor_id": pending.id if pending else None}))


@router.post("/security/totp/setup", response_class=HTMLResponse)
async def totp_setup_post(request: Request, db: Annotated[Session, Depends(get_db)]):
    form = await request.form()
    verify_csrf(request, form)
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    if not auth_method_enabled(db, "totp"):
        factors = db.execute(
            select(MfaFactor)
            .where(MfaFactor.user_id == user.id, MfaFactor.factor_type == "totp")
            .order_by(MfaFactor.created_at.desc())
        ).scalars().all()
        return _no_store(
            templates.TemplateResponse(
                request,
                "ui/totp.html",
                {
                    "request": request,
                    "user": user,
                    "csrf_token": csrf_token(request),
                    "factors": factors,
                    "setup": None,
                    "backup_codes": None,
                    "error": "TOTP сейчас недоступен. Обратитесь к администратору сервиса.",
                },
                status_code=403,
            )
        )
    mfa_writes.authorize_enrollment(db, request, user)

    from app.services.totp_setup import begin_totp_setup
    from app.services.totp_qr import provisioning_qr
    fresh = begin_totp_setup(db, user, binding=mfa_writes.enrollment_binding(request))
    record_audit(db, action="ui.mfa.totp.setup", status="success", request=request, actor_user_id=user.id)
    db.commit()
    policy = backup_code_policy(db)
    setup = {"factor_id": fresh.factor.id, "secret": fresh.secret, "provisioning_uri": fresh.provisioning_uri,
        "qr": provisioning_qr(fresh.provisioning_uri), "account_caption": fresh.account_caption,
        "backup_expected": policy.enabled and policy.require_on_mfa_enable and active_backup_code_count(db, user.id) == 0}
    return _no_store(templates.TemplateResponse(request, "ui/totp.html", {"request": request, "user": user, "csrf_token": csrf_token(request), "factors": [fresh.factor], "setup": setup, "backup_codes": None, "error": None}))


@router.post("/security/totp/confirm", response_class=HTMLResponse)
async def totp_confirm_post(request: Request, db: Annotated[Session, Depends(get_db)], factor_id: Annotated[str, Form()], code: Annotated[str, Form()]):
    form = await request.form()
    verify_csrf(request, form)
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    mfa_writes.authorize_enrollment(db, request, user)
    try:
        result = auth_api.totp_confirm(MfaTotpConfirmRequest(factor_id=factor_id, code=code), request, user, db)
        record_audit(db, action="ui.mfa.totp.confirm", status="success", request=request, actor_user_id=user.id)
        db.commit()
        _notify_mfa_factor_changed(db, user, "включён TOTP", request)
        codes = getattr(result, "backup_codes", []) or []
        return _no_store(templates.TemplateResponse(request, "ui/totp.html", {"request": request, "user": user, "csrf_token": csrf_token(request), "factors": user.mfa_factors, "setup": None, "backup_codes": codes, "error": None}))
    except Exception as exc:
        db.rollback()
        factors = db.execute(select(MfaFactor).where(MfaFactor.user_id == user.id, MfaFactor.factor_type == "totp").order_by(MfaFactor.created_at.desc())).scalars().all()
        pending = next((factor for factor in factors if factor.id == factor_id and not factor.confirmed), None)
        error = "Неверный MFA-код" if isinstance(exc, ValidationError) else _public_form_error(exc)
        return _no_store(templates.TemplateResponse(request, "ui/totp.html", {"request": request, "user": user, "csrf_token": csrf_token(request), "factors": factors, "setup": None, "backup_codes": None, "error": error, "pending_factor_id": pending.id if pending else None}, status_code=400))


@router.post("/security/totp/revoke", response_class=HTMLResponse)
async def totp_revoke_post(request: Request, db: Annotated[Session, Depends(get_db)], factor_id: Annotated[str, Form()], current_password: Annotated[str | None, Form()] = None, mfa_code: Annotated[str | None, Form()] = None):
    form = await request.form()
    verify_csrf(request, form)
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    from app.services.device_sessions import lock_owner
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(401, "Требуется вход")
    user = owner
    factor = db.execute(select(MfaFactor).where(MfaFactor.id == factor_id, MfaFactor.user_id == user.id,
        MfaFactor.factor_type == "totp").with_for_update().execution_options(populate_existing=True)).scalar_one_or_none()
    if not factor or not _reauth_ok(db, user, current_password, mfa_code, request):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Требуется повторное подтверждение")
    mfa_writes.check_removal(db, user, factor)
    factor.confirmed = False
    factor.secret_ciphertext = None
    factor.credential = {}
    record_audit(db, action="ui.mfa.totp.revoke", status="success", request=request, actor_user_id=user.id)
    db.commit()
    _notify_mfa_factor_changed(db, user, "отключён TOTP", request)
    return RedirectResponse("/ui/security/totp", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/security/backup-codes", response_class=HTMLResponse)
def backup_codes_get(request: Request, db: Annotated[Session, Depends(get_db)]):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    return _no_store(templates.TemplateResponse(request, "ui/backup_codes.html", {"request": request, "user": user, "csrf_token": csrf_token(request), "status": backup_code_status(db, user.id), "codes": None, "error": None}))


@router.post("/security/backup-codes/generate", response_class=HTMLResponse)
async def backup_codes_generate_post(request: Request, db: Annotated[Session, Depends(get_db)], current_password: Annotated[str | None, Form()] = None, mfa_code: Annotated[str | None, Form()] = None):
    form = await request.form()
    verify_csrf(request, form)
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    if not backup_code_policy(db).enabled or not _reauth_ok(db, user, current_password, mfa_code, request):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Требуется повторное подтверждение")
    generated = generate_backup_code_set(db, user.id)
    record_audit(db, action="ui.mfa.backup_codes.generate", status="success", request=request, actor_user_id=user.id, metadata={"set_id": generated.set_id, "count": len(generated.codes)})
    db.commit()
    return _no_store(templates.TemplateResponse(request, "ui/backup_codes.html", {"request": request, "user": user, "csrf_token": csrf_token(request), "status": backup_code_status(db, user.id), "codes": generated.codes, "expires_at": generated.expires_at, "error": None}))


@router.post("/security/backup-codes/revoke", response_class=HTMLResponse)
async def backup_codes_revoke_post(request: Request, db: Annotated[Session, Depends(get_db)], current_password: Annotated[str | None, Form()] = None, mfa_code: Annotated[str | None, Form()] = None):
    form = await request.form()
    verify_csrf(request, form)
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    if not _reauth_ok(db, user, current_password, mfa_code, request):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Требуется повторное подтверждение")
    revoked_count = revoke_unused_backup_codes(db, user.id)
    record_audit(db, action="ui.mfa.backup_codes.revoke", status="success", request=request, actor_user_id=user.id, metadata={"revoked_count": revoked_count})
    db.commit()
    return RedirectResponse("/ui/security/backup-codes", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/security/passkeys", response_class=HTMLResponse)
def passkeys_get(request: Request, db: Annotated[Session, Depends(get_db)]):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    factors = db.execute(select(MfaFactor).where(MfaFactor.user_id == user.id, MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True)).order_by(MfaFactor.created_at.desc())).scalars().all()
    return templates.TemplateResponse(request, "ui/passkeys.html", {"request": request, "user": user, "csrf_token": csrf_token(request), "factors": factors, "enabled": auth_method_enabled(db, "webauthn_passkeys_adapter")})


@router.post("/security/passkeys/options")
async def passkeys_options_post(request: Request, db: Annotated[Session, Depends(get_db)]):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Требуется вход")
    verify_csrf(request, {"csrf_token": request.headers.get("x-csrf-token", "")})
    mfa_writes.authorize_enrollment(db, request, user, json_response=True)
    data = await request.json()
    response = auth_api.webauthn_register_options(WebAuthnRegisterOptionsRequest(name=data.get("name")), request, user, db)
    return JSONResponse(response.model_dump())


@router.post("/security/passkeys/verify")
async def passkeys_verify_post(request: Request, db: Annotated[Session, Depends(get_db)]):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Требуется вход")
    verify_csrf(request, {"csrf_token": request.headers.get("x-csrf-token", "")})
    mfa_writes.authorize_enrollment(db, request, user, json_response=True)
    data = await request.json()
    response = auth_api.webauthn_register_verify(WebAuthnRegisterVerifyRequest(**data), request, user, db)
    return JSONResponse(response.model_dump(mode="json"))


@router.post("/security/passkeys/{factor_id}/rename", response_class=HTMLResponse)
async def passkeys_rename_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    factor_id: str,
    name: Annotated[str, Form()],
    current_password: Annotated[str | None, Form()] = None,
    mfa_code: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    if not _reauth_ok(db, user, current_password, mfa_code, request):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Требуется повторное подтверждение")
    auth_api.webauthn_credential_update(factor_id, WebAuthnCredentialUpdateRequest(name=name), request, user, db)
    return RedirectResponse("/ui/security/passkeys", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/security/passkeys/{factor_id}/revoke", response_class=HTMLResponse)
async def passkeys_revoke_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    factor_id: str,
    current_password: Annotated[str | None, Form()] = None,
    mfa_code: Annotated[str | None, Form()] = None,
):
    form = await request.form()
    verify_csrf(request, form)
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    if not _reauth_ok(db, user, current_password, mfa_code, request):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Требуется повторное подтверждение")
    auth_api.webauthn_credential_delete(factor_id, request, user, db)
    return RedirectResponse("/ui/security/passkeys", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/linked-identities", response_class=HTMLResponse)
def linked_identities_get(request: Request, db: Annotated[Session, Depends(get_db)]):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    identities = db.execute(select(ExternalIdentity, IdentityProvider).join(IdentityProvider, IdentityProvider.id == ExternalIdentity.provider_id).where(ExternalIdentity.user_id == user.id).order_by(ExternalIdentity.created_at.desc())).all()
    providers = db.scalars(select(IdentityProvider).where(IdentityProvider.enabled.is_(True),
        IdentityProvider.published.is_(True), IdentityProvider.provider_type.in_(("oidc", "oauth2", "custom"))
    ).order_by(IdentityProvider.name)).all()
    current_ids = {row.id for row, provider in identities if federation_identity.current_binding(provider, row)}
    held_providers = {provider.id for row, provider in identities if row.id not in current_ids}
    linked_ids = {provider.id for row, provider in identities if row.id in current_ids} - held_providers
    return templates.TemplateResponse(request, "ui/linked_identities.html", {"request": request, "user": user,
        "csrf_token": csrf_token(request), "identities": identities, "providers": providers,
        "linked_ids": linked_ids, "current_ids": current_ids})


@router.post("/linked-identities/{provider_id}/link/start")
async def linked_identity_start(request: Request, db: Annotated[Session, Depends(get_db)], provider_id: str):
    form = await request.form()
    verify_csrf(request, form)
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    from app.routers.federation import _start_link
    from app.services.federation_link import browser_link_proof

    return _start_link(provider_id, request, db, user, "/ui/linked-identities", browser_link_proof(db, request, user))


@router.post("/linked-identities/{identity_id}/unlink")
async def linked_identity_unlink(request: Request, db: Annotated[Session, Depends(get_db)], identity_id: str):
    form = await request.form()
    verify_csrf(request, form)
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    enforce_confirmation(db, request, user)
    identity = federation_identity.removable_identity(db, user.id, identity_id)
    db.delete(identity)
    db.add(ExternalIdentityEvent(provider_id=identity.provider_id, identity_id=identity.id, user_id=user.id, event_type="unlink", status="success", metadata_json={"surface": "ui"}))
    record_audit(db, action="ui.external_identity.unlink", status="success", request=request, actor_user_id=user.id, metadata={"identity_id": identity.id})
    db.commit()
    return RedirectResponse("/ui/linked-identities", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/sessions", response_class=HTMLResponse)

def sessions_get(request: Request, db: Annotated[Session, Depends(get_db)],
                 page: Annotated[int, Query(ge=1, le=10000)] = 1, history: bool = False):
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    view = session_page(db, user, request.state.user_session_id, page=page, history=history)
    return no_store(templates.TemplateResponse(request, "ui/sessions.html", {
        "user": user, "csrf_token": csrf_token(request), "sessions_notice": request.session.pop("sessions_notice", None), **view}))


@router.post("/sessions/revoke-others")
async def sessions_revoke_others(request: Request, db: Annotated[Session, Depends(get_db)]):
    verify_csrf(request, await request.form())
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    enforce_confirmation(db, request, user)
    count = revoke_other_sessions(db, request, user)
    db.commit()
    request.session["sessions_notice"] = {"count": count}
    return no_store(RedirectResponse("/ui/sessions", status_code=303))


@router.post("/sessions/{session_id}/revoke")
async def sessions_revoke_one(request: Request, session_id: str, db: Annotated[Session, Depends(get_db)]):
    verify_csrf(request, await request.form())
    user = _current_user(request, db)
    if isinstance(user, RedirectResponse):
        return user
    enforce_confirmation(db, request, user)
    current = revoke_session(db, request, user, session_id)
    db.commit()
    if current:
        clear_hosted_state(request)
        return no_store(RedirectResponse("/ui/login", status_code=303))
    request.session["sessions_notice"] = {"count": 1}
    return no_store(RedirectResponse("/ui/sessions", status_code=303))


@router.get("/verify-email", response_class=HTMLResponse)
def verify_email_ui(request: Request, db: Annotated[Session, Depends(get_db)], token: Annotated[str, Query()]):
    row = auth_api._consume_one_time_token(db, "email_verify", token)
    user = db.get(User, row.user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Пользователь не найден")
    user = confirm_email_owner(db, request, user, row)
    record_audit(db, action="ui.email.verify", status="success", request=request, actor_user_id=user.id)
    db.commit()
    return _message(request, "Email подтверждён", "Теперь можно войти.")


@router.get("/magic", response_class=HTMLResponse)
def magic_ui(request: Request, db: Annotated[Session, Depends(get_db)], token: Annotated[str, Query()]):
    if not auth_method_enabled(db, "magic_link"):
        raise HTTPException(403, "Этот способ входа сейчас недоступен")
    row = auth_api._consume_one_time_token(db, "magic_link", token)
    user = db.get(User, row.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Пользователь не найден")
    user = confirm_email_owner(db, request, user, row)
    location = complete_hosted_login(
        request, db, user, _safe_next(str(row.extra.get("redirect_to") or "/ui/profile")),
        first_factor="magic_link",
    )
    record_audit(db, action="ui.magic.login", status="success", request=request, actor_user_id=user.id)
    db.commit()
    return no_store(RedirectResponse(location, status_code=status.HTTP_303_SEE_OTHER))


@router.get("/reset-password", response_class=HTMLResponse)
def reset_password_get(request: Request, token: Annotated[str, Query()]):
    return _no_store(templates.TemplateResponse(request, "ui/reset_password.html", {"request": request, "csrf_token": csrf_token(request), "token": token, "error": None, "password_min_length": settings.password_min_length}))


@router.post("/reset-password", response_class=HTMLResponse)
async def reset_password_post(request: Request, db: Annotated[Session, Depends(get_db)], token: Annotated[str, Form()], new_password: Annotated[str, Form()], new_password_confirm: Annotated[str, Form()]):
    form = await request.form()
    verify_csrf(request, form)
    try:
        if new_password != new_password_confirm:
            raise HTTPException(400, "Пароли не совпадают")
        confirm_password_reset(db, token, new_password, request, audit_action="ui.password_reset")
        db.commit()
    except (HTTPException, ValueError) as exc:
        db.rollback()
        return _no_store(templates.TemplateResponse(request, "ui/reset_password.html", {"request": request, "csrf_token": csrf_token(request), "token": token, "error": _public_form_error(exc), "password_min_length": settings.password_min_length}, status_code=exc.status_code if isinstance(exc, PasswordPolicyError) else 400))
    return _message(request, "Пароль изменён", "Теперь можно войти. Сохранённые входы на других устройствах отозваны.")
