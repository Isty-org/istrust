











from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import APIRouter, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from app.session_middleware import RotatingSessionMiddleware

from app.audit import client_ip
from app import security
from app import runtime_limits
from app.operator_runtime import component
from app.operator_trust import TrustConfigurationError, host_set, validate_deployment
from app.trusted_hosts import TrustedHosts
from app.response_privacy import ResponsePrivacyMiddleware, server_error, validation_error
from app.static_assets import STATIC_ROOT
from app.session_policy import BROWSER_SESSION_IDLE_SECONDS
from app.ui_presentation import public_interface_context
from app.config import get_settings, production_configuration_issues
from app.db import SessionLocal, init_db
from app.localization import (
    SUPPORTED_LOCALES,
    configure_templates,
    current_locale,
    safe_locale_next,
    set_locale_cookie,
    translate_http_detail,
)
from app.models import IdentityProvider, SmsProvider
from app.services.mail_readiness import inspect_mail
from app.services.jwt_keys import JwtKeyConfigurationError
from app.services.signature_profiles import signature_profiles
from app.services.secret_versions import SecretConfigurationError, validate_secret_versions
from app.services.ciphertexts import CipherKeyUnavailable
from app.services.password_policy import PasswordPolicyError
from app.services.ui_navigation import no_store
from app.routers import (
    admin,
    admin_passkey,
    admin_mail,
    admin_mail_templates,
    auth,
    federation,
    oauth,
    provisioning,
    ui,
    hosted_login,
    hosted_documents,
    hosted_account_selection,
    hosted_passkey,
    hosted_step_up,
    hosted_account_data,
)
from app.settings_store import ensure_default_settings

settings = get_settings()
templates = Jinja2Templates(directory="app/templates", context_processors=[public_interface_context])
configure_templates(templates)


def production_readiness_issues() -> list[dict[str, str]]:
    issues: list[dict[str, str]] = production_configuration_issues(settings)
    if not settings.is_production:
        try:
            validate_secret_versions(settings)
        except SecretConfigurationError:
            issues.append({"code": "auth_secret_ring_unavailable",
                           "message": "Не удалось проверить версии ключей аутентификации."})
    try:
        security.key_store.snapshot()
        signature_profiles(security.key_store)
    except JwtKeyConfigurationError:
        issues.append({"code": "jwt_signing_keys_unavailable",
                       "message": "Не удалось проверить ключи подписи JWT."})
    if settings.is_production:
        if getattr(runtime_limits.limiter, "backend_name", "memory") != "redis":
            issues.append(
                {
                    "code": "rate_limit_memory_fallback",
                    "message": "Фактический rate limit работает в памяти, а не в Redis.",
                }
            )
        try:
            with SessionLocal() as db:
                identity_secrets = db.execute(
                    select(IdentityProvider.id).where(
                        IdentityProvider.secret_ciphertext.is_not(None),
                        IdentityProvider.secret_ref.is_(None),
                    )
                ).all()
                sms_secrets = db.execute(
                    select(SmsProvider.id).where(
                        SmsProvider.secret_ciphertext.is_not(None),
                        SmsProvider.secret_ref.is_(None),
                    )
                ).all()
            if identity_secrets:
                issues.append(
                    {
                        "code": "identity_provider_db_secret",
                        "message": "Для внешних провайдеров в production используйте secret_ref вместо хранения секрета в БД.",
                    }
                )
            if sms_secrets:
                issues.append(
                    {
                        "code": "sms_provider_db_secret",
                        "message": "Для SMS-провайдеров в production используйте secret_ref вместо хранения секрета в БД.",
                    }
                )
        except Exception:
            issues.append(
                {
                    "code": "readiness_db_unavailable",
                    "message": "Readiness не смог проверить конфигурацию БД.",
                }
            )
    return issues


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    from app.scripts.transition_ownership import transition_ownership
    from app.services.release_guard import require_current_schema
    if not settings.is_production:
        init_db()
    with SessionLocal() as db:
        if settings.is_production:
            require_current_schema(db)
        else:
            transition_ownership(db)
        ensure_default_settings(db)
        if settings.is_production:
            from app.webauthn import webauthn_policy
            db.flush()
            webauthn_policy(db)
        db.commit()
    yield


system_routes = APIRouter()


async def password_policy_error(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, PasswordPolicyError)
    return JSONResponse({"detail": translate_http_detail(str(exc), current_locale(request))},
                        status_code=exc.status_code, headers={"Cache-Control": "no-store"})


async def signing_keys_unavailable(request: Request, exc: Exception) -> JSONResponse:
    detail = "Signing keys unavailable" if isinstance(exc, JwtKeyConfigurationError) else "Authentication keys unavailable"
    return JSONResponse({"detail": detail}, status_code=503,
                        headers={"Cache-Control": "no-store"})


async def trust_unavailable(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse({"detail": "Authentication configuration unavailable"}, status_code=503,
                        headers={"Cache-Control": "no-store"})


def _expects_json(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    return "application/json" in accept and "text/html" not in accept


def _is_api_path(path: str) -> bool:
    return path.startswith(("/api/", "/oauth/", "/.well-known/")) or path in {
        "/oauth/token",
        "/health",
        "/ready",
    }


def _admin_error_target(request: Request) -> str:
    referer = request.headers.get("referer", "")
    if referer:
        try:
            referer_url = request.url.include_query_params()
            origin = f"{referer_url.scheme}://{referer_url.netloc}"
            if referer.startswith(origin):
                path = referer[len(origin) :] or "/admin"
                if path.startswith("/admin"):
                    return path
        except Exception:
            pass
    path = request.url.path
    admin_targets = {
        "/admin/clients": "/admin/clients",
        "/admin/users": "/admin/users",
        "/admin/sms": "/admin/sms",
        "/admin/providers": "/admin/providers",
        "/admin/crypto": "/admin/crypto",
        "/admin/account": "/admin/account",
        "/admin/settings": "/admin/settings",
        "/admin/documents": "/admin/documents",
    }
    for prefix, target in admin_targets.items():
        if path.startswith(prefix):
            return target
    return "/admin"


def _safe_admin_redirect(location: str | None) -> str | None:
    if not location:
        return None
    parsed = urlsplit(location)
    if (
        parsed.scheme
        or parsed.netloc
        or (parsed.path != "/admin" and not parsed.path.startswith("/admin/"))
    ):
        return None
    return location


def _human_error(detail: object) -> str:
    if isinstance(detail, dict):
        message = detail.get("message") or detail.get("detail")
        if message:
            return str(message)
        return "Действие не выполнено. Проверьте поля и попробуйте ещё раз."
    return str(detail or "Действие не выполнено. Проверьте поля и попробуйте ещё раз.")


def _oauth_error_payload(detail: object) -> dict[str, str]:
    if isinstance(detail, dict) and "error" in detail:
        payload = {"error": str(detail["error"])}
        if detail.get("error_description"):
            payload["error_description"] = str(detail["error_description"])
        return payload

    detail_text = str(detail or "invalid_request")
    if detail_text.startswith("Запрошены недоступные scope"):
        return {"error": "invalid_scope", "error_description": detail_text}

    descriptions = {
        "invalid_grant": "Refresh token is expired, revoked, or already used",
        "invalid_client": "Client authentication failed",
        "invalid_request": "OAuth token request is malformed",
        "unauthorized_client": "Client is not allowed to use this grant type",
        "unsupported_grant_type": "Grant type is not supported",
    }
    payload = {"error": detail_text}
    if detail_text in descriptions:
        payload["error_description"] = descriptions[detail_text]
    return payload


async def human_admin_http_exception(request: Request, exc: HTTPException):

    from app.services.oauth_authorization import authorization_error_code
    service_error = authorization_error_code(exc.detail) is not None
    if "text/html" in request.headers.get("accept", "") and (
        (request.url.path == "/oauth/authorize" and request.method == "GET")
        or (request.url.path.startswith("/ui/") and service_error)
    ):
        from app.routers.hosted_login import expired_form
        return expired_form(request, exc)
    if request.url.path == "/oauth/token":
        payload = _oauth_error_payload(exc.detail)
        description = payload.get("error_description", "")
        if current_locale(request) == "en" and description.startswith(
            "Запрошены недоступные scope: "
        ):
            payload["error_description"] = (
                "Requested unavailable scopes: " + description.split(": ", 1)[1]
            )
        return JSONResponse(payload, status_code=exc.status_code, headers=exc.headers)
    if not request.url.path.startswith("/admin") or _expects_json(request):
        detail = (
            translate_http_detail(exc.detail, current_locale(request))
            if isinstance(exc.detail, str)
            else exc.detail
        )
        return JSONResponse({"detail": detail}, status_code=exc.status_code, headers=exc.headers)
    if exc.status_code == status.HTTP_303_SEE_OTHER:
        headers = exc.headers or {}
        location = _safe_admin_redirect(headers.get("location") or headers.get("Location"))
        if location:
            return RedirectResponse(location, status_code=status.HTTP_303_SEE_OTHER)
    if (
        exc.status_code == status.HTTP_403_FORBIDDEN
        and exc.detail == "Доступен только суперадминистратору"
    ):
        request.session["flash"] = _human_error(exc.detail)
        return RedirectResponse("/admin/clients", status_code=status.HTTP_303_SEE_OTHER)
    request.session["flash"] = _human_error(exc.detail)
    return RedirectResponse(_admin_error_target(request), status_code=status.HTTP_303_SEE_OTHER)


async def human_not_found_exception(request: Request, exc: StarletteHTTPException):
    if (
        exc.status_code != status.HTTP_404_NOT_FOUND
        or _expects_json(request)
        or _is_api_path(request.url.path)
    ):
        detail = (
            translate_http_detail(exc.detail, current_locale(request))
            if isinstance(exc.detail, str)
            else exc.detail
        )
        return JSONResponse({"detail": detail}, status_code=exc.status_code, headers=exc.headers)
    redirect_url = "/admin" if request.url.path.startswith("/admin") else "/ui/login"
    return templates.TemplateResponse(
        request,
        "errors/404.html",
        {
            "request": request,
            "redirect_url": redirect_url,
        },
        status_code=status.HTTP_404_NOT_FOUND,
    )


async def security_headers_and_rate_limit(request: Request, call_next):
    path = request.url.path
    # Mounted ASGI applications replace scope["app"] while processing the request.
    parent_state = request.app.state
    response: Response
    if path.startswith(parent_state.rate_limit_prefixes) or path in {
        "/oauth/token",
        "/admin/login",
    }:
        key = f"{client_ip(request) or 'unknown'}:{path}"
        try:
            runtime_limits.limiter.check_or_429(key)
        except HTTPException as exc:

            if exc.status_code == 429 and path.startswith("/ui/") and "text/html" in request.headers.get("accept", ""):
                response = templates.TemplateResponse(request, "ui/login_paused.html", {
                    "retry_seconds": int((exc.headers or {}).get("Retry-After", "60")),
                }, status_code=429, headers=exc.headers)
            else:
                response = JSONResponse({"detail": translate_http_detail(exc.detail, current_locale(request))}, status_code=exc.status_code, headers=exc.headers)
        else:
            response = await call_next(request)
    else:
        response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'"
        + (operator.csp(settings) if (operator := parent_state.operator_http) else ""),
    )
    if settings.cookie_secure:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


@system_routes.get("/health", tags=["system"])
def health() -> dict[str, str]:
    return {"status": "ok"}


@system_routes.get("/ready", tags=["system"])
def ready() -> JSONResponse:
    issues = production_readiness_issues()
    mail_required = None
    mail_worker = None
    registration_status = "unavailable"
    try:
        with SessionLocal() as db:
            mail = inspect_mail(db)
            mail_status, mail_required, mail_worker = mail.transport, mail.required, mail.worker
            issues.extend(mail.issues)
            from app.services.registration_documents import available_for_registration
            from app.settings_store import get_setting
            if not get_setting(db, "allow_registration", False):
                registration_status = "disabled"
            else:
                registration_status = "enabled" if available_for_registration(db) else "documents_unavailable"
            if settings.is_production:
                from app.webauthn import webauthn_policy
                try:
                    webauthn_policy(db)
                except TrustConfigurationError:
                    issues.append({"code": "webauthn_trust_unavailable",
                                   "message": "Проверьте сохранённый RP ID и доверенные адреса WebAuthn."})
    except SQLAlchemyError:
        mail_status = "mail_unconfigured"
        issues.append(
            {
                "code": "mail_readiness_db_unavailable",
                "message": "Не удалось проверить почтовый канал в БД.",
            }
        )
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE if issues else status.HTTP_200_OK
    return JSONResponse(
        {"status": "degraded" if issues else "ok", "issues": issues, "mail": mail_status, "mail_required": mail_required, "mail_worker": mail_worker,
         "registration": registration_status},
        status_code=status_code,
    )



@system_routes.get("/", include_in_schema=False)
def root(request: Request) -> RedirectResponse:
    # Only a routing hint. The profile handler validates the current browser session.
    destination = "/ui/profile" if request.session.get("user_id") else "/ui/login"
    return no_store(RedirectResponse(destination, status_code=status.HTTP_303_SEE_OTHER))


@system_routes.get("/locale", include_in_schema=False)
def set_locale(request: Request, lang: str, next: str = "/ui/login") -> RedirectResponse:
    """Persist a presentation-only language choice without changing the session."""

    if lang not in SUPPORTED_LOCALES:
        raise HTTPException(status_code=400, detail="Unsupported language")
    response = RedirectResponse(safe_locale_next(next), status_code=status.HTTP_303_SEE_OTHER)
    set_locale_cookie(response, lang, secure=settings.cookie_secure)
    return response


@system_routes.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def create_app() -> FastAPI:
    app = FastAPI(title=settings.app_name, description="Authentication service and OpenID Connect issuer",
                  version="0.1.0", lifespan=lifespan)
    app.state.rate_limiter = runtime_limits.limiter
    operator = component("http")
    app.state.operator_http = operator
    app.state.rate_limit_prefixes = ("/api/v1/auth", "/api/v1/provisioning", "/ui/") + (
        operator.rate_limit_prefixes if operator else ()
    )
    key_errors = (JwtKeyConfigurationError, SecretConfigurationError, CipherKeyUnavailable)
    for error in key_errors:
        app.add_exception_handler(error, signing_keys_unavailable)
    app.add_exception_handler(TrustConfigurationError, trust_unavailable)
    app.add_exception_handler(PasswordPolicyError, password_policy_error)
    app.add_exception_handler(RequestValidationError, validation_error)
    app.add_exception_handler(Exception, server_error)
    app.exception_handler(HTTPException)(human_admin_http_exception)
    app.exception_handler(StarletteHTTPException)(human_not_found_exception)
    app.add_middleware(RotatingSessionMiddleware, secret_key=settings.secret_key, same_site="lax",
                       https_only=settings.cookie_secure, domain=settings.cookie_domain or None,
                       max_age=BROWSER_SESSION_IDLE_SECONDS)
    cors = operator.general_cors if operator else CORSMiddleware
    app.add_middleware(cors, allow_origins=settings.cors_origin_list, allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                       allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"])
    if operator:
        operator.mount(app, [*((error, signing_keys_unavailable) for error in key_errors),
                             (TrustConfigurationError, trust_unavailable),
                             (PasswordPolicyError, password_policy_error), (RequestValidationError, validation_error)], settings)
    if (STATIC_ROOT / "mail").is_dir():
        app.mount("/static/mail", CORSMiddleware(StaticFiles(directory=STATIC_ROOT / "mail"), allow_origins=["*"],
                                                 allow_methods=["GET"]), name="mail-assets")
    app.mount("/static", StaticFiles(directory=STATIC_ROOT), name="static")
    app.middleware("http")(security_headers_and_rate_limit)
    for router in (system_routes, auth.router, oauth.router, hosted_passkey.router, hosted_step_up.router,
                   hosted_account_data.router, provisioning.router, federation.router, federation.auth_external_router,
                   ui.router, hosted_login.router, hosted_documents.router, hosted_account_selection.router, admin.router,
                   admin_passkey.router, admin_mail.router, admin_mail_templates.router):
        app.include_router(router)
    if operator:
        operator.routes(app)
        operator.outer_middleware(app)
    app.add_middleware(ResponsePrivacyMiddleware)
    if settings.is_production or settings.auth_trusted_hosts or not operator:
        validate_deployment(settings)
        app.add_middleware(TrustedHosts, hosts=host_set(settings), development=not settings.is_production)
    return app


app = create_app()
