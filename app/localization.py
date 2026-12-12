"""Request-scoped language selection and safe, local translation lookup."""

from __future__ import annotations



from collections.abc import Mapping
import re
from urllib.parse import urlencode, urlsplit

from fastapi import Request
from fastapi.templating import Jinja2Templates
from jinja2 import pass_context
from jinja2.runtime import Context
from starlette.responses import Response

from app.locales.admin_core import EN as ADMIN_CORE_EN
from app.locales.admin_passkeys import EN as ADMIN_PASSKEYS_EN
from app.locales.admin_accounts import EN as ADMIN_ACCOUNTS_EN
from app.locales.admin_integrations import EN as ADMIN_INTEGRATIONS_EN
from app.locales.admin_mail_templates import EN as ADMIN_MAIL_TEMPLATES_EN
from app.locales.admin_settings import EN as ADMIN_SETTINGS_EN
from app.locales.api import EN as API_EN
from app.locales.server import EN as SERVER_EN
from app.locales.ui import EN as UI_EN
from app.locales.mail import EN as MAIL_EN
from app.config import get_settings
from app.operator_runtime import component, setting_default

SUPPORTED_LOCALES = frozenset({"ru", "en"})
LOCALE_COOKIE = "istrust_locale"
_COOKIE_MAX_AGE = 60 * 60 * 24 * 365


def normalized_locale(value: str | None) -> str | None:
    """Return a supported language only; never reflect arbitrary input into HTML."""

    if not value:
        return None
    language = value.split("-", 1)[0].strip().lower()
    return language if language in SUPPORTED_LOCALES else None


def _accept_language(value: str) -> str | None:
    candidates: list[tuple[float, int, str]] = []
    for index, item in enumerate(value.split(",")):
        parts = [part.strip() for part in item.split(";")]
        language = normalized_locale(parts[0])
        if language is None:
            continue
        quality = 1.0
        for parameter in parts[1:]:
            if parameter.startswith("q="):
                try:
                    quality = float(parameter[2:])
                except ValueError:
                    quality = 0.0
                break
        if 0 < quality <= 1:
            candidates.append((quality, -index, language))
    return max(candidates)[2] if candidates else None


def current_locale(request: Request | None) -> str:
    cookies = getattr(request, "cookies", {})
    headers = getattr(request, "headers", {})
    saved = normalized_locale(cookies.get(LOCALE_COOKIE))
    return saved or _accept_language(headers.get("accept-language", "")) or get_settings().default_locale


def safe_locale_next(value: str | None) -> str:
    """Keep the language switch inside a rendered ISTRUST browser surface."""

    if not value or not value.startswith("/") or value.startswith("//"):
        return "/ui/login"
    if any(character in value for character in ("\\", "\r", "\n", "\x00")):
        return "/ui/login"
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or (
        parsed.path not in {"/ui", "/admin", "/oauth/authorize"}
        and not parsed.path.startswith(("/ui/", "/admin/"))
    ):
        return "/ui/login"
    return value


def locale_url(request: Request, language: str) -> str:
    return_target = getattr(request.state, "locale_return_url", None)
    target = safe_locale_next(return_target or request.url.path + (f"?{request.url.query}" if request.url.query else ""))
    return "/locale?" + urlencode({"lang": language, "next": target})



def _catalog(scope: str) -> tuple[Mapping[str, str], ...]:
    if scope.startswith("mail/"):
        return (MAIL_EN, SERVER_EN, UI_EN)
    translations = component("translations")
    operator_catalog = (translations.EN,) if translations is not None else ()
    if scope.startswith("admin/"):
        return (
            ADMIN_PASSKEYS_EN,
            ADMIN_CORE_EN,
            ADMIN_SETTINGS_EN,
            ADMIN_ACCOUNTS_EN,
            ADMIN_MAIL_TEMPLATES_EN,
            *operator_catalog,
            ADMIN_INTEGRATIONS_EN,
            SERVER_EN,
            UI_EN,
            API_EN,
        )
    if scope.startswith("ui/"):
        return (
            ADMIN_PASSKEYS_EN,
            UI_EN,
            SERVER_EN,
            ADMIN_CORE_EN,
            ADMIN_SETTINGS_EN,
            ADMIN_ACCOUNTS_EN,
            ADMIN_MAIL_TEMPLATES_EN,
            *operator_catalog,
            ADMIN_INTEGRATIONS_EN,
            API_EN,
        )
    return (
        ADMIN_PASSKEYS_EN,
        SERVER_EN,
        UI_EN,
        ADMIN_CORE_EN,
        ADMIN_SETTINGS_EN,
        ADMIN_ACCOUNTS_EN,
        ADMIN_MAIL_TEMPLATES_EN,
        *operator_catalog,
        ADMIN_INTEGRATIONS_EN,
        API_EN,
    )


def translate(source: object, language: str, *, catalog_scope: str = "", **values: object) -> str:
    text = str(source) if source is not None else ""
    if language == "en":
        if match := re.fullmatch(r"Пароль должен быть не короче (\d{1,4}) символов", text):
            return f"Use a password with at least {match[1]} characters."
        text = next((catalog[text] for catalog in _catalog(catalog_scope) if text in catalog), text)
    if "{provider_name}" in text or "{operator_name}" in text:
        provider_name = get_settings().app_name
        names = {"provider_name": provider_name, "operator_name": setting_default("operator_name", provider_name)}
        if not values:
            return re.sub(r"\{(provider_name|operator_name)\}", lambda match: names[match[1]], text)
        values = {**names, **values}
    return text.format(**values) if values else text


def translate_http_detail(detail: str, language: str) -> str:
    """Translate bounded dynamic diagnostics without changing their identifiers."""

    translated = translate(detail, language)
    if language != "en" or translated != detail:
        return translated
    if detail.startswith("Секрет ") and detail.endswith(" не найден в окружении"):
        name = detail[len("Секрет ") : -len(" не найден в окружении")]
        return f"Secret {name} was not found in the environment"
    if detail.startswith("Секретный файл недоступен: "):
        return "Secret file is unavailable: " + detail[len("Секретный файл недоступен: ") :]
    return detail


def configure_templates(templates: Jinja2Templates) -> None:
    """Share one lookup contract with user, admin and error templates."""

    @pass_context
    def gettext(context: Context, source: object, **values: object) -> str:
        request = context.get("request")
        return translate(
            source,
            current_locale(request if isinstance(request, Request) else None),
            catalog_scope=str(context.name or ""),
            **values,
        )

    templates.env.globals["_"] = gettext
    templates.env.globals["current_locale"] = current_locale
    templates.env.globals["locale_url"] = locale_url


def set_locale_cookie(response: Response, language: str, *, secure: bool) -> None:
    response.set_cookie(
        LOCALE_COOKIE,
        language,
        max_age=_COOKIE_MAX_AGE,
        path="/",
        httponly=True,
        samesite="lax",
        secure=secure,
    )
