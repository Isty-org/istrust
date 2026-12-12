"""Общие правила навигации и представления размещённого интерфейса."""

from __future__ import annotations

from typing import TypeVar
from urllib.parse import unquote



from fastapi import Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates

ResponseT = TypeVar("ResponseT", bound=Response)


def safe_next(value: str | None, default: str = "/ui/profile") -> str:
    """Вернуть только безопасный внутренний путь для возврата из UI.

    Абсолютные URL и значения, начинающиеся с ``//``, не допускаются: иначе
    параметр ``next`` превращается в открытое перенаправление.
    """

    if (not value or not value.startswith("/") or value.startswith("//")
        or unquote(value).startswith("//")
        or any(character in unquote(value) for character in ("\\", "\r", "\n", "\x00"))):
        return default
    return value


def no_store(response: ResponseT) -> ResponseT:
    """Запретить кэширование и индексацию страницы с пользовательскими данными."""

    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return response


def render_message(
    request: Request,
    templates: Jinja2Templates,
    title: str,
    message: str,
    *,
    status_code: int = 200,
) -> HTMLResponse:
    """Сформировать единое человекочитаемое сообщение интерфейса."""

    return templates.TemplateResponse(
        request,
        "ui/message.html",
        {"request": request, "title": title, "message": message},
        status_code=status_code,
    )
