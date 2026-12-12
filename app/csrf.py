from __future__ import annotations



import hmac
import secrets
from collections.abc import Mapping

from fastapi import HTTPException, Request, status


def csrf_token(request: Request) -> str:
    token = request.session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


def verify_csrf(request: Request, form: Mapping[str, object]) -> None:
    expected = request.session.get("csrf_token")
    provided = str(form.get("csrf_token") or "")
    if not expected or not hmac.compare_digest(expected, provided):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Некорректный CSRF-токен")
