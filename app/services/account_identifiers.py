
"""Shared identifier rules for administrative and owner profile edits."""
import re
from typing import NoReturn

from email_validator import EmailNotValidError, validate_email
from fastapi import HTTPException
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models import User
from app.security import normalize_email, normalize_phone


def _bad_request(detail: str) -> NoReturn:
    raise HTTPException(400, detail)


def _optional_text(value: str | None, *, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        _bad_request(f"Поле {field} должно быть строкой")
    return value.strip() or None


def normalize_account_email(value: str | None) -> str | None:
    candidate = _optional_text(value, field="email")
    if candidate is None:
        return None
    if len(candidate) > 320:
        _bad_request("Email слишком длинный")
    try:
        validated = validate_email(candidate, check_deliverability=False, test_environment=True).normalized
    except (EmailNotValidError, TypeError, ValueError) as exc:
        raise HTTPException(400, "Некорректный email") from exc
    normalized = normalize_email(validated)
    if normalized is None or len(normalized) > 320:
        _bad_request("Некорректный email")
    return normalized


def normalize_account_phone(value: str | None) -> str | None:
    candidate = _optional_text(value, field="phone")
    if candidate is None:
        return None
    if len(candidate) > 32:
        _bad_request("Телефон слишком длинный")
    if not re.fullmatch(r"[0-9+()\s.-]+", candidate):
        _bad_request("Некорректный телефон")
    normalized = normalize_phone(candidate)
    if not normalized or len(normalized) > 32 or not re.fullmatch(r"\+?[1-9]\d{7,14}", normalized):
        _bad_request("Некорректный телефон")
    return normalized


def normalize_account_username(value: str | None) -> str | None:
    normalized = _optional_text(value, field="username")
    if normalized is None:
        return None
    normalized = normalized.lower()
    if not 3 <= len(normalized) <= 64:
        _bad_request("Имя пользователя должно быть длиной от 3 до 64 символов")
    if not re.fullmatch(r"[a-z][a-z0-9._-]{2,63}", normalized):
        _bad_request("Некорректное имя пользователя")
    return normalized


def ensure_unique_identifiers(db: Session, *, target_id: str, email: str | None = None,
                              phone: str | None = None, username: str | None = None,
                              conflict_detail: str = "Один из идентификаторов уже используется") -> None:
    conditions = []
    if email is not None:
        conditions.append(User.normalized_email == email)
    if phone is not None:
        conditions.append(User.phone == phone)
    if username is not None:
        conditions.append(User.username == username)
    if not conditions:
        return
    with db.no_autoflush:
        conflict = db.scalar(select(User.id).where(User.id != target_id, or_(*conditions)).limit(1))
    if conflict is not None:
        raise HTTPException(409, conflict_detail)
