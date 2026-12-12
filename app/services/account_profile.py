"""Validation and changes of the account's public profile."""

import unicodedata

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import User
from app.services.account_identifiers import ensure_unique_identifiers, normalize_account_username
from app.services.device_sessions import lock_owner

INVALID_DISPLAY_NAME = "Имя должно содержать не более 100 символов без управляющих знаков."


def normalize_display_name(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = unicodedata.normalize("NFC", value)
    name = normalized.strip()
    if len(name) > 100 or any(unicodedata.category(char) in {"Cc", "Cs", "Cf"} for char in normalized):
        raise HTTPException(400, INVALID_DISPLAY_NAME)
    return name or None


def change_display_name(db: Session, user: User, value: str | None, request: Request) -> None:
    name = normalize_display_name(value)
    if user.display_name != name:
        user.display_name = name
        record_audit(db, action="ui.profile.update", status="success", request=request,
                     actor_user_id=user.id, metadata={"fields": ["display_name"]})



def change_username(db: Session, user: User, value: str, request: Request) -> None:
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(403, "Пользователь не найден")
    username = normalize_account_username(value)
    if username is None:
        raise HTTPException(400, "Логин не может быть пустым.")
    ensure_unique_identifiers(db, target_id=owner.id, username=username)
    if owner.username != username:
        owner.username = username
        db.flush()
        record_audit(db, action="ui.profile.update", status="success", request=request,
                     actor_user_id=owner.id, metadata={"fields": ["username"]})
