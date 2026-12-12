"""Deliver a newly created application's secret once across the console redirect."""

from cryptography.fernet import Fernet, InvalidToken
from fastapi import Request
from sqlalchemy.orm import Session

from app.models import User
from app.services.admin_sessions import DISPLAY_KEY, lock_current_admin
from app.services.one_time_tokens import consume_one_time_token, create_one_time_token

_PURPOSE = "client_secret_display"
_TTL_SECONDS = 120


def prepare_display(db: Session, request: Request, admin: User, secret: str) -> str:
    """Persist only ciphertext and a lookup digest in the client creation transaction."""
    key = Fernet.generate_key()
    return create_one_time_token(
        db=db, purpose=_PURPOSE, destination=request.state.admin_session_id,
        ttl_seconds=_TTL_SECONDS, user_id=admin.id, token=key.decode("ascii"),
        extra={"sealed": Fernet(key).encrypt(secret.encode("ascii")).decode("ascii")},
    )


def take_display(db: Session, request: Request, admin: User) -> str | None:
    key = request.session.pop(DISPLAY_KEY, None)
    if not isinstance(key, str) or len(key) != 44 or not admin.is_superuser:
        return None
    owner = lock_current_admin(db, request, admin)
    if not owner.is_superuser:
        return None
    row = consume_one_time_token(db, _PURPOSE, key)
    if not row or row.user_id != owner.id or row.destination != request.state.admin_session_id:
        db.rollback()
        return None
    sealed = row.extra.get("sealed")
    row.extra = {}
    db.commit()
    if not isinstance(sealed, str):
        return None
    try:
        return Fernet(key.encode("ascii")).decrypt(sealed, ttl=_TTL_SECONDS).decode("ascii")
    except (InvalidToken, ValueError, TypeError):
        return None
