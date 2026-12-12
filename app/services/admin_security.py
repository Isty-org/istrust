"""Повторная аутентификация и MFA для опасных административных действий."""

from __future__ import annotations





from fastapi import HTTPException, Request, status
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import MailTransportCheck, User
from app.security import verify_user_password
from app.services.totp_verification import verify_confirmed_totp
from app.settings_store import get_setting


def commit_test_authorization(
    db: Session, request: Request, admin: User, *, reservation: MailTransportCheck | None = None,
) -> User:
    """Persist the TOTP claim before delivery and recheck the acting principal."""
    from app.services.admin_sessions import active_admin_owner_id

    # TOTP is claimed by an explicit UPDATE. Test sends must never flush form edits.
    if db.new or db.deleted or any(db.is_modified(row) for row in db.dirty):
        raise HTTPException(409, "Сначала сохраните изменения и повторите проверку")
    owner_id = admin.id
    epoch = admin.session_epoch
    session_id = getattr(request.state, "admin_session_id", None)
    if reservation is not None:
        db.add(reservation)
    db.commit()
    owner = db.get(User, owner_id, populate_existing=True)
    if (not owner or not owner.is_active or not owner.is_superuser or owner.session_epoch != epoch
            or (session_id is not None and active_admin_owner_id(db, request) != owner_id)):
        raise HTTPException(403, "Требуется повторный вход в консоль")
    return owner


def require_provider_change_mfa(
    *,
    request: Request,
    db: Session,
    admin: User,
    mfa_code: str | None,
    force: bool = False,
) -> None:
    """Проверить TOTP перед изменением интеграции или провайдера."""
    if not force and not get_setting(db, "admin_require_mfa", False):
        return
    if not verify_confirmed_totp(db, admin.id, mfa_code, admin=True).factor:
        record_audit(
            db,
            action="admin.provider.mfa",
            status="failed",
            request=request,
            actor_user_id=admin.id,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Для изменения требуется корректный TOTP-код")


def admin_reauth_ok(admin: User, current_password: str | None, mfa_code: str | None, db: Session) -> bool:
    """Проверить пароль или подтверждённый TOTP текущего администратора."""
    if current_password and admin.password_hash and verify_user_password(current_password, admin.password_hash):
        return True
    if mfa_code:
        if verify_confirmed_totp(db, admin.id, mfa_code, admin=True).factor:
            return True
    return False

