
from __future__ import annotations




from typing import NoReturn

from fastapi import HTTPException, status
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import (
    AuthCode,
    ClientAdminAssignment,
    RefreshToken,
    User,
)
from app.security import utcnow
from app.services.device_sessions import lock_owner
from app.services.account_locks import (
    ensure_surviving_superuser as _ensure_not_last_active_superuser,
    lock_account_administration,
)
from app.services.account_deletion import erase_account_rows
from app.services.account_identifiers import (
    ensure_unique_identifiers as _ensure_unique_identifiers,
    normalize_account_email as _normalize_account_email,
    normalize_account_phone as _normalize_account_phone,
    normalize_account_username as _normalize_account_username,
)


_ROLES = frozenset({"user", "admin"})


def _bad_request(detail: str) -> NoReturn:
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)


def _conflict(detail: str) -> NoReturn:
    raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)


def _normalize_role(role: str, is_superuser: bool) -> tuple[str, bool]:
    if not isinstance(role, str):
        _bad_request("Некорректная роль")
    if not isinstance(is_superuser, bool):
        _bad_request("Некорректный признак суперадминистратора")
    normalized_role = role.strip().lower()
    if normalized_role not in _ROLES:
        _bad_request("Роль должна быть user или admin")
    normalized_superuser = bool(is_superuser)
    if normalized_superuser and normalized_role != "admin":
        _bad_request("Роль и признак суперадминистратора должны быть согласованы")
    return normalized_role, normalized_superuser


def _persisted_user(db: Session, user: User, *, label: str) -> User:
    user_id = getattr(user, "id", None)
    if not user_id:
        _bad_request(f"{label} не найден")
    with db.no_autoflush:
        persisted = db.scalar(select(User).where(User.id == user_id).execution_options(populate_existing=True))
    if persisted is None:
        _bad_request(f"{label} не найден")
    return persisted


def _authorized_actor(db: Session, actor: User) -> User:
    if not getattr(actor, "is_active", False) or not getattr(actor, "is_superuser", False):
        _bad_request("Требуются права активного суперадминистратора")
    persisted = _persisted_user(db, actor, label="Суперадминистратор")
    if not persisted.is_active or not persisted.is_superuser:
        _bad_request("Требуются права активного суперадминистратора")
    return persisted


def _revoke_credentials(db: Session, user_id: str, *, now=None) -> None:

    lock_owner(db, user_id)
    revoked_at = now or utcnow()
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=revoked_at)
    )
    db.execute(
        update(AuthCode)
        .where(AuthCode.user_id == user_id, AuthCode.consumed_at.is_(None))
        .values(consumed_at=revoked_at)
    )


def _flush_or_conflict(db: Session, *, detail: str) -> None:
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail) from exc


def update_account(
    db: Session,
    *,
    actor: User,
    target: User,
    email: str,
    username: str,
    phone: str,
    role: str,
    is_superuser: bool,
) -> User:
    """Update one account under the active superadministrator policy."""
    lock_account_administration(db)
    actor_row = _authorized_actor(db, actor)
    target_row = _persisted_user(db, target, label="Пользователь")
    normalized_email = _normalize_account_email(email)
    normalized_username = _normalize_account_username(username)
    normalized_phone = _normalize_account_phone(phone)
    if not any((normalized_email, normalized_username, normalized_phone)):
        _bad_request("Нужен хотя бы один идентификатор")
    normalized_role, normalized_superuser = _normalize_role(role, is_superuser)
    if normalized_role == "admin" and target_row.must_change_password:
        _conflict("Сначала сотруднику нужно заменить временный пароль в личном кабинете")

    if actor_row.id == target_row.id and (
        normalized_role != target_row.role or normalized_superuser != target_row.is_superuser
    ):
        _bad_request("Нельзя менять собственные привилегии")
    if (
        target_row.is_active
        and target_row.is_superuser
        and not normalized_superuser
    ):
        _ensure_not_last_active_superuser(db, target_row)

    _ensure_unique_identifiers(
        db,
        target_id=target_row.id,
        email=normalized_email,
        phone=normalized_phone,
        username=normalized_username,
    )

    identity_changed = any(
        (
            target_row.normalized_email != normalized_email,
            target_row.phone != normalized_phone,
            target_row.username != normalized_username,
        )
    )
    privilege_changed = (
        target_row.role != normalized_role
        or target_row.is_superuser != normalized_superuser
    )
    changed_fields = []
    if target_row.email != normalized_email or target_row.normalized_email != normalized_email:
        changed_fields.append("email")
    if target_row.phone != normalized_phone:
        changed_fields.append("phone")
    if target_row.username != normalized_username:
        changed_fields.append("username")
    if target_row.role != normalized_role:
        changed_fields.append("role")
    if target_row.is_superuser != normalized_superuser:
        changed_fields.append("is_superuser")
    old_email = target_row.normalized_email
    old_phone = target_row.phone
    target_row.email = normalized_email
    target_row.normalized_email = normalized_email
    target_row.phone = normalized_phone
    target_row.username = normalized_username
    target_row.role = normalized_role
    target_row.is_superuser = normalized_superuser
    if normalized_role != "admin":
        db.execute(delete(ClientAdminAssignment).where(ClientAdminAssignment.user_id == target_row.id))
    if old_email != normalized_email:
        target_row.email_verified = False
    if old_phone != normalized_phone:
        target_row.phone_verified = False

    if identity_changed or privilege_changed:
        _revoke_credentials(db, target_row.id)

    # The User update hook already invalidates changes of role and active status.
    if identity_changed and not privilege_changed:
        from app.services.admin_sessions import revoke_all_admin_sessions
        revoke_all_admin_sessions(db, target_row.id)
    record_audit(
        db,
        action="admin.user.toggle",
        status="success",
        actor_user_id=actor_row.id,
        metadata={"target_user_id": target_row.id, "changed_fields": changed_fields},
    )
    _flush_or_conflict(db, detail="Не удалось сохранить изменения учётной записи")
    return target_row


def set_account_active(db: Session, *, actor: User, target: User, is_active: bool) -> User:
    """Activate or deactivate an account without allowing privilege lockout."""
    lock_account_administration(db)
    actor_row = _authorized_actor(db, actor)
    target_row = _persisted_user(db, target, label="Пользователь")
    if not isinstance(is_active, bool):
        _bad_request("Некорректное состояние учётной записи")
    desired_state = is_active

    if desired_state and target_row.ownership_state == "isolated":
        _bad_request("Изолированную регистрацию нельзя активировать")
    if actor_row.id == target_row.id and not desired_state:
        _bad_request("Нельзя заблокировать текущего администратора")
    if not desired_state:
        _ensure_not_last_active_superuser(db, target_row)
        _revoke_credentials(db, target_row.id)
        db.execute(delete(ClientAdminAssignment).where(ClientAdminAssignment.user_id == target_row.id))
    target_row.is_active = desired_state
    record_audit(
        db,
        action="admin.user.toggle",
        status="success",
        actor_user_id=actor_row.id,
        metadata={"target_user_id": target_row.id, "is_active": desired_state},
    )
    _flush_or_conflict(db, detail="Не удалось изменить состояние учётной записи")
    return target_row


def delete_account(db: Session, *, actor: User, target: User) -> None:
    """Delete an account and its sensitive records while retaining history."""
    lock_account_administration(db)
    actor_row = _authorized_actor(db, actor)
    target_row = _persisted_user(db, target, label="Пользователь")
    if actor_row.id == target_row.id:
        _bad_request("Нельзя удалить текущего администратора")
    _ensure_not_last_active_superuser(db, target_row)

    # Physical deletion needs the stronger parent lock before credential rows.
    locked_target = db.scalar(select(User).where(User.id == target_row.id).with_for_update()
                             .execution_options(populate_existing=True))
    if locked_target is None:
        _bad_request("Пользователь не найден")
    target_row = locked_target
    from app.services.account_locks import lock_owner_proofs
    lock_owner_proofs(db, target_row.id)

    try:
        record_audit(
            db,
            action="admin.user.toggle",
            status="success",
            actor_user_id=actor_row.id,
            metadata={"target_user_id": target_row.id, "operation": "delete"},
        )
        erase_account_rows(db, target_row)
        _flush_or_conflict(db, detail="Не удалось удалить учётную запись")
    except Exception:
        db.rollback()
        raise
