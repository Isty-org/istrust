
"""Transaction boundaries for account ownership and administrator survival."""
from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import OneTimeToken, User
from app.services.device_sessions import browser_session
from app.services.db_locks import advisory_transaction_lock, sqlite_write_lock
from app.services.ui_step_up import enforce_confirmation

ADMINISTRATION_LOCK = 0x4953545900000001


def lock_account_administration(db: Session) -> None:
    """Acquire before User/root locks; held until the caller commits or rolls back."""
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        advisory_transaction_lock(db, ADMINISTRATION_LOCK)
    elif dialect == "sqlite":
        if not sqlite_write_lock(db):
            raise HTTPException(409, "Состояние аккаунтов изменилось. Повторите действие.")
    else:
        with db.no_autoflush:
            db.execute(select(User.id).where(User.is_active.is_(True), User.is_superuser.is_(True))
                       .order_by(User.id).with_for_update()).all()


def ensure_surviving_superuser(db: Session, target: User) -> None:
    """The administration guard serializes removals without locking another User."""
    if not target.is_active or not target.is_superuser:
        return
    statement = select(User.id).where(User.is_active.is_(True), User.is_superuser.is_(True), User.id != target.id)
    if db.get_bind().dialect.name not in {"postgresql", "sqlite"}:
        statement = statement.order_by(User.id).with_for_update()
    if db.scalar(statement.limit(1)) is None:
        raise HTTPException(409, "Нельзя удалить или отключить последнего активного суперадминистратора")


def lock_owner_proofs(db: Session, user_id: str) -> None:
    """Match logout's proof-before-browser order, independent of FK traversal order."""
    db.execute(select(OneTimeToken.id).where(OneTimeToken.user_id == user_id)
               .order_by(OneTimeToken.id).with_for_update()).all()


def confirmed_account_owner(db: Session, request: Request, user: User, *, exclusive: bool = False) -> User:
    with db.no_autoflush:
        owner = db.scalar(select(User).where(User.id == user.id).with_for_update(key_share=not exclusive)
                          .execution_options(populate_existing=True))
    if not owner or not owner.is_active:
        raise HTTPException(401, "Требуется вход")
    if exclusive:
        lock_owner_proofs(db, owner.id)
    if not browser_session(db, request, owner, lock=True):
        raise HTTPException(401, "Требуется вход")
    enforce_confirmation(db, request, owner)
    return owner
