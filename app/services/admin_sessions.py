
"""Issue, prove and revoke opaque credentials for the administrative console."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import NoReturn

from fastapi import HTTPException, Request
from sqlalchemy import and_, case, select
from sqlalchemy.orm import Session

from app.audit import client_ip, record_audit, user_agent
from app.models import AdminSession, User
from app.models_admin_sessions import revoke_owner_sessions
from app.security import is_expired, random_token, utcnow
from app.services.credential_digests import token_digest, token_digests
from app.services.account_presentation import browser_description
from app.services.admin_authentication import INVALID, NONCE, is_admin
from app.services.db_locks import sqlite_write_lock
from app.services.device_session_presentation import masked_ip
from app.services.device_sessions import lock_owner
from app.session_policy import BROWSER_SESSION_IDLE_SECONDS

SESSION_KEY = "admin_session"
DISPLAY_KEY = "client_creation_receipt"
IDLE = timedelta(seconds=BROWSER_SESSION_IDLE_SECONDS)
TOUCH_INTERVAL = timedelta(minutes=5)


@dataclass(frozen=True)
class AdminSessionView:
    id: str
    current: bool
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    method: str
    device_label: str
    masked_address: str | None


def _binding(request: Request) -> tuple[str, ...] | None:
    value = request.session.get(SESSION_KEY)
    return token_digests("admin-session:" + value, "admin") if isinstance(value, str) and len(value) == 43 else None


def _active():
    return and_(AdminSession.revoked_at.is_(None), AdminSession.expires_at > utcnow())


def _begin_write(db: Session) -> None:
    if not sqlite_write_lock(db):
        raise HTTPException(409, "Состояние аккаунтов изменилось. Повторите действие.")


def clear_admin_binding(request: Request) -> None:
    for key in (SESSION_KEY, NONCE, "admin_user_id", DISPLAY_KEY):
        request.session.pop(key, None)
    request.state.admin_session_id = None


def _login_required(request: Request) -> NoReturn:
    # A visit to a protected page in another tab must not cancel a pending login.
    request.session.pop(SESSION_KEY, None)
    request.state.admin_session_id = None
    raise HTTPException(303, headers={"Location": "/admin/login"})


def _bound_session(db: Session, request: Request, *, locked_owner: str | None = None) -> AdminSession | None:
    digest = _binding(request)
    if digest is None:
        return None
    query = select(AdminSession).where(AdminSession.token_hash.in_(digest), _active())
    if locked_owner is not None:
        query = query.where(AdminSession.user_id == locked_owner).with_for_update()
    return db.scalar(query.execution_options(populate_existing=True))


def active_admin_owner_id(db: Session, request: Request) -> str | None:
    row = _bound_session(db, request)
    return row.user_id if row else None


def lock_login_owner(db: Session, request: Request, user_id: str) -> User | None:
    """Opposite account switches must acquire both User locks in the same order."""
    _begin_write(db)
    previous = active_admin_owner_id(db, request)
    if not previous or previous == user_id:
        return lock_owner(db, user_id)
    db.flush()
    owners = db.scalars(
        select(User).where(User.id.in_([user_id, previous])).order_by(User.id)
        .with_for_update(key_share=True).execution_options(populate_existing=True)
    ).all()
    return next((user for user in owners if user.id == user_id), None)


def _locked_binding(db: Session, request: Request, user_id: str) -> tuple[User, AdminSession]:
    _begin_write(db)
    owner = lock_owner(db, user_id)
    if owner is None or not is_admin(owner):
        _login_required(request)
    row = _bound_session(db, request, locked_owner=owner.id)
    if not row:
        _login_required(request)
    return owner, row


def lock_current_admin(db: Session, request: Request, admin: User) -> User:
    """Repeat the browser proof inside the credential mutation transaction."""
    try:
        owner, _ = _locked_binding(db, request, admin.id)
    except HTTPException as exc:
        if exc.status_code == 303:
            raise HTTPException(401, INVALID) from exc
        raise
    return owner


def lock_factor_target(db: Session, request: Request, admin: User, user_id: str) -> tuple[User, User]:
    """Lock both accounts in ID order before the acting session and target factor."""
    target = lock_login_owner(db, request, user_id)
    actor = lock_current_admin(db, request, admin)
    if not actor.is_superuser:
        raise HTTPException(403, INVALID)
    if not target:
        raise HTTPException(404, "Пользователь не найден")
    return actor, target


def current_admin(db: Session, request: Request) -> User:
    """Read role and session in one snapshot. Renew only after a locked recheck."""
    request.session.pop("admin_user_id", None)
    digest = _binding(request)
    if digest is None:
        _login_required(request)
    pair = db.execute(
        select(User, AdminSession).join(AdminSession, AdminSession.user_id == User.id)
        .where(AdminSession.token_hash.in_(digest), _active())
        .execution_options(populate_existing=True)
    ).one_or_none()
    if not pair or not is_admin(pair[0]):
        _login_required(request)
    owner, row = pair
    session_id = row.id
    if is_expired(row.last_seen_at + TOUCH_INTERVAL, now=utcnow()):
        owner, row = _locked_binding(db, request, owner.id)
        if is_expired(row.last_seen_at + TOUCH_INTERVAL, now=utcnow()):
            row.last_seen_at = utcnow()
            row.expires_at = row.last_seen_at + IDLE
        db.commit()
    request.state.admin_session_id = session_id
    return owner


def _record_revocation(db: Session, row: AdminSession, *, current: bool, reason: str) -> None:
    row.revoked_at = utcnow()
    record_audit(db, action="admin.session.revoke", status="success", actor_user_id=row.user_id,
                 metadata={"current": current, "reason": reason})


def close_current_session(db: Session, request: Request, *, reason: str) -> None:
    """Caller commits credentials and pending browser proofs together."""
    if _binding(request) is None:
        return
    _begin_write(db)
    user_id = active_admin_owner_id(db, request)
    if not user_id or not lock_owner(db, user_id):
        return
    row = _bound_session(db, request, locked_owner=user_id)
    if row:
        _record_revocation(db, row, current=True, reason=reason)


def issue_admin_session(db: Session, request: Request, owner: User, method: str) -> str:
    """A successful login holds the owner lock. Publish the result only after commit."""
    close_current_session(db, request, reason="replaced")
    value = random_token(32)
    agent = user_agent(request) or ""
    known = any(marker in agent for marker in ("Edg/", "Firefox/", "Chrome/", "Safari/"))
    now = utcnow()
    db.add(AdminSession(
        user_id=owner.id, token_hash=token_digest("admin-session:" + value, "admin"), method=method,
        device_label=browser_description(agent) if known else "",
        masked_address=masked_ip(client_ip(request)),
        created_at=now, last_seen_at=now, expires_at=now + IDLE,
    ))
    return value


def list_admin_sessions(db: Session, request: Request, admin: User) -> list[AdminSessionView]:
    current_id = getattr(request.state, "admin_session_id", None)
    if not current_id:
        _login_required(request)
    rows = db.scalars(
        select(AdminSession).where(AdminSession.user_id == admin.id, _active())
        .order_by(case((AdminSession.id == current_id, 0), else_=1),
                  AdminSession.last_seen_at.desc(), AdminSession.id)
        .execution_options(populate_existing=True)
    )
    result = [
        AdminSessionView(row.id, row.id == current_id, row.created_at, row.last_seen_at,
                         row.expires_at, row.method, row.device_label, row.masked_address)
        for row in rows
    ]
    if not result or not result[0].current:
        _login_required(request)
    return result


def revoke_admin_session(
    db: Session, request: Request, admin: User, session_id: str, *,
    current_password: str | None, mfa_code: str | None,
) -> bool:
    from app.services.admin_passkey_management import recheck_admin

    owner, current = _locked_binding(db, request, admin.id)
    recheck_admin(db, request, owner, current_password, mfa_code)
    row = db.scalar(
        select(AdminSession)
        .where(AdminSession.id == session_id, AdminSession.user_id == owner.id, _active())
        .with_for_update().execution_options(populate_existing=True)
    )
    if not row:
        raise HTTPException(404, "Сеанс не найден")
    own = row.id == current.id
    _record_revocation(db, row, current=own, reason="manual")
    db.commit()
    if own:
        clear_admin_binding(request)
    return own


def revoke_all_admin_sessions(db: Session, user_id: str) -> int:
    """Join the caller's transaction. Never commit an incomplete password reset."""
    _begin_write(db)
    if lock_owner(db, user_id) is None:
        return 0
    result = db.scalars(
        revoke_owner_sessions(user_id).returning(AdminSession.id)
        .execution_options(synchronize_session="fetch")
    )
    return len(result.all())
