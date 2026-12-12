"""Canonical server session binding for browser identity and token issuance."""
from __future__ import annotations





from datetime import timedelta
import json
from uuid import NAMESPACE_URL, uuid5

from fastapi import HTTPException, Request
from sqlalchemy import and_, exists, or_, select, update
from sqlalchemy.orm import Session

from app.audit import client_ip, record_audit, user_agent
from app.models import AuthCode, ClientApplication, OneTimeToken, RefreshToken, User, UserSession, UserSessionClient
from app.model_defaults import uuid4str
from app.services.credential_digests import token_digests
from app.security import constant_time_equal, hash_token, is_expired, is_unexpired, utcnow
from app.session_policy import BROWSER_SESSION_IDLE_SECONDS
from app.services.ui_auth_context import browser_binding

DEVICE_KEY = "device_session_id"
NONCE_KEY = "ui_session_id"
TOUCH_SECONDS = 60


def lock_owner(db: Session, user_id: str) -> User | None:
    """Flush the caller's preceding writes before refreshing the aggregate lock."""
    db.flush()
    return db.scalar(select(User).where(User.id == user_id).with_for_update(key_share=True)
                     .execution_options(populate_existing=True))



def lock_destination_owner(db: Session, channel: str, destination: str | None) -> User | None:
    """Serialize contact-based requests with a reset before locking any proof."""
    if channel not in {"email", "sms"} or not destination:
        return None
    column = User.normalized_email if channel == "email" else User.phone
    return db.scalar(select(User).where(column == destination).with_for_update(key_share=True)
                     .execution_options(populate_existing=True))


def locked_session(db: Session, user_id: str, identity: str) -> UserSession | None:
    return db.scalar(select(UserSession).where(UserSession.id == identity, UserSession.user_id == user_id)
                     .with_for_update().execution_options(populate_existing=True))


def lock_token_owner(db: Session, purpose: str, value: str) -> None:
    user_id = db.scalar(select(OneTimeToken.user_id).where(OneTimeToken.purpose == purpose,
        OneTimeToken.token_hash.in_(token_digests(value))))
    if user_id:
        lock_owner(db, user_id)


def token_session_active(root: UserSession | None, user_id: str) -> bool:
    return bool(root and root.user_id == user_id and root.revoked_at is None)


def _cookie_matches(request: Request, root: UserSession) -> bool:
    cookie = request.scope.get("session", {})
    nonce, browser = cookie.get(NONCE_KEY), cookie.get("auth_browser")
    return bool(root.kind == "browser" and root.revoked_at is None
        and isinstance(nonce, str) and isinstance(browser, str)
        and root.ui_nonce_hash and root.browser_hash and root.ui_expires_at
        and is_unexpired(root.ui_expires_at)
        and constant_time_equal(root.ui_nonce_hash, hash_token(nonce))
        and constant_time_equal(root.browser_hash, hash_token(browser)))


def browser_session(db: Session, request: Request, user: User, *, lock: bool = False) -> UserSession | None:
    cookie = request.scope.get("session", {})
    identity = cookie.get(DEVICE_KEY)
    if cookie.get("user_id") != user.id or not isinstance(identity, str):
        return None
    query = select(UserSession).where(UserSession.id == identity, UserSession.user_id == user.id)
    query = query.execution_options(populate_existing=True)
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    root = db.scalar(query)
    return root if root and _cookie_matches(request, root) else None


def touch_browser_session(root: UserSession, request: Request) -> bool:
    """Caller chooses a GET boundary or an already locked issuance transaction."""
    now, agent, address = utcnow(), user_agent(request), client_ip(request)
    changed = ((agent is not None and agent != root.user_agent)
               or (address is not None and address != root.ip_address))
    renew_before = now + timedelta(seconds=BROWSER_SESSION_IDLE_SECONDS - TOUCH_SECONDS)
    if not changed and root.ui_expires_at and is_unexpired(root.ui_expires_at, now=renew_before):
        return False
    root.last_seen_at = now
    root.ui_expires_at = now + timedelta(seconds=BROWSER_SESSION_IDLE_SECONDS)
    # Reissue the signed cookie together with the server's sliding deadline.
    request.session[DEVICE_KEY] = root.id
    if agent is not None:
        root.user_agent = agent
    if address is not None:
        root.ip_address = address
    return True


def close_browser_session(db: Session, request: Request) -> None:
    """Close this UI nonce, retaining the service credentials of the device."""
    identity = request.scope.get("session", {}).get(DEVICE_KEY)
    if not isinstance(identity, str):
        return
    root = db.scalar(select(UserSession).where(UserSession.id == identity).with_for_update()
                     .execution_options(populate_existing=True))
    if root and _cookie_matches(request, root):
        root.ui_nonce_hash = None
        root.ui_expires_at = utcnow()
        root.last_seen_at = utcnow()


def start_browser_session(db: Session, request: Request, user: User, *, reuse_id: str | None = None) -> UserSession:
    """Called after fresh identity proof and cookie nonce rotation, under User lock."""
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(403, "Вход в эту учётную запись сейчас недоступен")
    binding = browser_binding(request)
    root = locked_session(db, user.id, reuse_id) if reuse_id else None
    if not (root and root.kind == "browser" and root.revoked_at is None and root.browser_hash == binding):
        root = UserSession(id=uuid4str(), user_id=user.id, kind="browser", created_at=utcnow(), last_seen_at=utcnow())
        db.add(root)
    now = utcnow()
    root.browser_hash = binding
    root.ui_nonce_hash = hash_token(request.session[NONCE_KEY])
    root.ui_expires_at = now + timedelta(seconds=BROWSER_SESSION_IDLE_SECONDS)
    root.last_seen_at = root.last_login_at = root.authenticated_at = now
    root.user_agent, root.ip_address = user_agent(request), client_ip(request)
    db.flush()
    request.session[DEVICE_KEY] = root.id
    request.state.user_session_id = root.id
    return root


def _new_api_session(db: Session, user: User, request: Request | None) -> UserSession:
    now = utcnow()
    root = UserSession(id=uuid4str(), user_id=user.id, kind="api", created_at=now, last_seen_at=now,
        last_login_at=now, user_agent=user_agent(request), ip_address=client_ip(request))
    db.add(root)
    db.flush()
    return root


def legacy_session_id(user_id: str, client_id: str, family_id: str) -> str:
    cohort = json.dumps([user_id, client_id, family_id], ensure_ascii=True, separators=(",", ":"))
    return str(uuid5(NAMESPACE_URL, "istrust:refresh-family:" + cohort))


def adopt_refresh_session(db: Session, user: User, row: RefreshToken) -> UserSession | None:
    """Attach a genuinely unbound old family; never upgrade a revoked binding."""
    if row.user_session_id:
        return locked_session(db, user.id, row.user_session_id)
    if row.session_epoch != user.session_epoch:
        return None
    family = list(db.scalars(select(RefreshToken).where(RefreshToken.user_id == user.id,
        RefreshToken.client_id == row.client_id, RefreshToken.family_id == row.family_id)
        .order_by(RefreshToken.created_at, RefreshToken.id)))
    if not family:
        return None
    known = {token.user_session_id for token in family if token.user_session_id}
    if len(known) > 1:
        return None
    identity = next(iter(known)) if known else legacy_session_id(user.id, row.client_id, row.family_id)
    root = locked_session(db, user.id, identity)
    if root is None:
        first, last = family[0], family[-1]
        root = UserSession(id=identity, user_id=user.id, kind="legacy", created_at=first.created_at,
            last_seen_at=last.created_at, user_agent=last.user_agent, ip_address=last.ip_address)
        db.add(root)
        db.flush()
    if not token_session_active(root, user.id):
        return None
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.client_id == row.client_id,
        RefreshToken.family_id == row.family_id, RefreshToken.user_session_id.is_(None)).values(user_session_id=root.id))
    row.user_session_id = root.id
    client = db.scalar(select(ClientApplication).where(ClientApplication.client_id == row.client_id))
    if client and db.get(UserSessionClient, (root.id, client.id)) is None:
        db.add(UserSessionClient(user_session_id=root.id, client_application_id=client.id,
                                first_seen_at=family[0].created_at))
    db.flush()
    return root


def session_for_tokens(db: Session, user: User, request: Request | None,
                       *, identity: str | None = None) -> UserSession:
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(401, "Пользователь не найден")
    if identity is not None:
        root = locked_session(db, user.id, identity)
        if not token_session_active(root, user.id):
            raise HTTPException(401, "Refresh token отозван")
        assert root is not None
        return root
    root = browser_session(db, request, user, lock=True) if request is not None else None
    return root or _new_api_session(db, user, request)


def record_session_tokens(db: Session, root: UserSession, client: ClientApplication,
                          *, access_expires_at, fresh_login: bool, request: Request | None) -> None:
    now = utcnow()
    root.last_seen_at = now
    if root.access_expires_at is None or is_expired(root.access_expires_at, now=access_expires_at):
        root.access_expires_at = access_expires_at
    if fresh_login:
        root.last_login_at = now
    if root.kind == "api":
        root.user_agent, root.ip_address = user_agent(request), client_ip(request)
    link = db.get(UserSessionClient, (root.id, client.id))
    if link is None:
        link = UserSessionClient(user_session_id=root.id, client_application_id=client.id, first_seen_at=now)
        db.add(link)
    if fresh_login:
        link.last_login_at = now


def access_session_is_current(db: Session, payload: dict) -> bool:
    subject = payload.get("sub")
    if isinstance(subject, str) and subject.startswith("client:"):
        return True
    if not isinstance(subject, str):
        return False
    if "sid" not in payload:
        return db.scalar(select(User.id).where(User.id == subject, User.is_active.is_(True), User.session_epoch == 0)) is not None
    identity = payload["sid"]
    if not isinstance(identity, str) or not identity:
        return False
    return db.scalar(select(UserSession.id).join(User, User.id == UserSession.user_id).where(UserSession.id == identity,
        UserSession.user_id == subject, User.is_active.is_(True), UserSession.revoked_at.is_(None))) is not None


def refresh_session_is_current(db: Session, row: RefreshToken) -> bool:
    if row.user_session_id is None:
        return db.scalar(select(User.id).where(User.id == row.user_id, User.is_active.is_(True),
            User.session_epoch == row.session_epoch)) is not None
    return access_session_is_current(db, {"sub": row.user_id, "sid": row.user_session_id})


def active_session_condition():
    now = utcnow()
    refresh = exists(select(RefreshToken.id).where(RefreshToken.user_session_id == UserSession.id,
        RefreshToken.user_id == UserSession.user_id, RefreshToken.revoked_at.is_(None), RefreshToken.expires_at > now))
    return and_(UserSession.revoked_at.is_(None), or_(
        and_(UserSession.ui_nonce_hash.is_not(None), UserSession.ui_expires_at > now),
        UserSession.access_expires_at > now, refresh).is_(True))


def _action_owner(db: Session, request: Request, user: User) -> UserSession:
    owner = lock_owner(db, user.id)
    root = browser_session(db, request, owner, lock=True) if owner and owner.is_active else None
    if not root:
        raise HTTPException(401, "Требуется вход")
    return root


def _revoke_session_rows(db: Session, user_id: str, identities: list[str], now) -> None:
    # Bound the parameter list even when the owner has a long device history.
    for offset in range(0, len(identities), 500):
        batch = identities[offset:offset + 500]
        db.execute(update(UserSession).where(UserSession.user_id == user_id, UserSession.id.in_(batch))
            .values(revoked_at=now, ui_nonce_hash=None, ui_expires_at=now))
        db.execute(update(RefreshToken).where(RefreshToken.user_id == user_id,
            RefreshToken.user_session_id.in_(batch), RefreshToken.revoked_at.is_(None)).values(revoked_at=now))
        db.execute(update(AuthCode).where(AuthCode.user_id == user_id,
            AuthCode.user_session_id.in_(batch), AuthCode.consumed_at.is_(None)).values(consumed_at=now))



def revoke_session(db: Session, request: Request, user: User, identity: str) -> bool:
    current = _action_owner(db, request, user)
    target = locked_session(db, user.id, identity)
    if target is None:
        raise HTTPException(404, "Сеанс не найден")
    if target.revoked_at is None:
        _revoke_session_rows(db, user.id, [target.id], utcnow())
        record_audit(db, action="ui.session.revoke", status="success", request=request,
                     actor_user_id=user.id, metadata={"target_id": target.id})
    return current.id == target.id


def revoke_other_sessions(db: Session, request: Request, user: User) -> int:
    current = _action_owner(db, request, user)
    identities = list(db.scalars(select(UserSession.id).where(UserSession.user_id == user.id,
        UserSession.id != current.id, active_session_condition()).order_by(UserSession.id).with_for_update()))
    now = utcnow()
    _revoke_session_rows(db, user.id, identities, now)
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user.id,
        RefreshToken.user_session_id.is_(None), RefreshToken.revoked_at.is_(None)).values(revoked_at=now))
    db.execute(update(AuthCode).where(AuthCode.user_id == user.id, AuthCode.user_session_id.is_(None),
        AuthCode.consumed_at.is_(None)).values(consumed_at=now))
    user.session_epoch += 1
    record_audit(db, action="ui.session.revoke_others", status="success", request=request,
                 actor_user_id=user.id, metadata={"count": len(identities)})
    return len(identities)
