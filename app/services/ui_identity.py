"""Идентификация пользователя и сессия размещённого интерфейса."""

from __future__ import annotations



from fastapi import Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models import User
from app.security import normalize_email, normalize_phone, verify_user_password
from app.services.totp_verification import verify_confirmed_totp
from app.services.ui_navigation import safe_next


def find_user_by_identifier(db: Session, identifier: str) -> User | None:
    """Найти пользователя по логину, email или номеру телефона."""

    cleaned_identifier = identifier.strip()
    normalized_email = normalize_email(cleaned_identifier) if "@" in cleaned_identifier else None
    normalized_phone = (
        normalize_phone(cleaned_identifier) if any(ch.isdigit() for ch in cleaned_identifier) else None
    )
    username = cleaned_identifier.lower()
    conditions = [User.username == username]
    if normalized_email:
        conditions.append(User.normalized_email == normalized_email)
    if normalized_phone:
        conditions.append(User.phone == normalized_phone)
    return db.execute(select(User).where(or_(*conditions))).scalar_one_or_none()


def current_user(request: Request, db: Session) -> User | RedirectResponse:
    """Вернуть активного пользователя сессии или перенаправление на вход."""

    user = session_user(request, db)
    return user if user else RedirectResponse("/ui/login", status_code=status.HTTP_303_SEE_OTHER)



def session_user(request: Request, db: Session) -> User | None:
    """One browser identity boundary for hosted pages and OAuth authorization."""
    from app.services.device_sessions import DEVICE_KEY, browser_session, touch_browser_session
    user_id = request.session.get("user_id")
    user = db.get(User, user_id) if isinstance(user_id, str) else None
    root = browser_session(db, request, user) if user and user.is_active else None
    if not user or not root:
        for key in ("user_id", DEVICE_KEY, "ui_session_id", "ui_stepup"):
            request.session.pop(key, None)
        return None
    request.state.user_session_id = root.id
    if request.method == "GET" and touch_browser_session(root, request):
        # GET adapters resolve identity before domain writes; POST retains its transaction.
        db.commit()
    return user


def reauth_ok(
    db: Session,
    user: User,
    current_password: str | None,
    mfa_code: str | None,
    *, request: Request | None = None,
) -> bool:

    """Проверить повторное подтверждение паролем или подтверждённым TOTP."""


    if request is not None and (current_password or mfa_code):
        from app.services.device_sessions import browser_session, lock_owner
        from app.services.mfa_writes import verify_existing_method
        from app.services.ui_step_up import grant_confirmation
        if (not (owner := lock_owner(db, user.id)) or not owner.is_active
                or not browser_session(db, request, owner, lock=True)):
            return False
        method = verify_existing_method(db, owner, current_password, mfa_code)
        if not method:
            return False
        grant_confirmation(db, request, owner, method)
        return True
    if request is not None:
        from app.services.ui_step_up import enforce_confirmation
        enforce_confirmation(db, request, user)
        return True
    password_valid = bool(current_password and user.password_hash and verify_user_password(current_password, user.password_hash))
    return password_valid or bool(mfa_code and verify_confirmed_totp(db, user.id, mfa_code).factor)



def clear_hosted_state(request: Request) -> None:
    """Clear the hosted identity without signing out a separate console session."""
    admin_session = request.session.get("admin_session")
    request.session.clear()
    if isinstance(admin_session, str):
        request.session["admin_session"] = admin_session


def issue_session(request: Request, user: User) -> None:
    """Выдать UI-сессию, сохранив ожидающий OAuth-запрос."""

    oauth_request = request.session.get("oauth_request")
    browser = request.session.get("auth_browser")
    clear_hosted_state(request)
    if browser:
        request.session["auth_browser"] = browser
    if oauth_request:
        request.session["oauth_request"] = oauth_request
    request.session["user_id"] = user.id

    from app.security import jwt_now, random_token
    request.session["ui_session_id"] = random_token(32)
    request.session["ui_primary_at"] = int(jwt_now().timestamp())



def close_hosted_identity(request: Request, db: Session) -> None:
    from app.services.ui_step_up import revoke_grant
    from app.services.device_sessions import close_browser_session
    revoke_grant(db, request)
    db.flush()
    close_browser_session(db, request)



def complete_hosted_login(
    request: Request, db: Session, user: User, next_path: str, *, mfa_verified: bool = False,
    first_factor: str | None = None,
) -> str:
    """Apply account gates to a proved identity before choosing its continuation."""
    from fastapi import HTTPException
    from app.services.ui_login_mfa import begin_mfa_login
    from app.services.ui_auth_context import confirmed_continuation
    from app.services.device_sessions import DEVICE_KEY, lock_owner, start_browser_session
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(403, "Вход в эту учётную запись сейчас недоступен")
    user = owner
    next_path = safe_next(next_path)
    if user.mfa_required and not mfa_verified:

        if not first_factor:
            raise HTTPException(401, "Попытка входа завершена. Начните вход заново.")
        begin_mfa_login(request, db, user, next_path, first_factor=first_factor)
        return "/ui/login/mfa"
    previous_session = request.session.get(DEVICE_KEY)
    close_hosted_identity(request, db)
    issue_session(request, user)
    root = start_browser_session(db, request, user, reuse_id=previous_session if isinstance(previous_session, str) else None)
    next_path = confirmed_continuation(db, request, root, next_path)
    if user.must_change_password:
        request.session["first_login_next"] = next_path
        return "/ui/security/password"
    return next_path
