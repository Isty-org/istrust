from __future__ import annotations






from dataclasses import dataclass

from fastapi import HTTPException, Request, status
from pydantic import EmailStr
from sqlalchemy.exc import IntegrityError
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.localization import current_locale
from app.models import OneTimeToken, User
from app.services.credential_digests import token_digests
from app.security import normalize_email, normalize_phone
from app.services.password_assignment import new_password_hash
from app.services.one_time_tokens import (
    create_one_time_token,
)
from app.services.mail_outbox import enqueue_system_mail_event
from app.services.account_profile import normalize_display_name
from app.services.registration_ownership import email_target, remember_registration
from app.services import registration_documents
from app.services.ui_auth_context import browser_binding
from app.settings_store import get_setting


settings = get_settings()
@dataclass(frozen=True)
class RegistrationInput:
    email: EmailStr | str | None
    phone: str | None
    username: str | None
    password: str | None
    client_id: str | None = None
    consent_personal_data: bool = False
    display_name: str | None = None
    documents_version: str | None = None


def auth_method_enabled(db: Session, method: str) -> bool:
    return method in set(get_setting(db, "enabled_auth_methods", []))


def create_implicit_account(db: Session, user: User, *, language: str) -> User:
    documents = registration_documents.automatic_registration(db)
    if documents is None:
        raise HTTPException(409, registration_documents.EXPLICIT_REGISTRATION)
    db.add(user)
    db.flush()
    registration_documents.add_registration_receipt(db, user.id, documents, language=language, consent=False)
    return user


def register_user(db: Session, payload: RegistrationInput, request: Request | None, *, audit_action: str) -> User | None:
    if not get_setting(db, "allow_registration", True):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Регистрация сейчас недоступна")
    documents = registration_documents.submitted_documents(db, payload.documents_version)
    requires_consent = get_setting(db, "require_personal_data_consent", True)
    if requires_consent and not payload.consent_personal_data:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Нужно подтвердить согласие на обработку персональных данных",
        )
    if not any([payload.email, payload.phone, payload.username]):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Укажите email, телефон или имя пользователя")
    if payload.password and not auth_method_enabled(db, "password"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Регистрация с паролем недоступна")

    normalized_email = normalize_email(str(payload.email)) if payload.email else None
    phone = normalize_phone(payload.phone)
    username = payload.username.lower().strip() if payload.username else None

    user = User(
        display_name=normalize_display_name(payload.display_name),
        email=str(payload.email) if payload.email else None,
        normalized_email=normalized_email,
        phone=phone,
        username=username,
        password_hash=new_password_hash(payload.password, email=normalized_email, username=username) if payload.password else None,
        email_verified=False if payload.email else True,
        ownership_state="pending" if normalized_email else "verified",
        phone_verified=False if payload.phone else True,
    )
    if normalized_email and request is not None and "session" in getattr(request, "scope", {}):
        browser_binding(request)
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        if normalized_email:
            identifiers = [User.normalized_email == normalized_email]
            if username:
                identifiers.append(User.username == username)
            if phone:
                identifiers.append(User.phone == phone)
            if db.scalar(select(User.id).where(or_(*identifiers)).limit(1)):
                return None
            raise
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Учётная запись уже существует") from exc

    # Older native/API callers could assert consent without identifying the version shown.
    registration_documents.add_registration_receipt(db, user.id, documents, language=current_locale(request),
        consent=bool(requires_consent and payload.consent_personal_data and payload.documents_version is not None))
    if user.email:
        remember_registration(db, request, user)
        token = create_one_time_token(
            db=db,
            purpose="email_verify",
            destination=user.normalized_email or user.email,
            ttl_seconds=24 * 3600,
            user_id=user.id,
            extra=email_target(user),
        )
        db.flush()
        dispatch_token = db.execute(
            select(OneTimeToken).where(OneTimeToken.token_hash.in_(token_digests(token)))
        ).scalar_one()
    record_audit(db, action=audit_action, status="success", request=request, actor_user_id=user.id,
                 metadata={"personal_data_consent": payload.consent_personal_data,
                           "documents_version_presented": payload.documents_version is not None})
    if user.email:
        enqueue_system_mail_event(
            db,
            to_user_id=user.id,
            event_key="email_verify",
            locale=current_locale(request),
            values={"url": f"{settings.public_base_url}/ui/verify-email?token={token}"},
            token=dispatch_token,
        )
        record_audit(
            db,
            action="auth.email.verification.request",
            status="success",
            request=request,
            actor_user_id=user.id,
        )
        db.commit()
    return user
