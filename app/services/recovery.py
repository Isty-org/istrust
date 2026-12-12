from __future__ import annotations





import logging
from dataclasses import dataclass, field
from datetime import timedelta

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.localization import current_locale, translate
from app.models import OneTimeToken, User
from app.services.credential_digests import token_digests
from app.services import registration_documents
from app.security import (
    normalize_email,
    normalize_phone,
    random_token,
    short_code,
    utcnow,
)
from app.services.one_time_tokens import consume_one_time_token as consume_token
from app.services.one_time_tokens import (
    create_one_time_token,
    email_verification_dispatch_is_pending,
)
from app.services.mail_outbox import enqueue_system_mail_event
from app.services.password_assignment import new_password_hash
from app.services.device_sessions import lock_destination_owner
from app.services.otp_attempts import UI_ATTEMPT, prepare_attempt
from app.services.otp_proof import check_delivery_rate
from app.services.registration import auth_method_enabled
from app.services.registration_ownership import confirm_email_owner, email_target
from app.settings_store import get_setting
from app.sms import send_sms_otp


settings = get_settings()
logger = logging.getLogger("istrust.recovery")
NEUTRAL_RECOVERY_MESSAGE = "Если канал доступен, мы отправили инструкцию."
EMAIL_VERIFICATION_REQUEST_COOLDOWN = timedelta(minutes=1)


@dataclass(frozen=True)
class OtpRequestResult:
    status: str
    channel: str
    destination: str
    attempt_id: str = field(repr=False)



def _deliver_stored_email(
    db: Session,
    *,
    event_key: str,
    language: str,
    values: dict[str, str],
    request: Request | None,
    audit_action: str,
    actor_user_id: str | None = None,
    token: OneTimeToken | None = None,
) -> bool:
    """Queue with the token and audit record in the caller's transaction."""
    try:
        enqueue_system_mail_event(
            db,
            to_user_id=actor_user_id,
            event_key=event_key,
            locale=language,
            values=values,
            token=token,
        )
        audit_status = "success"
    except Exception:
        db.rollback()
        logger.error("Email dispatch failed for event_key=%s", event_key)
        audit_status = "failed"
    record_audit(
        db, action=audit_action, status=audit_status, request=request,
        actor_user_id=actor_user_id,
    )
    db.commit()
    return audit_status == "success"


def consume_one_time_token(db: Session, purpose: str, token: str) -> OneTimeToken:
    row = consume_token(db, purpose, token)
    if row is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Ссылка или код недействительны")
    return row


def request_password_reset(db: Session, email: str, request: Request | None, *, audit_action: str) -> str:
    language = current_locale(request)
    if not auth_method_enabled(db, "password"):
        record_audit(db, action=audit_action, status="blocked", request=request, metadata={"reason": "password_disabled"})
        return translate(NEUTRAL_RECOVERY_MESSAGE, language)
    normalized = normalize_email(email)
    user = lock_destination_owner(db, "email", normalized)
    if user:
        token = create_one_time_token(
            db=db,
            purpose="password_reset",
            destination=normalized or email,
            ttl_seconds=3600,
            user_id=user.id, extra=email_target(user),
        )
        db.flush()
        token_row = db.execute(
            select(OneTimeToken).where(OneTimeToken.token_hash.in_(token_digests(token)))
        ).scalar_one()
        reset_url = f"{settings.public_base_url}/ui/reset-password?token={token}"
        _deliver_stored_email(
            db, event_key="password_reset",
            language=language, values={"url": reset_url}, request=request,
            audit_action=audit_action, actor_user_id=user.id, token=token_row,
        )
    else:
        record_audit(db, action=audit_action, status="neutral", request=request, metadata={"reason": "user_not_found"})
    return translate(NEUTRAL_RECOVERY_MESSAGE, language)


def request_email_verification(
    db: Session,
    email: str,
    request: Request | None,
    *,
    audit_action: str,
) -> str:
    """Request a replacement email verification link without revealing account state."""
    language = current_locale(request)
    normalized = normalize_email(email)
    if not normalized:
        record_audit(db, action=audit_action, status="neutral", request=request)
        return translate(NEUTRAL_RECOVERY_MESSAGE, language)

    user = db.execute(
        select(User).where(User.normalized_email == normalized).with_for_update()
    ).scalar_one_or_none()
    if not user or not user.is_active or user.email_verified or not user.email:
        record_audit(db, action=audit_action, status="neutral", request=request)
        return translate(NEUTRAL_RECOVERY_MESSAGE, language)

    now = utcnow()
    previous_tokens = db.execute(
        select(OneTimeToken)
        .where(
            OneTimeToken.purpose == "email_verify",
            OneTimeToken.user_id == user.id,
            OneTimeToken.consumed_at.is_(None),
        )
        .with_for_update()
    ).scalars().all()
    if any(email_verification_dispatch_is_pending(row, now=now) for row in previous_tokens):
        record_audit(db, action=audit_action, status="blocked", request=request, actor_user_id=user.id)
        return translate(NEUTRAL_RECOVERY_MESSAGE, language)

    recent_request = db.execute(
        select(OneTimeToken.id)
        .where(
            OneTimeToken.purpose == "email_verify",
            OneTimeToken.user_id == user.id,
            OneTimeToken.created_at > now - EMAIL_VERIFICATION_REQUEST_COOLDOWN,
        )
        .limit(1)
    ).scalar_one_or_none()
    if recent_request:
        record_audit(db, action=audit_action, status="blocked", request=request, actor_user_id=user.id)
        return translate(NEUTRAL_RECOVERY_MESSAGE, language)

    for previous_token in previous_tokens:
        previous_token.consumed_at = now

    token = create_one_time_token(
        db=db,
        purpose="email_verify",
        destination=normalized,
        ttl_seconds=24 * 3600,
        user_id=user.id, extra=email_target(user),
    )
    db.flush()
    dispatch_token = db.execute(
        select(OneTimeToken).where(OneTimeToken.token_hash.in_(token_digests(token))).with_for_update()
    ).scalar_one()
    verification_url = f"{settings.public_base_url}/ui/verify-email?token={token}"
    user_id = user.id

    _deliver_stored_email(
        db,
        event_key="email_verify",
        language=language,
        values={"url": verification_url},
        request=request,
        audit_action=audit_action,
        actor_user_id=user_id,
        token=dispatch_token,
    )

    return translate(NEUTRAL_RECOVERY_MESSAGE, language)


def confirm_password_reset(db: Session, token: str, new_password: str, request: Request | None, *, audit_action: str) -> User:

    from app.services.credential_revocation import revoke_account_access
    from app.services.db_locks import sqlite_write_lock
    if not sqlite_write_lock(db):
        raise HTTPException(409, "Состояние аккаунта изменилось. Повторите действие.")
    row = consume_one_time_token(db, "password_reset", token)
    user = db.get(User, row.user_id)
    if (not user or not user.is_active or not user.normalized_email
            or user.normalized_email != normalize_email(row.destination) or not auth_method_enabled(db, "password")):
        raise HTTPException(400, "Ссылка или код недействительны")
    replacement = new_password_hash(new_password, email=user.normalized_email, username=user.username)
    user = confirm_email_owner(db, request, user, row)
    user.password_hash = replacement
    user.must_change_password = False
    user.failed_login_count = 0
    revoke_account_access(db, user.id)
    record_audit(db, action=audit_action, status="success", request=request, actor_user_id=user.id)
    return user


def request_magic_link(
    db: Session,
    email: str,
    request: Request | None,
    *,
    client_id: str | None,
    client_id_explicit: bool = False,
    direct_binding: str | None = None,
    scope: str | None = None,
    redirect_to: str | None,
    audit_action: str,
) -> str:
    language = current_locale(request)
    if not auth_method_enabled(db, "magic_link"):
        record_audit(db, action=audit_action, status="blocked", request=request, metadata={"reason": "magic_disabled"})
        return translate(NEUTRAL_RECOVERY_MESSAGE, language)
    normalized = normalize_email(email)
    user = lock_destination_owner(db, "email", normalized)
    if not user:
        if not get_setting(db, "allow_registration", True):
            record_audit(db, action=audit_action, status="neutral", request=request, metadata={"reason": "user_not_found"})
            return translate(NEUTRAL_RECOVERY_MESSAGE, language)
        documents = registration_documents.automatic_registration(db)
        if documents is None:
            return translate(NEUTRAL_RECOVERY_MESSAGE, language)
        user = User(email=email, normalized_email=normalized, email_verified=False, phone_verified=True)
        db.add(user)
        db.flush()
        registration_documents.add_registration_receipt(db, user.id, documents, language=language, consent=False)
    token = create_one_time_token(
        db=db,
        purpose="magic_link",
        destination=normalized or email,
        ttl_seconds=900,
        user_id=user.id,
        extra={
            "client_id": client_id or settings.default_client_id,
            "client_id_explicit": client_id_explicit,
            "direct_binding": direct_binding,
            "scope": scope,
            "redirect_to": redirect_to,
            **email_target(user),
        },
    )
    db.flush()
    token_row = db.execute(
        select(OneTimeToken).where(OneTimeToken.token_hash.in_(token_digests(token)))
    ).scalar_one()
    url = f"{settings.public_base_url}/ui/magic?token={token}"
    _deliver_stored_email(
        db, event_key="magic_link", language=language,
        values={"url": url}, request=request, audit_action=audit_action,
        actor_user_id=user.id, token=token_row,
    )
    return translate(NEUTRAL_RECOVERY_MESSAGE, language)


def request_otp(
    db: Session,
    *,
    destination: str,
    channel: str,
    client_id: str | None,
    client_id_explicit: bool = False,
    direct_binding: str | None = None,
    scope: str | None = None,
    request: Request,
    bind_attempt: bool = False,
    audit_action: str,
) -> OtpRequestResult:
    language = current_locale(request)
    method = "email_otp" if channel == "email" else "sms_otp"
    attempt = random_token(32)
    if channel not in {"email", "sms"}:
        raise HTTPException(400, "Некорректный канал")
    normalized = normalize_email(destination) if channel == "email" else normalize_phone(destination)
    if not normalized or len(normalized) > 320:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Проверьте адрес или номер")
    result = OtpRequestResult(translate("Код отправлен, если канал доступен", language), channel, normalized, attempt)
    if not auth_method_enabled(db, method):
        record_audit(db, action=audit_action, status="blocked", request=request, metadata={"channel": channel})
        return result
    prepared = prepare_attempt(
        db, channel=channel, destination=normalized, client_id=client_id, request=request,
        bound=bind_attempt, attempt=attempt, candidate=short_code(6),
        extra={"client_id_explicit": client_id_explicit, "direct_binding": direct_binding, "scope": scope},
    )
    if not prepared:
        return result
    row, code, previous = prepared
    if row.extra.get(f"{channel}_subject") is None:
        documents = (registration_documents.available_for_registration(db) if channel == "email" and client_id is None
                     else registration_documents.automatic_registration(db))
        if documents is None:
            if client_id is None:
                request.session[UI_ATTEMPT] = attempt
            return result
    try:
        check_delivery_rate(normalized, channel)
    except HTTPException as exc:
        if exc.status_code in {429, 503} and registration_documents.automatic_registration(db) is None:
            if client_id is None:
                request.session[UI_ATTEMPT] = attempt
            return result
        raise
    if channel == "sms":
        sent = send_sms_otp(db=db, phone=normalized, code=code, request=request, purpose="otp_login").sent
        record_audit(db, action=audit_action, status="success" if sent else "failed", request=request,
                     metadata={"channel": channel})
        if not sent:
            return result
    for old in previous:
        if old.consumed_at is None:
            old.consumed_at = utcnow()
    db.add(row)
    db.flush()
    if channel == "email" and not _deliver_stored_email(
        db, event_key="email_otp", language=language, values={"code": code},
        request=request, audit_action=audit_action, token=row,
    ):
        return result
    if client_id is None:
        request.session[UI_ATTEMPT] = attempt
    return result
