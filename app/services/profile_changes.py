
"""Prove a new contact without replacing the owner's working identifier first."""
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import json
from math import ceil
from typing import Literal
from urllib.parse import urlencode

from fastapi import HTTPException, Request
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.localization import current_locale
from app.models import MailOutboxMessage, OneTimeToken, User
from app.services.credential_digests import matches_otp_digest, otp_digest, token_digests
from app.security import constant_time_equal, hash_token, short_code, utcnow
from app.services.account_identifiers import (
    ensure_unique_identifiers, normalize_account_email, normalize_account_phone,
)
from app.services.device_sessions import lock_owner
from app.services.mail_outbox import enqueue_system_mail_event
from app.services.one_time_tokens import create_one_time_token, is_one_time_token_active, reject_one_time_token_attempt
from app.services.otp_proof import code_material, fresh_code
from app.services.registration import auth_method_enabled
from app.sms import send_sms_otp

ContactField = Literal["email", "phone"]
PURPOSES = {"email": "ui_profile_email", "phone": "ui_profile_phone"}
EMAIL_PROOF_KEY = "profile_email_proof"
COOLDOWN = 60


@dataclass(frozen=True)
class PendingContact:
    id: str
    field: ContactField
    destination: str
    active: bool
    retry_seconds: int
    proved: bool = False
    delivery_failed: bool = False


@dataclass(frozen=True)
class ContactRequest:
    pending: PendingContact
    error: str | None = None


def _owner(db: Session, user: User) -> User:
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(403, "Пользователь не найден")
    return owner


def _binding(user: User, field: ContactField) -> str:
    state = [getattr(user, field), getattr(user, field + "_verified"), user.password_hash]
    if field == "email":
        state.append(user.normalized_email)
    return hash_token(json.dumps(state, ensure_ascii=True, separators=(",", ":")))


def _matches(row: OneTimeToken, user: User, field: ContactField) -> bool:
    previous = (row.extra or {}).get("previous_contact")
    return isinstance(previous, str) and constant_time_equal(previous, _binding(user, field))


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _email_proved(request: Request, user: User, row: OneTimeToken) -> bool:
    marker = request.session.get(EMAIL_PROOF_KEY)
    nonce = request.session.get("ui_session_id")
    return bool(isinstance(marker, dict) and marker.get("id") == row.id
        and marker.get("owner") == user.id and isinstance(nonce, str)
        and isinstance(marker.get("nonce"), str)
        and constant_time_equal(marker["nonce"], hash_token(nonce)))


def _retry_seconds(row: OneTimeToken) -> int:
    return max(0, ceil((_utc(row.created_at) + timedelta(seconds=COOLDOWN) - _utc(utcnow())).total_seconds()))


def _pending(row: OneTimeToken, user: User, field: ContactField, request: Request) -> PendingContact:
    active = is_one_time_token_active(row) and _matches(row, user, field)
    return PendingContact(row.id, field, row.destination or "", active, _retry_seconds(row),
        field == "email" and active and _email_proved(request, user, row))


def pending_contact(db: Session, user: User, field: ContactField, request: Request) -> PendingContact | None:
    identity = request.session.get(f"profile_{field}_pending")
    if not isinstance(identity, str):
        return None
    row = db.scalar(select(OneTimeToken).where(OneTimeToken.id == identity,
        OneTimeToken.user_id == user.id, OneTimeToken.purpose == PURPOSES[field]))
    if row is None:
        clear_pending(request, field, identity)
        return None
    pending = _pending(row, user, field, request)
    if field == "email" and not pending.proved:
        status = db.scalar(select(MailOutboxMessage.status).where(MailOutboxMessage.one_time_token_id == row.id))
        if status in {"failed", "skipped"}:
            return replace(pending, active=False, delivery_failed=True)
    return pending


def clear_pending(request: Request, field: ContactField, identity: str) -> None:
    key = f"profile_{field}_pending"
    if request.session.get(key) == identity:
        request.session.pop(key, None)
    marker = request.session.get(EMAIL_PROOF_KEY)
    if field == "email" and isinstance(marker, dict) and marker.get("id") == identity:
        request.session.pop(EMAIL_PROOF_KEY, None)


def contact_conflict(field: ContactField) -> str:
    if field == "email":
        return "Эта почта уже привязана к другому аккаунту {provider_name}. Укажите другой адрес."
    return "Этот номер уже привязан к другому аккаунту {provider_name}."


def _available(db: Session, owner: User, field: ContactField, destination: str) -> None:
    ensure_unique_identifiers(db, target_id=owner.id,
        email=destination if field == "email" else None, phone=destination if field == "phone" else None,
        conflict_detail=contact_conflict(field))
    if field == "phone" and not auth_method_enabled(db, "sms_otp"):
        raise HTTPException(403, "Изменение номера сейчас недоступно: SMS отключены.")


def _cooldown(db: Session, owner: User, field: ContactField) -> OneTimeToken | None:
    recent = db.scalar(select(OneTimeToken).where(OneTimeToken.user_id == owner.id,
        OneTimeToken.purpose == PURPOSES[field]).order_by(OneTimeToken.created_at.desc()).limit(1))
    if recent:
        remaining = _retry_seconds(recent)
        if remaining:
            raise HTTPException(429, "Подождите минуту перед повторным запросом.", headers={"Retry-After": str(remaining)})
    return recent


def _phone_material(row: OneTimeToken, code: str) -> str:
    return code_material(purpose=PURPOSES["phone"], destination=row.destination,
                       attempt_hash=row.token_hash, code=code)


def _matches_phone_code(row: OneTimeToken, code: str) -> bool:
    expected = row.extra.get("code_hash")
    return isinstance(expected, str) and matches_otp_digest(_phone_material(row, code), expected)


def request_contact_change(db: Session, user: User, field: ContactField, value: str,
                           request: Request) -> ContactRequest:
    owner = _owner(db, user)
    normalizer = normalize_account_email if field == "email" else normalize_account_phone
    destination = normalizer(value)
    if destination is None:
        raise HTTPException(400, "Введите новый адрес или номер.")
    _available(db, owner, field, destination)
    if getattr(owner, field) == destination and getattr(owner, field + "_verified"):
        raise HTTPException(400, "Этот контакт уже подтверждён в вашем профиле.")
    recent = _cooldown(db, owner, field)
    code = None
    if field == "phone":
        code = fresh_code(short_code(6), lambda candidate: recent is not None and _matches_phone_code(recent, candidate))
    now = utcnow()
    db.execute(update(OneTimeToken).where(OneTimeToken.user_id == owner.id,
        OneTimeToken.purpose == PURPOSES[field], OneTimeToken.consumed_at.is_(None)).values(consumed_at=now))
    extra = {"previous_contact": _binding(owner, field)}
    raw = create_one_time_token(db=db, purpose=PURPOSES[field], destination=destination,
        ttl_seconds=get_settings().otp_ttl_seconds, user_id=owner.id, extra=extra)
    db.flush()
    row = db.scalar(select(OneTimeToken).where(OneTimeToken.purpose == PURPOSES[field],
        OneTimeToken.user_id == owner.id, OneTimeToken.token_hash.in_(token_digests(raw))))
    assert row is not None
    if field == "email":
        url = get_settings().public_base_url.rstrip("/") + "/ui/profile/email/verify?" + urlencode({"token": raw})
        message = enqueue_system_mail_event(db, to_user_id=owner.id, event_key="email_verify",
            locale=current_locale(request), values={"url": url}, token=row)
        sent = message.status != "skipped"
    else:
        assert code is not None
        row.extra = {**row.extra, "code_hash": otp_digest(_phone_material(row, code))}
        sent = send_sms_otp(db=db, phone=destination, code=code, request=request, purpose=PURPOSES[field]).sent
    if not sent:
        row.consumed_at = now
    record_audit(db, action=f"ui.profile.{field}.request", status="success" if sent else "failed",
        request=request, actor_user_id=owner.id, metadata={"fields": [field]})
    return ContactRequest(_pending(row, owner, field, request), None if sent else
        "Не удалось начать подтверждение. Попробуйте позже.")


def _active_row(db: Session, user: User, field: ContactField, identity: str) -> OneTimeToken:
    row = db.scalar(select(OneTimeToken).where(OneTimeToken.id == identity,
        OneTimeToken.user_id == user.id, OneTimeToken.purpose == PURPOSES[field])
        .with_for_update().execution_options(populate_existing=True))
    if not row or not is_one_time_token_active(row) or not _matches(row, user, field):
        raise HTTPException(400, "Подтверждение больше не действует. Запросите его ещё раз.")
    return row


def accept_email_link(db: Session, user: User, raw: str, request: Request) -> str:
    row = db.scalar(select(OneTimeToken).where(OneTimeToken.user_id == user.id,
        OneTimeToken.purpose == PURPOSES["email"], OneTimeToken.token_hash.in_(token_digests(raw))))
    nonce = request.session.get("ui_session_id")
    if not row or not is_one_time_token_active(row) or not _matches(row, user, "email") or not isinstance(nonce, str):
        raise HTTPException(400, "Ссылка не принята. Запросите новую или войдите в нужный аккаунт.")
    request.session[EMAIL_PROOF_KEY] = {"id": row.id, "owner": user.id, "nonce": hash_token(nonce)}
    request.session["profile_email_pending"] = row.id
    return row.id


def _apply_contact(db: Session, owner: User, field: ContactField, row: OneTimeToken,
                   request: Request) -> None:
    destination = row.destination
    assert destination is not None
    _available(db, owner, field, destination)
    previous = {owner.email, owner.normalized_email} if field == "email" else {owner.phone}
    previous.discard(None)
    if field == "email":
        owner.email = owner.normalized_email = destination
        owner.email_verified = True
        if owner.ownership_state == "pending":
            owner.ownership_state = "verified"
    else:
        owner.phone = destination
        owner.phone_verified = True
    now = utcnow()
    row.consumed_at = now
    db.flush()
    stale = [OneTimeToken.purpose.in_([PURPOSES[field], "ui_stepup_grant"])]
    if previous:
        stale.append(OneTimeToken.destination.in_(previous))
    db.execute(update(OneTimeToken).where(OneTimeToken.user_id == owner.id,
        OneTimeToken.id != row.id, OneTimeToken.consumed_at.is_(None), or_(*stale)).values(consumed_at=now))
    record_audit(db, action="ui.profile.update", status="success", request=request,
        actor_user_id=owner.id, metadata={"fields": [field]})


def confirm_email_change(db: Session, user: User, identity: str, request: Request) -> None:
    owner = _owner(db, user)
    row = _active_row(db, owner, "email", identity)
    if not _email_proved(request, owner, row):
        raise HTTPException(403, "Сначала откройте ссылку из письма на новую почту.")
    _apply_contact(db, owner, "email", row, request)


def confirm_phone_change(db: Session, user: User, identity: str, code: str, request: Request) -> bool:
    owner = _owner(db, user)
    row = _active_row(db, owner, "phone", identity)
    _available(db, owner, "phone", row.destination or "")
    candidate = code.strip()
    if not (len(candidate) == 6 and candidate.isascii() and candidate.isdigit()
        and _matches_phone_code(row, candidate)):
        reject_one_time_token_attempt(db, row, request=request,
            action="ui.profile.phone.confirm", actor_user_id=owner.id)
        return False
    _apply_contact(db, owner, "phone", row, request)
    return True


def cancel_contact_change(db: Session, user: User, identity: str, request: Request) -> ContactField:
    owner = _owner(db, user)
    row = db.scalar(select(OneTimeToken).where(OneTimeToken.id == identity,
        OneTimeToken.user_id == owner.id, OneTimeToken.purpose.in_(PURPOSES.values()))
        .with_for_update().execution_options(populate_existing=True))
    if row is None:
        raise HTTPException(404, "Проверка не найдена.")
    field: ContactField = "email" if row.purpose == PURPOSES["email"] else "phone"
    if row.consumed_at is None:
        row.consumed_at = utcnow()
        record_audit(db, action="ui.profile.contact.cancel", status="success", request=request,
            actor_user_id=owner.id, metadata={"fields": [field]})
    return field
