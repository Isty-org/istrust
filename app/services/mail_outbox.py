






from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import exists, func, or_, select
from sqlalchemy.orm import Session, sessionmaker

import app.mailer as mailer
from app.mailer import valid_mail_address
from app.config import get_settings
from app.models import (
    MailDeliveryEvent,
    MailOutboxMessage,
    MailPayload,
    MailWorkerHeartbeat,
    OneTimeToken,
    User,
    utcnow,
    uuid4str,
)
from app.operator_runtime import component, enabled
from app.security import decrypt_secret, encrypt_secret, hash_token, is_expired
from app.services.ciphertexts import CipherKeyUnavailable, InvalidCiphertext
from app.services import smtp_observation
from app.services.mail_templates import render_mail
from app.services.one_time_tokens import is_one_time_token_active
from app.services.mail_suppression import is_suppressed
from app.services.mail_dispatch import APPLICATION_PAYLOAD_TTL, MailDispatchDeferred, WINDOW_GUARD_SECONDS


SECURITY_EVENT_KEYS = frozenset(
    {
        "email_verify",
        "password_reset",
        "magic_link",
        "email_otp",
        "step_up",
        "mfa_backup_code_used",
        "mfa_factor_changed",
    }
)
SYSTEM_NOTIFICATION_TTL = timedelta(days=7)
MAIL_LEASE = timedelta(seconds=90)
MAIL_WORKER_STALE_AFTER = timedelta(seconds=90)
MAIL_RETRY_LIMIT = 8
MAIL_RETRY_BASE = timedelta(seconds=30)
MAIL_RETRY_MAX = timedelta(minutes=15)
MAIL_EXPIRY_SAFETY_MARGIN = timedelta(seconds=WINDOW_GUARD_SECONDS)
TERMINAL_STATUSES = frozenset({"accepted", "failed", "skipped", "uncertain", "cancelled"})
SAFE_ERROR_CATEGORIES = frozenset(
    {"authentication", "tls", "timeout", "connection", "configuration", "unconfigured", "suppressed"}
)


@dataclass(frozen=True)
class _MailAttempt:
    message_id: str
    correlation_id: str
    event_key: str
    template_revision_id: str | None
    transport_revision_id: str | None
    recipient: str
    subject: str
    text: str
    sender: Any | None
    config: Any
    attempt_number: int
    worker_id: str
    html: str | None = None
    feedback_id: str = ""


class _MailAttemptAborted(Exception):
    """A pre-connect guard finalized or no longer owns the row."""


class _MailAttemptPreconnectFailure(Exception):
    """The pre-connect database guard failed before SMTP could start."""


def enqueue_system_mail_event(
    db: Session,
    *,
    to_user_id: str | None,
    event_key: str,
    locale: str,
    values: dict[str, str],
    token: OneTimeToken | None = None,
    priority: int = 0,
    auth_client_id: str | None = None,
) -> MailOutboxMessage:
    """Render and persist one encrypted system message in the caller's transaction."""
    if event_key not in SECURITY_EVENT_KEYS:
        raise ValueError("invalid_security_mail_event")
    if token is not None:
        if token not in db:
            db.add(token)
            db.flush()
        if not is_one_time_token_active(token):
            raise ValueError("inactive_mail_token")
        if to_user_id is not None and token.user_id not in (None, to_user_id):
            raise ValueError("mail_token_user_mismatch")
        to_user_id = to_user_id or token.user_id
    elif to_user_id is None:
        raise ValueError("system_mail_recipient_required")


    sender = None
    design = None
    if auth_client_id and event_key == "email_otp" and token and token.purpose == "ui_email_delivery":
        from app.services.auth_mail_branding import auth_mail_branding, auth_mail_design
        app_name, sender = auth_mail_branding(db, auth_client_id)
        if app_name:
            values = {**values, "app_name": app_name}
        if sender:
            token.extra = {**(token.extra or {}), "auth_client_id": auth_client_id}
            design = auth_mail_design(db, auth_client_id, sender=sender)
    rendered = render_mail(db, event_key=event_key, locale=locale, values=values, design=design)
    now = utcnow()
    payload = MailPayload(
        id=uuid4str(),
        event_key=event_key,
        category="security",
        subject_ciphertext=encrypt_secret(rendered.subject, purpose="mail-subject"),
        text_ciphertext=encrypt_secret(rendered.text, purpose="mail-text"),
        html_ciphertext=encrypt_secret(rendered.html, purpose="mail-html") if rendered.html is not None else None,
        template_revision_id=rendered.revision_id,
        from_address=sender.address if sender else None,
        from_name=sender.name if sender else None,
        expires_at=token.expires_at if token is not None else now + SYSTEM_NOTIFICATION_TTL,
    )
    db.add(payload)
    db.flush()
    message = MailOutboxMessage(
        id=uuid4str(),
        correlation_id=uuid4str(),
        payload_id=payload.id,
        user_id=to_user_id,
        one_time_token_id=token.id if token is not None else None,
        valid_until=token.expires_at if token is not None else None,
        priority=priority,
        status="pending",
        attempts=0,
        next_attempt_at=now,
    )
    db.add(message)
    user = db.get(User, to_user_id) if to_user_id else None
    address = token.destination if token else (user.email if user else None)
    if address and is_suppressed(db, address, None, "security"):
        message.status = "skipped"
        payload.subject_ciphertext = payload.text_ciphertext = None
        payload.html_ciphertext = None
    return message


def enqueue_application_mail(
    db: Session,
    *,
    application_job_id: str,
    user_ids: Sequence[str],
    sender_address: str,
    sender_name: str | None = None,
    subject: str,
    text: str,
    payload_expires_at: datetime | None = None,
    valid_until: datetime | None = None,
) -> MailPayload:
    operator = component("mail")
    if operator is None:
        raise ValueError("application_mail_unavailable")
    return operator.enqueue_application_mail(
        db, application_job_id=application_job_id, user_ids=user_ids, sender_address=sender_address,
        sender_name=sender_name, subject=subject, text=text, payload_expires_at=payload_expires_at,
        valid_until=valid_until,
    )


def claim_mail_message(
    session_factory: sessionmaker,
    *,
    worker_id: str,
    now: datetime | None = None,
    category: str | None = None,
) -> str | None:
    """Lease one eligible message in a short transaction before any SMTP I/O."""
    current_time = now or utcnow()
    with session_factory() as db:
        _recover_expired_leases(db, current_time)
        statement = (
            select(MailOutboxMessage)
            .join(MailPayload, MailPayload.id == MailOutboxMessage.payload_id)
            .where(
                MailOutboxMessage.status.in_(("pending", "retrying")),
                MailOutboxMessage.next_attempt_at <= current_time,
                MailOutboxMessage.lease_owner.is_(None),
                MailOutboxMessage.lease_expires_at.is_(None),
            )
            .order_by(MailOutboxMessage.priority, MailOutboxMessage.created_at, MailOutboxMessage.id)
            .with_for_update(skip_locked=True, of=MailOutboxMessage)
            .limit(1)
        )
        operator = component("mail")
        if operator is None:
            statement = statement.where(MailPayload.category == "security")
        if category is not None:
            statement = statement.where(MailPayload.category == category)
        message = db.scalar(statement)
        if message is None:
            db.commit()
            return None
        payload = db.get(MailPayload, message.payload_id)
        if operator is not None and payload is not None and payload.category == "application":
            retry_at = operator.application_rate_limit_retry_at(db, current_time)
            if retry_at is not None:
                message.next_attempt_at = retry_at
                message.updated_at = current_time
                db.commit()
                return None
        message.lease_owner = worker_id
        message.lease_expires_at = current_time + MAIL_LEASE
        message.attempts += 1
        message.smtp_attempt_started_at = None
        message.wait_reason = None
        message.updated_at = current_time
        message_id = message.id
        db.commit()
        return message_id


def process_next_mail_message(
    session_factory: sessionmaker, *, worker_id: str, category: str | None = None,
) -> bool:
    """Process at most one row; SMTP happens after the lease transaction commits."""
    message_id = claim_mail_message(session_factory, worker_id=worker_id, category=category)
    if message_id is None:
        return False
    try:
        attempt = _prepare_mail_attempt(session_factory, message_id=message_id, worker_id=worker_id)
    except (CipherKeyUnavailable, InvalidCiphertext):
        _defer_unstarted_mail_attempt(session_factory, message_id=message_id, worker_id=worker_id,
                                      encryption_unavailable=True)
        return True
    if attempt is None:
        return True
    smtp_authorized = False
    channel_failure = False
    result: tuple[str, str | None, bool, bool]

    def before_connect() -> None:
        nonlocal smtp_authorized
        try:
            _mark_smtp_attempt_started(session_factory, attempt=attempt, worker_id=worker_id)
        except _MailAttemptAborted:
            raise
        except (CipherKeyUnavailable, InvalidCiphertext):
            raise
        except Exception as exc:
            raise _MailAttemptPreconnectFailure from exc
        smtp_authorized = True

    try:
        operator = component("mail")
        external_id = operator.polling_message_id(attempt.feedback_id) if operator is not None else None
        mime_options = {"html": attempt.html} if attempt.html is not None else {}
        mailer._send(
            attempt.config,
            attempt.recipient,
            attempt.subject,
            attempt.text,
            sender=attempt.sender,
            message_id=f"<{external_id}>" if external_id else f"<{attempt.correlation_id}@mail.istrust.invalid>",
            before_connect=before_connect,
            feedback_id=attempt.feedback_id if operator is not None else None,
            **mime_options,
        )
    except _MailAttemptAborted:
        return True
    except (CipherKeyUnavailable, InvalidCiphertext):
        if smtp_authorized:
            raise
        _defer_unstarted_mail_attempt(session_factory, message_id=message_id, worker_id=worker_id,
                                      encryption_unavailable=True)
        return True
    except _MailAttemptPreconnectFailure:
        _defer_unstarted_mail_attempt(session_factory, message_id=message_id, worker_id=worker_id)
        return True
    except Exception as exc:
        result = _mail_failure_result(exc, attempt.attempt_number)
        channel_failure = isinstance(exc, mailer.MailTransportFailure) and exc.channel_failure
        if not smtp_authorized:
            if result[2] and not result[3]:
                _defer_unstarted_mail_attempt(session_factory, message_id=message_id, worker_id=worker_id,
                                          failed_transport=attempt.config if channel_failure else None)
            else:
                _finish_mail_preflight_failure(
                    session_factory, attempt=attempt, worker_id=worker_id, channel_failure=channel_failure
                )
            return True
    else:
        if not smtp_authorized:
            # A worker adapter that skipped the pre-connect guard must fail closed.
            _defer_unstarted_mail_attempt(session_factory, message_id=message_id, worker_id=worker_id)
            return True
        result = ("accepted", None, False, False)
    _record_attempt_result(session_factory, attempt=attempt, result=result, channel_failure=channel_failure)
    return True


def _prepare_mail_attempt(
    session_factory: sessionmaker,
    *,
    message_id: str,
    worker_id: str,
) -> _MailAttempt | None:
    with session_factory() as db:
        current_time = utcnow()
        sendable = _lock_sendable_mail_message(
            db, message_id=message_id, worker_id=worker_id, now=current_time
        )
        if sendable is None:
            db.commit()
            return None
        message, payload, recipient, sender = sendable
        try:
            subject = decrypt_secret(payload.subject_ciphertext or "", purpose="mail-subject")
            text = decrypt_secret(payload.text_ciphertext or "", purpose="mail-text")

            operator = component("mail")
            if operator is not None:
                text = operator.delivery_text(db, message, text)
            html = decrypt_secret(payload.html_ciphertext, purpose="mail-html") if payload.html_ciphertext else None
        except InvalidCiphertext:
            raise
        except ValueError:
            _finish_without_attempt(db, message, payload, "failed", "configuration", current_time)
            db.commit()
            return None

        try:
            config = mailer.active_smtp_config(db)
        except (CipherKeyUnavailable, InvalidCiphertext):
            raise
        except Exception:
            _finish_without_attempt(db, message, payload, "retrying", "unconfigured", current_time)
            db.commit()
            return None
        if config is None:
            _finish_without_attempt(db, message, payload, "retrying", "unconfigured", current_time)
            db.commit()
            return None
        attempt = _MailAttempt(
            message_id=message.id,
            correlation_id=message.correlation_id,
            event_key=payload.event_key,
            template_revision_id=payload.template_revision_id,
            transport_revision_id=config.revision_id,
            recipient=recipient,
            subject=subject,
            text=text,
            sender=sender,
            config=config,
            attempt_number=message.attempts,
            worker_id=worker_id,
            html=html,
            feedback_id=uuid4str(),
        )
        db.commit()
        return attempt


def _lock_sendable_mail_message(
    db: Session,
    *,
    message_id: str,
    worker_id: str,
    now: datetime,
) -> tuple[MailOutboxMessage, MailPayload, str, Any | None] | None:
    snapshot = db.get(MailOutboxMessage, message_id)
    if snapshot is None:
        return None
    job = _get_application_job(db, snapshot, lock=True)
    message = db.scalar(
        select(MailOutboxMessage)
        .where(MailOutboxMessage.id == message_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        message is None
        or message.lease_owner != worker_id
        or message.status not in {"pending", "retrying"}
        or message.lease_expires_at is None
        or is_expired(message.lease_expires_at, now=now)
    ):
        return None
    operator = component("mail")
    if operator is not None and message.application_job_id is not None and job is None:
        _finish_without_attempt(
            db, message, db.get(MailPayload, message.payload_id), "skipped", "configuration", now
        )
        return None
    if job is not None and job.cancelled_at is not None:
        _finish_without_attempt(
            db, message, db.get(MailPayload, message.payload_id), "cancelled", "configuration", now
        )
        return None

    payload = db.get(MailPayload, message.payload_id)
    if payload is None:
        _finish_without_attempt(db, message, None, "failed", "configuration", now)
        return None
    if payload.category == "security" and is_expired(payload.expires_at, now=now):
        _finish_without_attempt(db, message, payload, "skipped", "configuration", now)
        return None
    requires_deadline = operator is not None and operator.requires_deadline(message)
    deadline_expired = message.valid_until is not None and is_expired(
        message.valid_until, now=now + MAIL_EXPIRY_SAFETY_MARGIN
    )
    if (requires_deadline and message.valid_until is None) or deadline_expired:
        _finish_without_attempt(db, message, payload, "skipped", "configuration", now)
        return None

    token = None
    if message.one_time_token_id:
        token = db.scalar(
            select(OneTimeToken)
            .where(OneTimeToken.id == message.one_time_token_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if (
            token is None
            or not is_one_time_token_active(token)
            or (message.valid_until is not None and is_expired(message.valid_until, now=now))
            or is_expired(token.expires_at, now=now + MAIL_EXPIRY_SAFETY_MARGIN)
        ):
            _finish_without_attempt(db, message, payload, "skipped", "configuration", now)
            return None

    user = None
    if message.user_id:
        user = db.scalar(
            select(User).where(User.id == message.user_id).execution_options(populate_existing=True)
        )
        if user is None or not user.is_active:
            _finish_without_attempt(db, message, payload, "skipped", "configuration", now)
            return None

    resolved = _resolve_delivery_target(db, message, payload, user, token)
    if resolved is None:
        _finish_without_attempt(db, message, payload, "skipped", "configuration", now)
        return None
    recipient, sender = resolved
    if not valid_mail_address(recipient):
        _finish_without_attempt(db, message, payload, "skipped", "configuration", now)
        return None
    if not payload.subject_ciphertext or not payload.text_ciphertext:
        _finish_without_attempt(db, message, payload, "failed", "configuration", now)
        return None
    application_id = job.client_application_id if job else None
    if is_suppressed(db, recipient, application_id, payload.category):
        _finish_without_attempt(db, message, payload, "skipped", "suppressed", now)
        return None
    return message, payload, recipient, sender


def _mark_smtp_attempt_started(
    session_factory: sessionmaker,
    *,
    attempt: _MailAttempt,
    worker_id: str,
) -> None:
    aborted = False
    with session_factory() as db:
        now = utcnow()
        sendable = _lock_sendable_mail_message(
            db, message_id=attempt.message_id, worker_id=worker_id, now=now
        )
        if sendable is None:
            aborted = True
        else:
            message, _payload, recipient, sender = sendable
            if recipient != attempt.recipient or not _same_mail_sender(sender, attempt.sender):
                _finish_without_attempt(db, message, _payload, "skipped", "configuration", now)
                aborted = True
            else:
                operator = component("mail")
                try:
                    if operator is not None:
                        operator.reserve_provider_attempt(
                            db, attempt_id=f"{message.id}:{message.attempts}", category=_payload.category,
                        )
                except MailDispatchDeferred as wait:
                    message.wait_reason = wait.reason
                    message.next_attempt_at = wait.reset_at
                    message.attempts = max(0, message.attempts - 1)
                    message.lease_owner = None
                    message.lease_expires_at = None
                    message.updated_at = now
                    if not _can_retry(message, _payload, wait.reset_at):
                        _finish_without_attempt(db, message, _payload, "skipped", "configuration", now)
                    aborted = True
                else:
                    now = utcnow()
                    if operator is not None:
                        operator.record_started(db, message, _payload.category, attempt.feedback_id, recipient, now)
                    message.smtp_attempt_started_at = now
                    if message.smtp_started_at is None:
                        message.smtp_started_at = now
                    message.updated_at = now
        db.commit()
    if aborted:
        raise _MailAttemptAborted


def _same_mail_sender(actual: Any | None, expected: Any | None) -> bool:
    if expected is None:
        return actual is None
    return (
        actual is not None
        and getattr(actual, "address", None) == getattr(expected, "address", None)
        and getattr(actual, "name", None) == getattr(expected, "name", None)
        and getattr(actual, "reply_to", None) == getattr(expected, "reply_to", None)
    )


def _defer_unstarted_mail_attempt(
    session_factory: sessionmaker,
    *,
    message_id: str,
    worker_id: str,
    encryption_unavailable: bool = False,
    failed_transport: mailer.SmtpConfig | None = None,
) -> None:
    with session_factory() as db:
        snapshot = db.get(MailOutboxMessage, message_id)
        if snapshot is None:
            db.commit()
            return
        job = _get_application_job(db, snapshot, lock=True)
        message = db.scalar(
            select(MailOutboxMessage)
            .where(MailOutboxMessage.id == message_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if (
            message is None
            or message.lease_owner != worker_id
            or message.status not in {"pending", "retrying"}
            or message.smtp_attempt_started_at is not None
        ):
            db.commit()
            return
        now = utcnow()
        if job is not None and job.cancelled_at is not None:
            _finish_without_attempt(
                db,
                message,
                db.get(MailPayload, message.payload_id),
                "cancelled",
                "configuration",
                now,
            )
        else:
            message.next_attempt_at = now + _retry_delay(message.attempts)
            if failed_transport is not None:
                smtp_observation.observe_failure(db, failed_transport)
            if encryption_unavailable:
                message.attempts = max(0, message.attempts - 1)
                message.wait_reason = "encryption_unavailable"
            message.lease_owner = None
            message.lease_expires_at = None
            message.smtp_attempt_started_at = None
            message.updated_at = now
        db.commit()


def _finish_mail_preflight_failure(
    session_factory: sessionmaker,
    *,
    attempt: _MailAttempt,
    worker_id: str,
    channel_failure: bool,
) -> None:
    with session_factory() as db:
        snapshot = db.get(MailOutboxMessage, attempt.message_id)
        if snapshot is None:
            db.commit()
            return
        _get_application_job(db, snapshot, lock=True)
        message = db.scalar(
            select(MailOutboxMessage)
            .where(MailOutboxMessage.id == attempt.message_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if (
            message is not None
            and message.lease_owner == worker_id
            and message.status in {"pending", "retrying"}
            and message.smtp_attempt_started_at is None
        ):
            if channel_failure:
                smtp_observation.observe_failure(db, attempt.config)
            _finish_without_attempt(
                db,
                message,
                db.get(MailPayload, message.payload_id),
                "failed",
                "configuration",
                utcnow(),
            )
        db.commit()


def _get_application_job(
    db: Session, message: MailOutboxMessage, *, lock: bool = False
) -> Any | None:
    operator = component("mail")
    return operator.get_application_job(db, message, lock=lock) if operator is not None else None


def _resolve_delivery_target(
    db: Session,
    message: MailOutboxMessage,
    payload: MailPayload,
    user: User | None,
    token: OneTimeToken | None,
) -> tuple[str, Any | None] | None:
    operator = component("mail")
    if operator is not None and message.application_job_id is not None:
        if payload.category != "application":
            return None
        return operator.resolve_application_target(db, message, payload)
    if payload.category != "security":
        return None
    system_recipient = (
        token.destination if token is not None else (user.email if user is not None else None)
    )
    if payload.from_address:
        from app.services.auth_mail_branding import auth_mail_branding
        _, auth_sender = auth_mail_branding(db, (token.extra or {}).get("auth_client_id") if token else None)
        if not auth_sender or auth_sender.address != payload.from_address or auth_sender.name != payload.from_name:
            return None
        return (system_recipient, auth_sender) if system_recipient else None
    return (system_recipient, None) if system_recipient else None


def _mail_failure_result(exc: Exception, attempt_number: int) -> tuple[str, str, bool, bool]:
    failure_type = getattr(mailer, "MailTransportFailure", ())
    if failure_type and isinstance(exc, failure_type):
        category = exc.category if exc.category in SAFE_ERROR_CATEGORIES else "connection"
        if exc.uncertain:
            return "uncertain", category, False, True
        if exc.retryable and attempt_number < MAIL_RETRY_LIMIT:
            return "retrying", category, True, False
        return "failed", category, False, False
    if isinstance(exc, ValueError):
        return "failed", "configuration", False, False
    # Once SMTP progress is not explicitly classified, do not risk a duplicate.
    return "uncertain", "connection", False, True


def _record_attempt_result(
    session_factory: sessionmaker,
    *,
    attempt: _MailAttempt,
    result: tuple[str, str | None, bool, bool],
    channel_failure: bool = False,
) -> None:
    outcome, category, retryable, uncertain = result
    now = utcnow()
    with session_factory() as db:
        snapshot = db.get(MailOutboxMessage, attempt.message_id)
        if snapshot is None:
            db.commit()
            return
        job = _get_application_job(db, snapshot, lock=True)
        message = db.scalar(
            select(MailOutboxMessage)
            .where(MailOutboxMessage.id == attempt.message_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if (message is None or message.lease_owner != attempt.worker_id
                or message.attempts != attempt.attempt_number
                or message.smtp_attempt_started_at is None):
            db.commit()
            return
        payload = db.get(MailPayload, message.payload_id)
        operator = component("mail")
        if operator is not None:
            operator.record_result(db, attempt.feedback_id, outcome)
        if channel_failure:
            smtp_observation.observe_failure(db, attempt.config)
        elif outcome == "accepted" and isinstance(attempt.config, mailer.SmtpConfig):
            smtp_observation.observe_success(db, attempt.config)
        if outcome == "accepted":
            message.status = "accepted"
        elif uncertain:
            message.status = "uncertain"
        elif message.status == "cancelled":
            # Preserve a terminal cancellation from a legacy or already-finished row.
            pass
        elif retryable:
            if job is not None and job.cancelled_at is not None:
                message.status = "failed"
            else:
                delay = _retry_delay(message.attempts)
                if (
                    _can_retry(message, payload, now + delay)
                    and message.attempts < MAIL_RETRY_LIMIT
                ):
                    message.status = "retrying"
                    message.next_attempt_at = now + delay
                else:
                    message.status = (
                        "skipped"
                        if _will_expire_before_retry(message, payload, now + delay)
                        else "failed"
                    )
        else:
            message.status = "failed"
        _add_delivery_event(
            db,
            message,
            payload,
            attempt.recipient,
            "uncertain" if uncertain else ("failed" if outcome == "retrying" else outcome),
            category,
            attempt.transport_revision_id,
        )
        message.lease_owner = None
        message.lease_expires_at = None
        message.smtp_attempt_started_at = None
        message.updated_at = now
        if payload and payload.category == "security" and message.status in TERMINAL_STATUSES:
            payload.subject_ciphertext = None
            payload.text_ciphertext = None
            payload.html_ciphertext = None
        elif operator is not None and payload and payload.category == "application" and message.status in TERMINAL_STATUSES:
            operator.retain_application_payload(db, payload, now)
        db.commit()


def _finish_without_attempt(
    db: Session,
    message: MailOutboxMessage,
    payload: MailPayload | None,
    status_value: str,
    category: str,
    now: datetime,
) -> None:
    if status_value == "retrying":
        retry_at = now + _retry_delay(message.attempts)
        if message.attempts >= MAIL_RETRY_LIMIT:
            status_value = "failed"
        elif _can_retry(message, payload, retry_at):
            message.next_attempt_at = retry_at
        else:
            status_value = "skipped"
    recipient: str | None = None
    if message.one_time_token_id:
        token = db.get(OneTimeToken, message.one_time_token_id)
        recipient = token.destination if token else None
    if recipient is None and message.user_id:
        user = db.get(User, message.user_id)
        recipient = user.email if user else None
    if recipient and valid_mail_address(recipient):
        event_status = (
            "unavailable"
            if status_value == "retrying" and category == "unconfigured"
            else status_value
        )
        _add_delivery_event(db, message, payload, recipient, event_status, category, None)
    message.status = status_value
    message.wait_reason = None
    message.lease_owner = None
    message.lease_expires_at = None
    message.smtp_attempt_started_at = None
    message.updated_at = now
    if payload and payload.category == "security" and status_value in TERMINAL_STATUSES:
        payload.subject_ciphertext = None
        payload.text_ciphertext = None
        payload.html_ciphertext = None
    elif payload and payload.category == "application" and status_value in TERMINAL_STATUSES:
        operator = component("mail")
        if operator is not None:
            operator.release_unattempted_application_quota(db, message)
            operator.retain_application_payload(db, payload, now)


def _add_delivery_event(
    db: Session,
    message: MailOutboxMessage,
    payload: MailPayload | None,
    recipient: str,
    status_value: str,
    category: str | None,
    transport_revision_id: str | None,
) -> None:
    operator = component("mail")
    safe_category = category if category in SAFE_ERROR_CATEGORIES else None
    db.add(
        MailDeliveryEvent(
            correlation_id=message.correlation_id,
            event_key=payload.event_key if payload else "email_verify",
            transport_revision_id=transport_revision_id,
            template_revision_id=payload.template_revision_id if payload else None,
            recipient_masked=("***" if operator is not None and operator.hide_recipient(message, payload)
                              else mailer._mask_destination(recipient)),
            recipient_hash=hash_token(recipient.casefold()),
            status=status_value,
            error_category=safe_category,
        )
    )


def _retry_delay(attempt_number: int) -> timedelta:
    seconds = min(
        MAIL_RETRY_BASE.total_seconds() * (2 ** max(0, attempt_number - 1)),
        MAIL_RETRY_MAX.total_seconds(),
    )
    return timedelta(seconds=seconds)


def _can_retry(message: MailOutboxMessage, payload: MailPayload | None, retry_at: datetime) -> bool:
    expiry = message.valid_until or (
        payload.expires_at if payload is not None and payload.category == "security" else None
    )
    return expiry is None or not is_expired(expiry, now=retry_at + MAIL_EXPIRY_SAFETY_MARGIN)


def _will_expire_before_retry(
    message: MailOutboxMessage, payload: MailPayload | None, retry_at: datetime
) -> bool:
    expiry = message.valid_until or (
        payload.expires_at if payload is not None and payload.category == "security" else None
    )
    return expiry is not None and is_expired(expiry, now=retry_at + MAIL_EXPIRY_SAFETY_MARGIN)


def _recover_expired_leases(db: Session, now: datetime) -> None:
    operator = component("mail")
    job_order = (MailOutboxMessage.application_job_id,) if operator is not None else ()
    statement = (
        select(MailOutboxMessage.id, *job_order)
        .where(
            MailOutboxMessage.status.in_(("pending", "retrying")),
            MailOutboxMessage.lease_expires_at.is_not(None),
            MailOutboxMessage.lease_expires_at <= now,
        )
        .order_by(
            *job_order,
            MailOutboxMessage.lease_expires_at,
            MailOutboxMessage.id,
        )
        .limit(100)
    )
    if operator is None:
        statement = statement.join(MailPayload).where(MailPayload.category == "security")
    candidates = db.execute(statement).all()
    if not candidates:
        return

    message_ids = [row[0] for row in candidates]
    jobs_by_id: dict[str, Any] = {}
    if operator is not None:
        job_ids = sorted({row[1] for row in candidates if row[1] is not None})
        locked = operator.locked_recovery_jobs(db, job_ids)
        if locked is None:
            return
        jobs_by_id = locked

    stale = db.scalars(
        select(MailOutboxMessage)
        .where(
            MailOutboxMessage.id.in_(message_ids),
            MailOutboxMessage.status.in_(("pending", "retrying")),
            MailOutboxMessage.lease_expires_at.is_not(None),
            MailOutboxMessage.lease_expires_at <= now,
        )
        .order_by(*job_order, MailOutboxMessage.id)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).all()
    for message in stale:
        payload = db.get(MailPayload, message.payload_id)
        job_id = message.application_job_id if operator is not None else None
        job = jobs_by_id.get(job_id) if job_id is not None else None
        if job_id is not None and job is None:
            _finish_without_attempt(db, message, payload, "skipped", "configuration", now)
            continue
        if message.smtp_attempt_started_at is None:
            if job is not None and job.cancelled_at is not None:
                _finish_without_attempt(db, message, payload, "cancelled", "configuration", now)
            else:
                message.lease_owner = None
                message.lease_expires_at = None
                message.updated_at = now
            continue

        recipient: str | None = None
        if message.one_time_token_id:
            token = db.get(OneTimeToken, message.one_time_token_id)
            recipient = token.destination if token else None
        if recipient is None and message.user_id:
            user = db.get(User, message.user_id)
            recipient = user.email if user else None
        if recipient and valid_mail_address(recipient):
            _add_delivery_event(db, message, payload, recipient, "uncertain", "timeout", None)
        message.status = "uncertain"
        if operator is not None:
            operator.record_stale_attempt(db, message.id)
        message.lease_owner = None
        message.lease_expires_at = None
        message.smtp_attempt_started_at = None
        message.updated_at = now
        if payload and payload.category == "security":
            payload.subject_ciphertext = None
            payload.text_ciphertext = None
            payload.html_ciphertext = None
        elif operator is not None and payload and payload.category == "application":
            operator.retain_application_payload(db, payload, now)
    db.flush()


def touch_mail_worker(
    session_factory: sessionmaker, worker_id: str, *, stopped: bool = False
) -> None:
    now = utcnow()
    with session_factory() as db:
        heartbeat = db.get(MailWorkerHeartbeat, worker_id)
        if heartbeat is None:
            heartbeat = MailWorkerHeartbeat(worker_id=worker_id, last_seen_at=now)
            db.add(heartbeat)
        heartbeat.last_seen_at = now
        heartbeat.stopped_at = now if stopped else None
        db.commit()


def worker_categories() -> tuple[str, ...]:
    return ("security", "application") if enabled("mail") else ("security",)


def mail_worker_available(db: Session, *, now: datetime | None = None) -> bool:
    current_time = now or utcnow()
    workers = db.scalars(
            select(MailWorkerHeartbeat.worker_id)
            .where(
                MailWorkerHeartbeat.stopped_at.is_(None),
                MailWorkerHeartbeat.last_seen_at > current_time - MAIL_WORKER_STALE_AFTER,
            )
        ).all()
    if get_settings().is_production:
        return all(any(worker.endswith(f":{category}") for worker in workers)
                   for category in worker_categories())
    return bool(workers)


def clean_expired_mail_payloads(
    session_factory: sessionmaker, *, now: datetime | None = None
) -> None:
    current_time = now or utcnow()
    with session_factory() as db:
        _recover_expired_leases(db, current_time)
        operator = component("mail")
        if operator is not None:
            operator.clean_deliveries(db, current_time)
        active_messages = select(MailOutboxMessage.id).where(
            MailOutboxMessage.payload_id == MailPayload.id,
            MailOutboxMessage.status.in_(("pending", "retrying")),
        )
        leased_messages = active_messages.where(MailOutboxMessage.lease_expires_at > current_time)
        statement = (
            select(MailPayload)
            .where(
                MailPayload.expires_at <= current_time,
                or_(
                    MailPayload.subject_ciphertext.is_not(None),
                    MailPayload.text_ciphertext.is_not(None),
                    MailPayload.html_ciphertext.is_not(None),
                ),
                or_(
                    (MailPayload.category == "security") & ~exists(leased_messages),
                    (MailPayload.category == "application") & ~exists(active_messages),
                ),
            )
            .with_for_update(skip_locked=True)
            .limit(100)
        )
        if operator is None:
            statement = statement.where(MailPayload.category == "security")
        payloads = db.scalars(statement).all()
        for payload in payloads:
            if payload.category == "application":
                last_update = db.scalar(
                    select(func.max(MailOutboxMessage.updated_at)).where(
                        MailOutboxMessage.payload_id == payload.id
                    )
                )
                retention_deadline = (last_update or payload.created_at) + APPLICATION_PAYLOAD_TTL
                if not is_expired(retention_deadline, now=current_time):
                    payload.expires_at = retention_deadline
                    continue
            else:
                messages = db.scalars(
                    select(MailOutboxMessage)
                    .where(
                        MailOutboxMessage.payload_id == payload.id,
                        MailOutboxMessage.status.in_(("pending", "retrying")),
                        or_(
                            MailOutboxMessage.lease_expires_at.is_(None),
                            MailOutboxMessage.lease_expires_at <= current_time,
                        ),
                    )
                    .with_for_update(skip_locked=True)
                ).all()
                for message in messages:
                    _finish_without_attempt(
                        db, message, payload, "skipped", "configuration", current_time
                    )
            payload.subject_ciphertext = None
            payload.text_ciphertext = None
            payload.html_ciphertext = None
        orphaned_security = db.scalars(
            select(MailPayload)
            .where(
                MailPayload.category == "security",
                ~exists(
                    select(MailOutboxMessage.id).where(
                        MailOutboxMessage.payload_id == MailPayload.id
                    )
                ),
            )
            .limit(100)
        ).all()
        for payload in orphaned_security:
            db.delete(payload)
        db.commit()
