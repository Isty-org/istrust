from __future__ import annotations






import logging
from collections.abc import Callable

from sqlalchemy.orm import Session

from app.mailer import send_sms
from app.localization import current_locale, translate
from app.models import User
from app.services.mail_outbox import enqueue_system_mail_event


logger = logging.getLogger("istrust.mfa_notifications")
EmailSender = Callable[[str, str, str], None]
SmsSender = Callable[[str, str], None]


def notify_backup_code_used(
    user: User,
    *,
    db: Session | None = None,
    language: str | None = None,
    email_sender: EmailSender | None = None,
    sms_sender: SmsSender | None = None,
) -> None:
    language = language or current_locale(None)
    text = translate(
        "Для вашей учётной записи использован резервный код MFA. "
        "Если это были не вы, немедленно отзовите коды и смените пароль.",
        language,
    )
    _notify(
        user,
        translate("Использован резервный код MFA", language),
        text,
        event_key="mfa_backup_code_used",
        values={},
        db=db,
        language=language,
        email_sender=email_sender,
        sms_sender=sms_sender,
        failure_message="Не удалось отправить уведомление об использовании резервного кода",
    )


def notify_mfa_factor_changed(
    user: User,
    action_text: str,
    *,
    db: Session | None = None,
    language: str | None = None,
    email_sender: EmailSender | None = None,
    sms_sender: SmsSender | None = None,
) -> None:
    language = language or current_locale(None)
    action = translate(action_text, language)
    text = translate(
        "В вашей учётной записи {action}. Если это были не вы, обратитесь в поддержку.",
        language,
        action=action,
    )
    _notify(
        user,
        translate("Изменение MFA", language),
        text,
        event_key="mfa_factor_changed",
        values={"action": action},
        db=db,
        language=language,
        email_sender=email_sender,
        sms_sender=sms_sender,
        failure_message="Не удалось отправить уведомление об изменении MFA",
    )



def _notify(
    user: User,
    subject: str,
    text: str,
    *,
    event_key: str,
    values: dict[str, str],
    db: Session | None,
    language: str,
    email_sender: EmailSender | None,
    sms_sender: SmsSender | None,
    failure_message: str,
) -> None:
    if user.email:
        try:
            if db is not None and email_sender is None:
                enqueue_system_mail_event(
                    db,
                    to_user_id=user.id,
                    event_key=event_key,
                    locale=language,
                    values=values,
                )
                db.commit()
            else:
                if email_sender is None:
                    raise ValueError("Mail session or test sender is required")
                email_sender(user.email, subject, text)
        except Exception as exc:
            if db is not None and email_sender is None:
                db.rollback()
            logger.error("%s (email, %s)", failure_message, type(exc).__name__)
    if user.phone:
        try:
            (sms_sender or send_sms)(user.phone, text)
        except Exception as exc:
            logger.error("%s (SMS, %s)", failure_message, type(exc).__name__)
