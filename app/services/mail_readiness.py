"""Inspect local SMTP settings, worker leases and enabled authentication paths."""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.mailer import mail_readiness
from app.models import MailOutboxMessage
from app.operator_runtime import component
from app.services.mail_outbox import mail_worker_available
from app.settings_store import get_setting


@dataclass(frozen=True)
class MailReadiness:
    transport: str
    required: bool
    worker: bool
    issues: list[dict[str, str]]


def inspect_mail(db: Session) -> MailReadiness:
    config = get_settings()
    operator = component("mail")
    methods = get_setting(db, "enabled_auth_methods", [])
    # Enabling password also enables password recovery by email.
    required = bool(operator or config.require_email_verification or get_setting(db, "allow_registration", False)
                    or {"email_otp", "magic_link", "password"}.intersection(methods)
                    or db.scalar(select(MailOutboxMessage.id)
                                 .where(MailOutboxMessage.status.in_(("pending", "retrying"))).limit(1)))
    transport = mail_readiness(db)
    worker = mail_worker_available(db)
    issues = []
    if config.is_production and required:
        if transport not in {"mail_active", "mail_environment_unverified"}:
            issues.append({"code": transport, "message": "Почтовый транспорт требует проверки."})
        if not worker:
            issues.append({"code": "mail_worker_unavailable",
                           "message": "Почтовый worker не зарегистрировал актуальный heartbeat."})
        if operator is not None and not operator.budget_status(db)["configured"]:
            issues.append({"code": "mail_provider_budget_unconfigured",
                           "message": "Общий бюджет почтового провайдера не настроен."})
    return MailReadiness(transport, required, worker, issues)
