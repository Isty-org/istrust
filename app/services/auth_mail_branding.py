"""Operator-approved auth branding, using the existing checked sender profile."""
from __future__ import annotations



from sqlalchemy.orm import Session

from app.mailer import MailSender
from app.operator_runtime import component


def auth_mail_branding(db: Session, client_id: str | None) -> tuple[str | None, MailSender | None]:
    operator = component("mail")
    return operator.auth_mail_branding(db, client_id) if operator is not None else (None, None)


def auth_mail_design(db: Session, client_id: str, *, sender: MailSender | None) -> str | None:
    """Called only after trusted branding and its checked sender have been resolved."""
    operator = component("mail")
    return operator.auth_mail_design(db, client_id, sender=sender) if operator is not None else None
