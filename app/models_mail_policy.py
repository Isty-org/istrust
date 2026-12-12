"""Persistent recipient delivery restrictions shared by all mail transports."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.model_defaults import utcnow, uuid4str


class MailFeedbackMutex(Base):
    __tablename__ = "mail_feedback_mutex"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)


class MailSuppression(Base):
    __tablename__ = "mail_suppressions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    recipient_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scope_key: Mapped[str] = mapped_column(String(36), nullable=False)
    category: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str] = mapped_column(String(24), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    __table_args__ = (
        UniqueConstraint(
            "recipient_hash", "scope_key", "category", name="uq_mail_suppression_scope"
        ),
    )
