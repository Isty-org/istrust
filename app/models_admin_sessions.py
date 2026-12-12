
"""Administrative sessions are independent of browser and OAuth credentials."""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String, Update, update
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.model_defaults import utcnow, uuid4str


class AdminSession(Base):
    __tablename__ = "admin_sessions"
    __table_args__ = (
        Index("ix_admin_sessions_owner_activity", "user_id", "revoked_at", "last_seen_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uuid4str)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    method: Mapped[str] = mapped_column(String(16))
    device_label: Mapped[str] = mapped_column(String(64))
    masked_address: Mapped[str | None] = mapped_column(String(48))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


def revoke_owner_sessions(user_id: str) -> Update:
    """One SQL mutation for account changes and explicit bulk revocation."""
    return (
        update(AdminSession)
        .where(AdminSession.user_id == user_id, AdminSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
