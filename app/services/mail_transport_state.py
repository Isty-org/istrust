"""Concurrency identity of the transactional SMTP configuration."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import MailChannel


def transport_state(
    db: Session, *, lock: bool = False
) -> tuple[str, int, str | None]:
    """Return the selected SMTP source and its concurrency revision."""
    query = select(MailChannel).where(MailChannel.id == 1)
    if lock:
        query = query.with_for_update()
    channel = db.scalar(query.execution_options(populate_existing=True))
    if channel is None:
        return "environment", 0, None
    return channel.source, channel.version, channel.active_revision_id
