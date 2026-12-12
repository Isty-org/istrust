
"""Permanent account membership established through an authenticated client."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import ApplicationUser
from app.security import utcnow


MembershipSource = Literal["oauth", "direct_auth", "provisioning"]


def ensure_application_user(
    db: Session,
    *,
    client_application_id: str,
    user_id: str,
    source: MembershipSource,
    first_seen_at: datetime | None = None,
) -> ApplicationUser:
    """Create one permanent audience membership without committing the caller's transaction."""
    key = (client_application_id, user_id)
    membership = db.get(ApplicationUser, key)
    if membership:
        return membership

    membership = ApplicationUser(
        client_application_id=client_application_id,
        user_id=user_id,
        first_seen_at=first_seen_at or utcnow(),
        source=source,
    )
    try:
        with db.begin_nested():
            db.add(membership)
            db.flush()
    except IntegrityError:
        membership = db.get(ApplicationUser, key)
        if membership is None:
            raise
    return membership
