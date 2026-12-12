"""Read-only inventory of signing keys that can still affect a credential decision."""

from collections import Counter
from datetime import datetime
import re
from typing import Literal

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, aliased

from app.models import AdminSession, AuthCode, OneTimeToken, RefreshToken
from app.security import utcnow

LEGACY = "<legacy>"
UNKNOWN = "<unknown>"
_V1 = re.compile(r"v1\.([A-Za-z0-9_-]{1,16})\.[A-Za-z0-9_-]{43}", re.ASCII)
_BARE = re.compile(r"[a-f0-9]{64}", re.ASCII)


def _label(stored: object) -> str:
    if isinstance(stored, str):
        if parsed := _V1.fullmatch(stored):
            return parsed[1]
        if _BARE.fullmatch(stored):
            return LEGACY
    return UNKNOWN


def _token_usage(db: Session, now: datetime) -> Counter[str]:
    leaf = aliased(RefreshToken)
    live_family = select(leaf.id).where(
        leaf.user_id == RefreshToken.user_id, leaf.client_id == RefreshToken.client_id,
        leaf.family_id == RefreshToken.family_id, leaf.revoked_at.is_(None), leaf.expires_at > now,
        or_(leaf.family_expires_at.is_(None), leaf.family_expires_at > now),
    ).exists()
    statements = (
        select(RefreshToken.token_hash).where(live_family),
        select(AuthCode.code_hash).where(AuthCode.consumed_at.is_(None), AuthCode.expires_at > now),
        select(AdminSession.token_hash).where(AdminSession.revoked_at.is_(None), AdminSession.expires_at > now),
        select(OneTimeToken.token_hash).where(OneTimeToken.consumed_at.is_(None), OneTimeToken.expires_at > now),
    )
    counts: Counter[str] = Counter()
    for query in statements:
        counts.update(_label(value) for value in db.scalars(query.execution_options(yield_per=500)))
    return counts


def _otp_usage(db: Session, now: datetime) -> Counter[str]:
    from app.services.otp_attempts import COOLDOWN
    # The next profile phone change excludes the most recent code even after its expiry.
    previous = aliased(OneTimeToken)
    most_recent_phone = select(func.max(previous.created_at)).where(
        previous.user_id == OneTimeToken.user_id, previous.purpose == "ui_profile_phone",
    ).correlate(OneTimeToken).scalar_subquery()
    active = and_(OneTimeToken.consumed_at.is_(None), OneTimeToken.expires_at > now)
    query = select(OneTimeToken.extra).where(or_(
        and_(OneTimeToken.purpose.in_(("otp_email", "otp_sms")),
             or_(OneTimeToken.expires_at > now, OneTimeToken.created_at > now - COOLDOWN)),
        and_(OneTimeToken.purpose == "ui_email_login", active),
        and_(OneTimeToken.purpose == "ui_stepup_email", OneTimeToken.consumed_at.is_(None)),
        and_(OneTimeToken.purpose == "ui_profile_phone", or_(active, OneTimeToken.created_at == most_recent_phone)),
    ))
    counts: Counter[str] = Counter()
    for extra in db.scalars(query.execution_options(yield_per=500)):
        if "code_hash" in extra:
            counts[_label(extra["code_hash"])] += 1
        retired = extra.get("retired_codes", {})
        if isinstance(retired, dict):
            counts.update(_label(value) for value in retired.values())
        else:
            counts[UNKNOWN] += 1
    return counts


def credential_key_usage(db: Session, purpose: Literal["token", "otp"]) -> dict[str, int]:
    """Count persisted digests; include spent refresh ancestors while a family member lives."""
    now = utcnow()
    if purpose == "token":
        return dict(_token_usage(db, now))
    if purpose == "otp":
        return dict(_otp_usage(db, now))
    raise ValueError("Unsupported credential purpose")
