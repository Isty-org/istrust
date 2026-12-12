from __future__ import annotations



from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.config import get_settings
from app.settings_store import get_setting

settings = get_settings()


@dataclass(frozen=True)
class TokenLifetimePolicy:
    access_token_ttl_minutes: int
    refresh_token_ttl_days: int
    refresh_family_max_days: int

    @property
    def access_token_ttl_seconds(self) -> int:
        return self.access_token_ttl_minutes * 60

    @property
    def refresh_token_ttl_seconds(self) -> int:
        return self.refresh_token_ttl_days * 24 * 60 * 60


def _bounded_int(value: object, *, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(str(value))
    except (TypeError, ValueError):
        parsed = default
    return max(minimum, min(maximum, parsed))


def token_lifetime_policy(db: Session) -> TokenLifetimePolicy:
    raw = get_setting(
        db,
        "token_lifetime_policy",
        {
            "access_token_ttl_minutes": settings.access_token_ttl_minutes,
            "refresh_token_ttl_days": settings.refresh_token_ttl_days,
        },
    )
    if not isinstance(raw, dict):
        raw = {}
    return TokenLifetimePolicy(
        refresh_family_max_days=settings.refresh_family_max_days,
        access_token_ttl_minutes=_bounded_int(
            raw.get("access_token_ttl_minutes"),
            default=settings.access_token_ttl_minutes,
            minimum=1,
            maximum=1440,
        ),
        refresh_token_ttl_days=_bounded_int(
            raw.get("refresh_token_ttl_days"),
            default=settings.refresh_token_ttl_days,
            minimum=1,
            maximum=365,
        ),
    )
