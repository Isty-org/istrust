"""Bind short codes to the issuing region, purpose, recipient and particular attempt."""

import json
from collections.abc import Callable
from secrets import randbelow

from fastapi import HTTPException

from app.config import get_settings
from app.security import hash_token
from app.services.credential_digests import otp_digest


def check_delivery_rate(destination: str, channel: str) -> None:
    from app.runtime_limits import limiter
    key = hash_token(json.dumps([get_settings().account_region, channel, destination], separators=(",", ":")))
    limiter.check_or_429(f"otp:send:{key}", limit=5, period_seconds=600)


def code_material(*, purpose: str, destination: str, attempt_hash: str, code: str, generation: str = "") -> str:
    return json.dumps([
        "otp-v2", get_settings().account_region, purpose, destination, attempt_hash, generation, code,
    ], ensure_ascii=True, separators=(",", ":"))


def code_digest(*, purpose: str, destination: str, attempt_hash: str, code: str, generation: str = "") -> str:
    return otp_digest(code_material(purpose=purpose, destination=destination, attempt_hash=attempt_hash,
                                    generation=generation, code=code))


def fresh_code(candidate: str, matches_previous: Callable[[str], bool]) -> str:
    """Avoid sending the previous digits again without an unbounded generation loop."""
    for choice in range(4):
        if not matches_previous(candidate):
            return candidate
        if choice < 3:
            candidate = f"{randbelow(1_000_000):06d}"
    raise HTTPException(503, "Не удалось начать подтверждение. Попробуйте позже.")
