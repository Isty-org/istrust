
"""Consume a TOTP step in the same transaction as the authorized operation."""
import time
from dataclasses import dataclass
from secrets import compare_digest

import pyotp
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from app.models import MfaFactor
from app.security import decrypt_secret, utcnow


@dataclass(frozen=True)
class TotpVerification:
    configured: bool
    factor: MfaFactor | None = None


def totp_step() -> int:
    return int(time.time()) // 30


def matching_totp_step(secret: str, code: str, current: int) -> int | None:
    if len(code) != 6 or not code.isascii() or not code.isdecimal():
        return None
    totp = pyotp.TOTP(secret)
    matches = [step for step in (current - 1, current, current + 1)
               if step >= 0 and compare_digest(totp.generate_otp(step), code)]
    # Never reinterpret a digit collision in the drift window as a second proof.
    return matches[0] if len(matches) == 1 else None


def _claim(db: Session, factor: MfaFactor, step: int, *, confirmed: bool) -> bool:
    claimed = db.scalar(
        update(MfaFactor)
        .where(MfaFactor.id == factor.id, MfaFactor.user_id == factor.user_id,
               MfaFactor.factor_type == "totp", MfaFactor.confirmed.is_(confirmed),
               MfaFactor.secret_ciphertext == factor.secret_ciphertext,
               or_(MfaFactor.last_totp_step.is_(None), MfaFactor.last_totp_step < step))
        .values(last_totp_step=step, last_used_at=utcnow())
        .returning(MfaFactor.id)
        .execution_options(synchronize_session="fetch")
    )
    return claimed is not None


def consume_setup_totp(db: Session, factor: MfaFactor, code: str) -> bool:
    """The caller holds the pending row and has checked its enrollment binding."""
    if factor.confirmed or not factor.secret_ciphertext:
        return False
    step = matching_totp_step(decrypt_secret(factor.secret_ciphertext, purpose="totp"), code, totp_step())
    return step is not None and _claim(db, factor, step, confirmed=False)


def verify_confirmed_totp(db: Session, user_id: str, code: str | None, *, admin: bool = False) -> TotpVerification:
    query = (select(MfaFactor).where(MfaFactor.user_id == user_id,
        MfaFactor.factor_type == "totp", MfaFactor.confirmed.is_(True),
        MfaFactor.secret_ciphertext.is_not(None), MfaFactor.secret_ciphertext != "")
        .order_by(MfaFactor.id).execution_options(populate_existing=True))
    if code:
        # Match and consume under the same encryption version and admin trust flags.
        query = query.with_for_update()
    factors = list(db.scalars(query))
    if admin:
        factors = [f for f in factors if not (f.credential or {}).get("account_only")]
    if code:
        current = totp_step()
        for factor in factors:
            if factor.secret_ciphertext:
                step = matching_totp_step(decrypt_secret(factor.secret_ciphertext, purpose="totp"), code, current)
                if step is not None:
                    return TotpVerification(True, factor if _claim(db, factor, step, confirmed=True) else None)
    return TotpVerification(bool(factors))
