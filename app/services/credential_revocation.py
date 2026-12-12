"""One transaction boundary for account recovery and initial ownership repair."""


from sqlalchemy import and_, or_, update
from sqlalchemy.orm import Session

from app.models import AuthCode, MfaFactor, OneTimeToken, RefreshToken, UserConsent, UserSession
from app.security import utcnow
from app.services.account_locks import lock_owner_proofs
from app.services.admin_sessions import revoke_all_admin_sessions
from app.services.device_sessions import lock_owner


def revoke_account_access(db: Session, user_id: str) -> None:
    """Invalidate existing credentials. Only the caller can commit the change."""
    owner = lock_owner(db, user_id)
    if owner is None:
        raise ValueError("Пользователь не найден")
    now = utcnow()
    owner.session_epoch += 1
    owner.credentials_revoked_at = now
    db.flush()
    lock_owner_proofs(db, owner.id)
    revoke_all_admin_sessions(db, user_id)
    db.execute(update(UserSession).where(
        UserSession.user_id == user_id, UserSession.revoked_at.is_(None),
    ).values(revoked_at=now, ui_nonce_hash=None, ui_expires_at=now))
    db.execute(update(UserConsent).where(UserConsent.user_id == user_id).values(
        access_version=UserConsent.access_version + 1,
    ))
    db.execute(update(RefreshToken).where(
        RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None),
    ).values(revoked_at=now))
    db.execute(update(AuthCode).where(
        AuthCode.user_id == user_id, AuthCode.consumed_at.is_(None),
    ).values(consumed_at=now))
    # Some legacy and hosted codes only have a destination until proof succeeds.
    targets = [OneTimeToken.user_id == user_id]
    if owner.normalized_email:
        targets.append(and_(
            OneTimeToken.user_id.is_(None), OneTimeToken.destination == owner.normalized_email,
            OneTimeToken.purpose.in_(("otp_email", "ui_email_login", "ui_email_delivery")),
        ))
    if owner.phone:
        targets.append(and_(OneTimeToken.user_id.is_(None), OneTimeToken.destination == owner.phone,
                            OneTimeToken.purpose == "otp_sms"))
    db.execute(update(OneTimeToken).where(
        or_(*targets), OneTimeToken.consumed_at.is_(None),
    ).values(consumed_at=now), execution_options={"synchronize_session": "fetch"})
    db.execute(update(MfaFactor).where(
        MfaFactor.user_id == user_id, MfaFactor.factor_type == "totp", MfaFactor.confirmed.is_(False),
    ).values(secret_ciphertext=None, credential={}))
