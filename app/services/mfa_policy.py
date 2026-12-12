
"""Owner policy changes preserve factors and use the common confirmation guard."""
from dataclasses import dataclass

from fastapi import HTTPException, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import MfaFactor, OneTimeToken, User
from app.security import utcnow
from app.services.device_sessions import lock_owner
from app.services.ui_step_up import GRANT_PURPOSE, enforce_confirmation
from app.settings_store import get_setting


@dataclass(frozen=True)
class MfaReadiness:
    can_enable: bool
    admin: bool
    setup_href: str | None


def mfa_readiness(db: Session, user: User) -> MfaReadiness:
    enabled = set(get_setting(db, "enabled_auth_methods", []))
    factors = db.scalars(select(MfaFactor).where(MfaFactor.user_id == user.id,
        MfaFactor.confirmed.is_(True))).all()
    admin = bool(user.is_superuser or user.role == "admin")
    if admin:
        factors = [f for f in factors if not (f.credential or {}).get("account_only")]
    totp = "totp" in enabled and any(f.factor_type == "totp" and f.secret_ciphertext for f in factors)
    passkey = "webauthn_passkeys_adapter" in enabled and any(f.factor_type == "webauthn"
        and f.public_id and (f.credential or {}).get("public_key") and (not admin
        or (f.credential or {}).get("user_verified_required") is True
        or (f.credential or {}).get("admin_uv_verified") is True) for f in factors)
    setup = "/ui/security/totp" if "totp" in enabled else (
        ("/admin/account" if admin else "/ui/security/passkeys") if "webauthn_passkeys_adapter" in enabled else None)
    return MfaReadiness(bool(totp or passkey), admin, setup)


def set_mfa_required(db: Session, request: Request, user: User, required: bool) -> None:
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(401, "Требуется вход")
    enforce_confirmation(db, request, owner)
    if owner.mfa_required == required:
        return
    if required and not mfa_readiness(db, owner).can_enable:
        raise HTTPException(409, "Сначала настройте доступный второй способ входа.")
    owner.mfa_required = required
    db.flush()
    db.execute(update(OneTimeToken).where(OneTimeToken.user_id == owner.id,
        OneTimeToken.purpose == GRANT_PURPOSE, OneTimeToken.consumed_at.is_(None)).values(consumed_at=utcnow()))
    record_audit(db, action="ui.mfa.requirement", status="success", request=request,
                 actor_user_id=owner.id, metadata={"enabled": required})
