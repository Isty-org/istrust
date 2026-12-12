
"""One factor and provisioning-URI creation path for REST and hosted setup."""
from dataclasses import dataclass

from fastapi import HTTPException
import pyotp
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import MfaFactor, User
from app.security import encrypt_secret, new_totp_secret
from app.services.device_sessions import lock_owner


@dataclass(frozen=True)
class TotpSetup:
    factor: MfaFactor
    secret: str
    provisioning_uri: str
    account_caption: str


def begin_totp_setup(db: Session, user: User, *, binding: str) -> TotpSetup:
    owner = lock_owner(db, user.id)
    if not owner or not owner.is_active:
        raise HTTPException(401, "Пользователь не найден")
    from app.services.mfa_writes import check_account_enrollment
    check_account_enrollment(db, owner)
    secret = new_totp_secret()
    factor = MfaFactor(user_id=owner.id, factor_type="totp", name="TOTP-приложение",
        secret_ciphertext=encrypt_secret(secret, purpose="totp"), confirmed=False,
        credential={"write_binding": binding, "account_only": True})
    db.add(factor)
    db.flush()
    account, issuer = owner.email or owner.username or owner.id, get_settings().app_name
    uri = pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name=issuer)
    return TotpSetup(factor, secret, uri, f"{issuer} · {account}" if issuer else account)
