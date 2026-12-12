from __future__ import annotations



import json
from dataclasses import dataclass
from typing import Any, cast

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.base64url_to_bytes import base64url_to_bytes
from webauthn.helpers.bytes_to_base64url import bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    CredentialDeviceType,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialCreationOptions,
    PublicKeyCredentialRequestOptions,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.config import get_settings
from app.models import MfaFactor, SystemSetting
from app.operator_runtime import component
from app.operator_trust import webauthn_trust
from app.services.db_locks import advisory_transaction_lock, sqlite_write_lock
from app.settings_store import get_setting

settings = get_settings()


@dataclass(frozen=True)
class WebAuthnPolicy:
    rp_id: str
    rp_name: str
    allowed_origins: list[str]
    require_user_verification: bool
    resident_key_policy: str
    attestation_policy: str
    allowed_aaguids: list[str]
    blocked_aaguids: list[str]
    allow_passwordless: bool
    allow_synced_passkeys: bool
    max_credentials_per_user: int
    challenge_ttl_seconds: int


def lock_webauthn_policy(db: Session, *, shared: bool) -> None:
    """Keep a domain change and the first credential enrollment mutually exclusive."""
    if not shared and not sqlite_write_lock(db):
        raise HTTPException(409, "Состояние настроек изменилось. Повторите действие.")
    advisory_transaction_lock(db, 0x575250504F4C4943, shared=shared)
    db.get(SystemSetting, "webauthn_policy", populate_existing=True)


def policy_origins(raw: dict) -> tuple[str, list[str]]:

    operator = component("defaults")
    related = list(operator.extra_webauthn_origins(settings)) if operator else []
    if settings.is_production or settings.webauthn_rp_id or settings.webauthn_origins:
        return webauthn_trust(settings, raw, related)
    from urllib.parse import urlsplit
    return str(raw.get("rp_id") or urlsplit(settings.public_base_url).hostname), [
        *(raw.get("allowed_origins") or [settings.public_base_url]), *related]


def webauthn_policy(db: Session) -> WebAuthnPolicy:
    raw = get_setting(db, "webauthn_policy", {}) or {}
    rp, origins = policy_origins(raw)
    return WebAuthnPolicy(
        rp_id=rp,
        rp_name=str(raw.get("rp_name") or settings.app_name),
        allowed_origins=[str(origin).rstrip("/") for origin in origins if str(origin).strip()],
        require_user_verification=bool(raw.get("require_user_verification", True)),
        resident_key_policy=str(raw.get("resident_key_policy") or "preferred"),
        attestation_policy=str(raw.get("attestation_policy") or "none"),
        allowed_aaguids=[str(item).lower() for item in raw.get("allowed_aaguids") or [] if str(item).strip()],
        blocked_aaguids=[str(item).lower() for item in raw.get("blocked_aaguids") or [] if str(item).strip()],
        allow_passwordless=bool(raw.get("allow_passwordless", False)),
        allow_synced_passkeys=bool(raw.get("allow_synced_passkeys", True)),
        max_credentials_per_user=max(1, int(raw.get("max_credentials_per_user") or 10)),
        challenge_ttl_seconds=max(60, min(900, int(raw.get("challenge_ttl_seconds") or 300))),
    )


def _enum_value(enum_cls: type, value: str, fallback: str):
    try:
        return enum_cls(value)
    except ValueError:
        return enum_cls(fallback)


def _transports(values: list[str] | None) -> list[AuthenticatorTransport] | None:
    result: list[AuthenticatorTransport] = []
    for value in values or []:
        try:
            result.append(AuthenticatorTransport(value))
        except ValueError:
            continue
    return result or None


def _credential_descriptor(factor: MfaFactor) -> PublicKeyCredentialDescriptor:
    credential = factor.credential or {}
    return PublicKeyCredentialDescriptor(
        id=base64url_to_bytes(str(factor.public_id)),
        transports=_transports(credential.get("transports")),
    )


def credential_options_json(options: object) -> dict[str, Any]:
    typed_options = cast(PublicKeyCredentialCreationOptions | PublicKeyCredentialRequestOptions, options)
    return json.loads(options_to_json(typed_options))


def build_registration_options(
    *,
    db: Session,
    user_id: str,
    user_name: str,
    user_display_name: str,
    challenge: str,
    policy: WebAuthnPolicy,
) -> dict[str, Any]:
    existing = db.execute(
        select(MfaFactor).where(
            MfaFactor.user_id == user_id,
            MfaFactor.factor_type == "webauthn",
            MfaFactor.confirmed.is_(True),
        )
    ).scalars().all()
    if len(existing) >= policy.max_credentials_per_user:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Достигнут лимит passkey для пользователя")
    options = generate_registration_options(
        rp_id=policy.rp_id,
        rp_name=policy.rp_name,
        user_id=user_id.encode("utf-8"),
        user_name=user_name,
        user_display_name=user_display_name,
        challenge=challenge.encode("utf-8"),
        attestation=_enum_value(AttestationConveyancePreference, policy.attestation_policy, "none"),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=_enum_value(ResidentKeyRequirement, policy.resident_key_policy, "preferred"),
            user_verification=(
                UserVerificationRequirement.REQUIRED
                if policy.require_user_verification
                else UserVerificationRequirement.PREFERRED
            ),
        ),
        exclude_credentials=[_credential_descriptor(factor) for factor in existing if factor.public_id],
    )
    return credential_options_json(options)


def build_authentication_options(
    *,
    factors: list[MfaFactor],
    challenge: str,
    policy: WebAuthnPolicy,
) -> dict[str, Any]:
    options = generate_authentication_options(
        rp_id=policy.rp_id,
        challenge=challenge.encode("utf-8"),
        allow_credentials=[_credential_descriptor(factor) for factor in factors if factor.public_id] or None,
        user_verification=(
            UserVerificationRequirement.REQUIRED
            if policy.require_user_verification
            else UserVerificationRequirement.PREFERRED
        ),
    )
    return credential_options_json(options)


def _credential_response_transports(credential: dict[str, Any]) -> list[str]:
    response = credential.get("response") if isinstance(credential.get("response"), dict) else {}
    response_dict = cast(dict[str, Any], response)
    transports = response_dict.get("transports") or credential.get("transports") or []
    return [str(item) for item in transports if str(item)]


def _credential_backup_eligible(device_type: CredentialDeviceType) -> bool:
    return device_type == CredentialDeviceType.MULTI_DEVICE


def verify_registration(
    *,
    credential: dict[str, Any],
    challenge: str,
    policy: WebAuthnPolicy,
) -> dict[str, Any]:
    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=challenge.encode("utf-8"),
            expected_rp_id=policy.rp_id,
            expected_origin=policy.allowed_origins,
            require_user_verification=policy.require_user_verification,
        )
    except WebAuthnException as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Ответ WebAuthn не прошёл проверку") from exc
    aaguid = str(verified.aaguid).lower()
    if policy.allowed_aaguids and aaguid not in policy.allowed_aaguids:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Этот тип authenticator не разрешён")
    if aaguid in policy.blocked_aaguids:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Этот тип authenticator заблокирован")
    backup_eligible = _credential_backup_eligible(verified.credential_device_type)
    if not policy.allow_synced_passkeys and (backup_eligible or bool(verified.credential_backed_up)):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Синхронизируемые passkeys запрещены политикой")
    credential_id = bytes_to_base64url(verified.credential_id)
    return {
        "credential_id": credential_id,
        "public_key": bytes_to_base64url(verified.credential_public_key),
        "sign_count": int(verified.sign_count),
        "transports": _credential_response_transports(credential),
        "aaguid": str(verified.aaguid),
        "backup_eligible": backup_eligible,
        "backup_state": bool(verified.credential_backed_up),
        "attestation_format": str(getattr(verified.fmt, "value", verified.fmt)),
        "user_verified_required": policy.require_user_verification,
    }


def verify_authentication(
    *,
    credential: dict[str, Any],
    factor: MfaFactor,
    challenge: str,
    policy: WebAuthnPolicy,
) -> dict[str, Any]:
    stored = factor.credential or {}
    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=challenge.encode("utf-8"),
            expected_rp_id=policy.rp_id,
            expected_origin=policy.allowed_origins,
            credential_public_key=base64url_to_bytes(str(stored["public_key"])),
            credential_current_sign_count=int(stored.get("sign_count") or 0),
            require_user_verification=policy.require_user_verification,
        )
    except (KeyError, WebAuthnException) as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Подпись WebAuthn не прошла проверку") from exc
    new_sign_count = int(verified.new_sign_count)
    current_sign_count = int(stored.get("sign_count") or 0)
    backup_state = bool(getattr(verified, "credential_backed_up", stored.get("backup_state", False)))
    backup_eligible = bool(stored.get("backup_eligible", False))
    sign_count_anomaly = new_sign_count < current_sign_count or (
        new_sign_count == current_sign_count and current_sign_count > 0 and not backup_eligible and not backup_state
    )
    return {
        "credential_id": bytes_to_base64url(verified.credential_id),
        "new_sign_count": new_sign_count,
        "backup_state": backup_state,
        "sign_count_anomaly": sign_count_anomaly,
    }
