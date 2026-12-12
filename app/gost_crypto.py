from __future__ import annotations



import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.models import CryptoProfile, CryptoProviderCheck, SignedOperation
from app.security import is_expired, random_token, utcnow

CRYPTO_PROFILE_TYPES = {"tls_gateway", "operation_signature", "gost_jws"}
CRYPTO_ENVIRONMENTS = {"production", "test", "development"}
SIGNED_OPERATION_PROFILE_TYPE = "operation_signature"
KEYED_PROFILE_TYPES = {"operation_signature", "gost_jws"}
PAYLOAD_HASH_ALGORITHM = "SHA-256-CANONICAL-JSON"
INLINE_PRIVATE_KEY_MARKERS = ("-----BEGIN", "PRIVATE KEY", "ГОСТ PRIVATE KEY")
SECRET_FIELD_NAMES = {"secret", "password", "token", "private_key", "private_key_ref", "client_secret"}


@dataclass(frozen=True)
class SignedOperationIntent:
    operation_type: str
    subject_id: str
    actor_user_id: str | None
    issued_at: datetime
    expires_at: datetime
    nonce: str
    entity_version_hash: str
    data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ExternalSignatureVerificationResult:
    status: str
    certificate_subject: str | None = None
    certificate_thumbprint: str | None = None
    certificate_expires_at: datetime | None = None
    payload_hash: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


def canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_payload_hash(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _iso_utc(value: datetime) -> str:
    return value.replace(microsecond=0).isoformat() + "Z"


def _forbid_secrets(value: Any, *, path: str = "payload") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = str(key).lower()
            if normalized in SECRET_FIELD_NAMES or any(marker in normalized for marker in ("secret", "password", "token")):
                raise HTTPException(status_code=400, detail=f"Payload содержит секретное поле: {path}.{key}")
            _forbid_secrets(child, path=f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _forbid_secrets(child, path=f"{path}[{index}]")
    elif isinstance(value, str) and any(marker in value.upper() for marker in INLINE_PRIVATE_KEY_MARKERS):
        raise HTTPException(status_code=400, detail="Payload содержит закрытый ключ")


def intent_to_payload(intent: SignedOperationIntent) -> dict[str, Any]:
    payload = {
        "schema": "istrust.signed-operation.v1",
        "operation_type": intent.operation_type,
        "subject_id": intent.subject_id,
        "actor_user_id": intent.actor_user_id,
        "issued_at": _iso_utc(intent.issued_at),
        "expires_at": _iso_utc(intent.expires_at),
        "nonce": intent.nonce,
        "entity_version_hash": intent.entity_version_hash,
        "data": intent.data,
    }
    _forbid_secrets(payload)
    return payload


def build_signed_operation_intent(
    *,
    operation_type: str,
    subject_id: str,
    actor_user_id: str | None,
    entity_version_hash: str,
    data: dict[str, Any] | None = None,
    ttl_seconds: int = 300,
) -> SignedOperationIntent:
    if not operation_type.strip():
        raise HTTPException(status_code=400, detail="Нужен тип операции")
    if not subject_id.strip():
        raise HTTPException(status_code=400, detail="Нужен идентификатор субъекта")
    issued_at = utcnow()
    return SignedOperationIntent(
        operation_type=operation_type.strip(),
        subject_id=subject_id.strip(),
        actor_user_id=actor_user_id,
        issued_at=issued_at,
        expires_at=issued_at + timedelta(seconds=max(30, min(3600, ttl_seconds))),
        nonce=random_token(24),
        entity_version_hash=entity_version_hash,
        data=data or {},
    )


def validate_crypto_profile(profile: CryptoProfile) -> None:
    if not profile.name.strip():
        raise HTTPException(status_code=400, detail="Нужно название криптопрофиля")
    if not profile.provider_name.strip():
        raise HTTPException(status_code=400, detail="Нужно название поставщика СКЗИ")
    if profile.profile_type not in CRYPTO_PROFILE_TYPES:
        raise HTTPException(status_code=400, detail="Некорректный тип криптопрофиля")
    if profile.environment not in CRYPTO_ENVIRONMENTS:
        raise HTTPException(status_code=400, detail="Некорректное окружение криптопрофиля")
    for value in (profile.key_ref, profile.certificate_ref):
        if value and any(marker in value.upper() for marker in INLINE_PRIVATE_KEY_MARKERS):
            raise HTTPException(status_code=400, detail="Закрытые ключи нельзя хранить в БД приложения")
    if profile.enabled:
        validate_crypto_profile_enable_requirements(profile)


def validate_crypto_profile_enable_requirements(profile: CryptoProfile) -> None:
    if profile.profile_type in KEYED_PROFILE_TYPES and (not profile.key_ref or not profile.certificate_ref):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Для включения профиля подписи нужны внешние ссылки key_ref и certificate_ref",
        )
    if profile.expires_at and is_expired(profile.expires_at):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Срок криптопрофиля истёк")


def ensure_crypto_profile_has_successful_check(db: Session, profile: CryptoProfile) -> None:
    last_check = db.execute(
        select(CryptoProviderCheck)
        .where(CryptoProviderCheck.profile_id == profile.id)
        .order_by(CryptoProviderCheck.checked_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    if not last_check or last_check.status != "success":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Перед включением нужна последняя успешная проверка внешнего СКЗИ",
        )


def ensure_profile_can_sign_operation(profile: CryptoProfile) -> None:
    validate_crypto_profile(profile)
    if profile.profile_type != SIGNED_OPERATION_PROFILE_TYPE:
        raise HTTPException(status_code=400, detail="Профиль не предназначен для подписи операций")
    if not profile.enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Криптопрофиль отключён")


def record_crypto_provider_check(
    db: Session,
    *,
    profile: CryptoProfile,
    check_type: str,
    status_value: str,
    details: dict[str, Any] | None = None,
) -> CryptoProviderCheck:
    row = CryptoProviderCheck(
        profile_id=profile.id,
        check_type=check_type,
        status=status_value,
        details=details or {},
    )
    db.add(row)
    return row


def register_signed_operation(
    db: Session,
    *,
    profile: CryptoProfile,
    intent: SignedOperationIntent,
    signature: str,
    verification: ExternalSignatureVerificationResult,
    request: Any | None = None,
) -> SignedOperation:
    ensure_profile_can_sign_operation(profile)
    payload = intent_to_payload(intent)
    payload_hash = canonical_payload_hash(payload)
    if is_expired(intent.expires_at):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Подписываемое намерение просрочено")
    existing_nonce = db.execute(
        select(SignedOperation.id).where(
            SignedOperation.profile_id == profile.id,
            SignedOperation.nonce == intent.nonce,
        )
    ).first()
    if existing_nonce:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Nonce уже использован")
    if verification.status != "success":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Внешняя проверка подписи неуспешна")
    if verification.payload_hash != payload_hash:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Подписан другой payload")
    if verification.certificate_expires_at and is_expired(verification.certificate_expires_at):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Сертификат подписи истёк")

    signed = SignedOperation(
        profile_id=profile.id,
        operation_type=intent.operation_type,
        actor_user_id=intent.actor_user_id,
        subject_id=intent.subject_id,
        nonce=intent.nonce,
        payload_hash=payload_hash,
        payload_hash_algorithm=PAYLOAD_HASH_ALGORITHM,
        signed_payload=payload,
        signature=signature,
        certificate_subject=verification.certificate_subject,
        certificate_thumbprint=verification.certificate_thumbprint,
        verification_status=verification.status,
        verification_details=_public_verification_details(verification.details),
    )
    db.add(signed)
    record_audit(
        db,
        action="crypto.signed_operation.register",
        status="success",
        request=request,
        actor_user_id=intent.actor_user_id,
        metadata={
            "operation_type": intent.operation_type,
            "profile_id": profile.id,
            "payload_hash": payload_hash,
            "certificate_thumbprint": verification.certificate_thumbprint,
        },
    )
    return signed


def _public_verification_details(details: dict[str, Any]) -> dict[str, Any]:
    clean = dict(details)
    for key in list(clean.keys()):
        if str(key).lower() in SECRET_FIELD_NAMES:
            clean.pop(key, None)
    return clean
