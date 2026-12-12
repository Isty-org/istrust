"""Доменный сервис внешних личностей и нормализации claims.

Сервис отделяет правила сопоставления внешнего субъекта с локальным
пользователем от HTTP-маршрутов. Он не знает о redirect/callback и не хранит
секреты поставщика.
"""

from __future__ import annotations





from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.backup_codes import active_backup_code_count
from app.esia import ESIA_PROVIDER_TYPES, normalize_esia_protocol
from app.models import ExternalIdentity, ExternalIdentityEvent, IdentityProvider, MfaFactor, User
from app.services.account_identifiers import normalize_account_email, normalize_account_phone
from app.services.device_sessions import lock_destination_owner, lock_owner
from app.services.federation_common import PROVIDER_ADAPTERS, JsonMapping, list_value, uses_oidc
from app.services.federation_oidc import valid_oidc_subject
from app.security import utcnow
from app.settings_store import get_setting
from app.webauthn import webauthn_policy

LINK_REQUIRED = "Войдите существующим способом и подключите внешний вход отдельно."
UNAVAILABLE = "Пользователь заблокирован или не найден"
OIDC = {"oidc", "esia_oidc"}
SAML = {"saml", "esia_saml"}


def claim(claims: JsonMapping, mapping: dict[str, str], name: str, *fallbacks: str) -> Any:
    """Возвращает первое значение claim по явному mapping или fallback-ключу."""

    for key in (mapping.get(name), *fallbacks):
        if key and key in claims:
            return claims[key]
    return None


def _protocol(kind: str, metadata: JsonMapping) -> str:
    if kind in ESIA_PROVIDER_TYPES:
        return normalize_esia_protocol(str(metadata.get("protocol") or (
            "esia_oidc" if metadata.get("provider_type") == "oidc" else kind)))
    if kind == "saml":
        return "saml"
    if uses_oidc(kind, metadata):
        return "oidc"
    return "oauth2"


def external_subject(claims: JsonMapping, metadata: JsonMapping, *, protocol: str | None = None) -> str:
    mode = protocol or _protocol(str(metadata.get("provider_type") or "oauth2"), metadata)
    if mode in OIDC:
        subject = claims.get("sub")
        if not isinstance(subject, str) or not valid_oidc_subject(subject):
            raise HTTPException(400, "Провайдер не вернул действительный OIDC subject")
        return subject
    subject = claim(claims, dict(metadata.get("claim_mapping") or {}), "external_id", "sub", "id", "uid", "psuid")
    if type(subject) not in (str, int) or not str(subject).strip() or len(str(subject)) > 256:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Провайдер не вернул внешний идентификатор",
        )
    return str(subject)


@dataclass(frozen=True)
class _Binding:
    protocol: str
    issuer: str | None
    region: str | None

    def matches(self, identity: ExternalIdentity) -> bool:
        return (identity.binding_protocol, identity.binding_issuer, identity.binding_region) == (
            self.protocol, self.issuer, self.region,
        )

    def apply(self, identity: ExternalIdentity) -> None:
        identity.binding_protocol, identity.binding_issuer, identity.binding_region = (
            self.protocol, self.issuer, self.region,
        )


def _namespace(provider: IdentityProvider, metadata: JsonMapping) -> _Binding:
    protocol = _protocol(provider.provider_type, metadata)
    if protocol in SAML:
        # Native adapters verify assertions and map their own subject.
        return _Binding(protocol, None, None)
    issuer = metadata.get("issuer")
    if protocol == "oauth2" and not issuer:
        issuer = metadata.get("userinfo_endpoint")
    if not isinstance(issuer, str) or not issuer.strip():
        raise HTTPException(400, "Провайдер не подтвердил ожидаемый issuer")
    return _Binding(protocol, issuer, get_settings().account_region)


def _binding(provider: IdentityProvider, metadata: JsonMapping, claims: JsonMapping) -> _Binding:
    binding = _namespace(provider, metadata)
    if binding.protocol in OIDC and claims.get("iss") != binding.issuer:
        raise HTTPException(400, "Провайдер не подтвердил ожидаемый issuer")
    return binding


def current_binding(provider: IdentityProvider, identity: ExternalIdentity) -> bool:
    """Inspect the locally configured namespace without calling the upstream."""
    if not provider.enabled or not provider.published:
        return False
    config = provider.config or {}
    try:
        return _namespace(provider, config).matches(identity)
    except HTTPException:
        return False


def _local_entry_available(db: Session, owner: User, methods: set[str]) -> bool:
    identified = bool(owner.normalized_email or owner.username or owner.phone)
    if "password" in methods and owner.password_hash and identified:
        return True
    if owner.email_verified and owner.normalized_email and methods.intersection(("password", "email_otp", "magic_link")):
        return True
    if owner.phone_verified and owner.phone and "sms_otp" in methods:
        return True
    if "webauthn_passkeys_adapter" not in methods or not db.scalar(select(MfaFactor.id).where(
        MfaFactor.user_id == owner.id, MfaFactor.factor_type == "webauthn", MfaFactor.confirmed.is_(True)).limit(1)):
        return False
    return identified or bool(webauthn_policy(db).allow_passwordless and active_backup_code_count(db, owner.id))


def removable_identity(db: Session, user_id: str, identity_id: str) -> ExternalIdentity:
    """Serialize removal of competing methods, including through the REST API."""
    owner = lock_owner(db, user_id)
    if not owner or not owner.is_active:
        raise HTTPException(403, UNAVAILABLE)
    links = db.execute(select(ExternalIdentity, IdentityProvider).join(
        IdentityProvider, IdentityProvider.id == ExternalIdentity.provider_id
    ).where(ExternalIdentity.user_id == user_id)).all()
    target = next((row for row, _ in links if row.id == identity_id), None)
    if not target:
        raise HTTPException(404, "Связь внешней учётной записи не найдена")
    methods = set(get_setting(db, "enabled_auth_methods", []))
    other_link = any(row.id != identity_id and current_binding(provider, row) and
                     PROVIDER_ADAPTERS.get(provider.provider_type) in methods
                     for row, provider in links)
    if other_link or _local_entry_available(db, owner, methods):
        return target
    raise HTTPException(400, "Сначала добавьте другой способ входа или восстановления")


def minimal_claims(claims: JsonMapping, metadata: JsonMapping) -> JsonMapping:
    """Оставляет только claims, необходимые для повторного входа и аудита."""

    mapping = dict(metadata.get("claim_mapping") or {})
    keys = {
        "sub",
        "iss",
        "aud",
        "azp",
        "iat",
        "exp",
        "nbf",
        "email",
        "email_verified",
        "phone_number",
        "phone_number_verified",
    }
    for name in ("external_id", "email", "email_verified", "phone", "phone_verified", "username"):
        mapped = mapping.get(name)
        if mapped:
            keys.add(mapped)
    minimized = {key: claims[key] for key in keys if key in claims}
    minimized["claims_updated_at"] = utcnow().isoformat()
    return minimized


def validate_assurance_level(claims: JsonMapping, metadata: JsonMapping) -> None:
    allowed = list_value(metadata.get("allowed_assurance_levels"), default=[])
    if not allowed:
        return
    value = (
        claims.get("acr")
        or claims.get("assurance_level")
        or claims.get("account_assurance_level")
        or claims.get("urn:esia:assurance_level")
    )
    if str(value or "") not in {str(item) for item in allowed}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Уровень достоверности учётной записи ЕСИА недостаточен",
        )


def record_external_event(
    db: Session,
    *,
    provider_id: str,
    event_type: str,
    status_value: str,
    identity_id: str | None = None,
    user_id: str | None = None,
    metadata: JsonMapping | None = None,
) -> None:
    db.add(
        ExternalIdentityEvent(
            provider_id=provider_id,
            identity_id=identity_id,
            user_id=user_id,
            event_type=event_type,
            status=status_value,
            metadata_json=metadata or {},
        )
    )


def _lookup(provider_id: str, subject: str):
    return select(ExternalIdentity).where(ExternalIdentity.provider_id == provider_id,
                                          ExternalIdentity.provider_subject == subject)


def _persist(db: Session, identity: ExternalIdentity, binding: _Binding, claims: JsonMapping,
             metadata: JsonMapping, event: str) -> None:
    if not binding.matches(identity):
        raise HTTPException(409, LINK_REQUIRED)
    identity.claims = minimal_claims(claims, metadata)
    identity.last_login_at = utcnow()
    db.add(identity)
    db.flush()
    record_external_event(db, provider_id=identity.provider_id, identity_id=identity.id,
                          user_id=identity.user_id, event_type=event, status_value="success")


def _contacts(claims: JsonMapping, metadata: JsonMapping, provider: IdentityProvider, protocol: str):
    mapping = dict(metadata.get("claim_mapping") or {}) if protocol not in OIDC else {}
    email_value = claims.get("email") if protocol in OIDC else claim(claims, mapping, "email", "email", "default_email")
    email = normalize_account_email(email_value) if isinstance(email_value, str) else None
    verified = claim(claims, mapping, "email_verified", "email_verified")
    if protocol in SAML:
        # XML assertion attributes may carry a lexical boolean.
        email_proved = verified is True or verified == "true"
    else:
        email_proved = verified is True
    phone_value = claims.get("phone_number") if protocol in OIDC else claim(claims, mapping, "phone", "phone_number", "default_phone")
    phone_proved = (provider.config or {}).get("trust_phone") is True and (
        protocol in SAML or claim(claims, mapping, "phone_verified", "phone_number_verified") is True
    )
    phone = normalize_account_phone(phone_value) if phone_proved and isinstance(phone_value, str) else None
    return email, email_proved, phone


def resolve_identity(
    *,
    db: Session,
    provider: IdentityProvider,
    metadata: JsonMapping,
    claims: JsonMapping,
) -> tuple[User, ExternalIdentity]:
    """Находит или создаёт локальную учётную запись для внешнего субъекта."""

    binding = _binding(provider, metadata, claims)
    subject = external_subject(claims, metadata, protocol=binding.protocol)
    lookup = _lookup(provider.id, subject)
    owner_id = db.scalar(lookup.with_only_columns(ExternalIdentity.user_id))
    if owner_id:
        user = lock_owner(db, owner_id)
        if not user or not user.is_active:
            raise HTTPException(403, UNAVAILABLE)
        identity = db.scalar(lookup.with_for_update().execution_options(populate_existing=True))
        if not identity or identity.user_id != user.id:
            raise HTTPException(409, LINK_REQUIRED)
        _persist(db, identity, binding, claims, metadata, "login")
        return user, identity

    email, email_proved, phone = _contacts(claims, metadata, provider, binding.protocol)
    user = lock_destination_owner(db, "email", email)
    if user:
        if not (email_proved and user.is_active and user.email_verified and user.role == "user"
                and not user.is_superuser and user.ownership_state == "verified" and not user.provisioned_by_client
                and provider.provider_type not in ESIA_PROVIDER_TYPES
                and (provider.config or {}).get("auto_link_verified_email") is True):
            raise HTTPException(409, LINK_REQUIRED)
        # A changed issuer/subject or older mapping must never replace a link through the email shortcut.
        if db.scalar(select(ExternalIdentity.id).where(ExternalIdentity.user_id == user.id,
                     ExternalIdentity.provider_id == provider.id).limit(1)):
            raise HTTPException(409, LINK_REQUIRED)
    elif not get_setting(db, "allow_registration", True):
        raise HTTPException(403, "Регистрация через провайдера отключена")

    try:
        with db.begin_nested():
            if not user:
                from app.services.registration import create_implicit_account
                username = claim(claims, dict(metadata.get("claim_mapping") or {}),
                                 "username", "preferred_username", "login", "username")
                name = username.lower().strip() if isinstance(username, str) else None
                if name and (len(name) > 64 or db.scalar(select(User.id).where(User.username == name))):
                    name = None
                local_email = email if email_proved else None
                user = User(email=local_email, normalized_email=local_email, email_verified=bool(local_email),
                            phone=phone, phone_verified=bool(phone), username=name)
                create_implicit_account(db, user, language="und")
            identity = ExternalIdentity(provider_id=provider.id, provider_subject=subject, user_id=user.id)
            binding.apply(identity)
            _persist(db, identity, binding, claims, metadata, "create")
    except IntegrityError as exc:
        # A racing registration cannot leave a user without the external identity.
        raise HTTPException(409, LINK_REQUIRED) from exc
    return user, identity


def find_or_create_user(*, db: Session, provider: IdentityProvider, metadata: JsonMapping, claims: JsonMapping) -> User:
    user, _ = resolve_identity(db=db, provider=provider, metadata=metadata, claims=claims)
    return user


def link_external_identity(
    *,
    db: Session,
    provider: IdentityProvider,
    metadata: JsonMapping,
    claims: JsonMapping,
    user_id: str,
    owner_reauthenticated: bool = False,
) -> ExternalIdentity:
    """Создаёт или обновляет связь, не позволяя забрать её у другого пользователя."""

    owner = lock_owner(db, user_id)
    if not owner or not owner.is_active:
        raise HTTPException(403, UNAVAILABLE)
    binding = _binding(provider, metadata, claims)
    subject = external_subject(claims, metadata, protocol=binding.protocol)
    existing = db.scalar(_lookup(provider.id, subject).with_for_update().execution_options(populate_existing=True))
    if existing and existing.user_id != user_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Внешняя учётная запись уже привязана к другому пользователю",
        )
    try:
        with db.begin_nested():
            event = "link"
            if not existing:
                if not owner_reauthenticated and db.scalar(select(ExternalIdentity.id).where(
                    ExternalIdentity.provider_id == provider.id, ExternalIdentity.user_id == user_id,
                    ExternalIdentity.binding_protocol == "legacy").limit(1)):
                    raise HTTPException(409, LINK_REQUIRED)
                existing = ExternalIdentity(provider_id=provider.id, provider_subject=subject, user_id=user_id)
                binding.apply(existing)
            elif existing.binding_protocol == "legacy" and owner_reauthenticated is True:
                binding.apply(existing)
                event = "relink"
            _persist(db, existing, binding, claims, metadata, event)
    except IntegrityError as exc:
        raise HTTPException(409, LINK_REQUIRED) from exc
    return existing
__all__ = [
    "claim",
    "external_subject",
    "find_or_create_user",
    "link_external_identity",
    "minimal_claims",
    "record_external_event",
    "resolve_identity",
    "validate_assurance_level",
]
