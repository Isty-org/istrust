from __future__ import annotations





import base64
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
import pyotp

from app.config import get_settings
from app.models import ClientApplication, User
from app.services.ciphertexts import decrypt_secret as decrypt_secret, encrypt_secret as encrypt_secret
from app.services.jwt_keys import JwtKeyConfigurationError, JwtKeyStore as JwtKeyStore
from app.services.jwt_policy import lookup_id
from app.services.service_signatures import sign_service, verify_service
from app.services.signature_profiles import signature_profiles
from app.services.user_signatures import sign_user, verify_user
from app.services.oidc_claims import access_verification, identity_claims
from app.services.password_hashing import hash_password as hash_password
from app.services.password_hashing import hash_user_password as hash_user_password
from app.services.password_hashing import needs_rehash as needs_rehash
from app.services.password_hashing import verify_user_password as verify_user_password
from app.services.password_policy import PasswordPolicyError as PasswordPolicyError
from app.services.password_policy import validate_password_strength as validate_password_strength

settings = get_settings()
verify_password = verify_user_password


def utcnow() -> datetime:
    """Naive UTC для БД. Для JWT используется aware UTC отдельно."""
    return datetime.utcnow()


def _as_naive_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def is_expired(expires_at: datetime, *, now: datetime | None = None) -> bool:
    return _as_naive_utc(expires_at) <= _as_naive_utc(now or utcnow())


def is_unexpired(expires_at: datetime, *, now: datetime | None = None) -> bool:
    return not is_expired(expires_at, now=now)


def jwt_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_email(email: str | None) -> str | None:
    if not email:
        return None
    return email.strip().lower()


def normalize_phone(phone: str | None) -> str | None:
    if not phone:
        return None
    # Без агрессивного форматирования: в разных странах разные правила. Оставляем + и цифры.
    normalized = re.sub(r"[^0-9+]", "", phone.strip())
    if normalized.startswith("8") and len(normalized) == 11:
        normalized = "+7" + normalized[1:]
    return normalized


def random_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def short_code(length: int = 6) -> str:
    alphabet = "0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def backup_code() -> str:
    alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    raw = "".join(secrets.choice(alphabet) for _ in range(16))
    return "-".join(raw[i : i + 4] for i in range(0, len(raw), 4))


def normalize_backup_code(code: str) -> str:
    return re.sub(r"[^0-9A-Za-z]", "", code).upper()


def hash_token(token: str, *, pepper: str | None = None) -> str:
    from app.services.secret_versions import keys_for
    if pepper is not None:
        key = pepper.encode("utf-8")
    elif settings.auth_secret_ring_file is None:
        key = settings.token_pepper.encode("utf-8")
    else:
        index = keys_for("index", settings)
        key = index.keys[index.active]
    return hmac.new(key, token.encode("utf-8"), hashlib.sha256).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def pkce_challenge_from_verifier(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def verify_pkce(verifier: str, challenge: str, method: str = "S256") -> bool:
    if method != "S256":
        return False
    if not 43 <= len(verifier) <= 128:
        return False
    return constant_time_equal(pkce_challenge_from_verifier(verifier), challenge)


key_store = JwtKeyStore(settings)


def signing_key_id_for_display() -> str:
    if key_store.cfg.jwt_key_ring_file is None:
        return key_store.cfg.jwt_key_id
    try:
        return key_store.snapshot().active_kid
    except JwtKeyConfigurationError:
        return "—"


def create_access_token(
    *,
    user: User,
    client: ClientApplication,
    scopes: list[str],
    extra_claims: dict[str, Any] | None = None,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> str:
    now = issued_at or jwt_now()
    expires = expires_at or now + timedelta(minutes=settings.access_token_ttl_minutes)
    claims: dict[str, Any] = {
        "iss": settings.public_base_url,
        "sub": user.id,
        "aud": client.client_id,
        "iat": now,
        "nbf": now,
        "exp": expires,
        "scope": " ".join(scopes),
        "typ": "access",

        # Console privileges belong to ISTRUST, not to any connected application's token.
        "roles": ["user"],
        **access_verification(user, scopes),
    }
    if extra_claims:
        if extra_claims.keys() - {"sid", "access_version"}:
            raise ValueError("Unsupported access-token binding")
        claims.update(extra_claims)
    return sign_user(key_store, claims)


def create_id_token(
    *,
    user: User,
    client: ClientApplication,
    nonce: str | None = None,
    auth_time: datetime | None,
    issued_at: datetime,
    expires_at: datetime,
    scopes: list[str],
) -> str:
    claims: dict[str, Any] = {
        "iss": settings.public_base_url,
        "sub": user.id,
        "aud": client.client_id,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": expires_at,
        "typ": "id",
        **identity_claims(user, scopes),
    }
    if auth_time is not None:
        claims["auth_time"] = int(_as_naive_utc(auth_time).replace(tzinfo=timezone.utc).timestamp())
    if nonce:
        claims["nonce"] = nonce
    return sign_user(key_store, claims)


def create_client_access_token(*, client: ClientApplication, scopes: list[str], ttl_minutes: int | None = None) -> str:
    now = jwt_now()
    claims = {
        "iss": settings.public_base_url,
        "sub": f"client:{client.client_id}",
        "aud": client.client_id,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=ttl_minutes or settings.access_token_ttl_minutes),
        "scope": " ".join(scopes),
        "typ": "access",
        "roles": ["service"],
    }
    return sign_service(key_store, client.client_id, claims)



def decode_token(token: str, *, audience: str | None = None) -> dict[str, Any]:
    """Validate the issuer envelope. Access rights still require current_access."""
    try:
        kid = lookup_id(token)
        binding = key_store.verification_binding(kid)
        if binding is not None:
            payload = binding.verify(token, issuer=settings.public_base_url, audience=audience)
        else:
            profiles = signature_profiles(key_store)
            if kid in profiles.identity.verification:
                payload = verify_user(profiles.identity, "id", kid, token,
                                      issuer=settings.public_base_url, audience=audience)
            elif kid in profiles.access.verification:
                payload = verify_user(profiles.access, "access", kid, token,
                                      issuer=settings.public_base_url, audience=audience)
            else:
                payload = verify_service(profiles.service, kid, token,
                                         issuer=settings.public_base_url, audience=audience)
    except (TypeError, ValueError, OverflowError) as exc:
        raise jwt.InvalidTokenError("Invalid token format") from exc
    if (not isinstance(payload["aud"], str) or not payload["aud"]
            or not isinstance(payload["sub"], str) or not payload["sub"]
            or payload["typ"] not in ("id", "access")
            or any(type(payload[key]) is not int for key in ("iat", "nbf", "exp"))
            or not 0 <= payload["iat"] <= payload["nbf"] < payload["exp"]):
        raise jwt.InvalidTokenError("Invalid token claims")
    return payload


def new_totp_secret() -> str:
    return pyotp.random_base32()
