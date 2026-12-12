"""Argon2id for human passwords and byte-exact confidential client secrets."""

import secrets

from argon2 import PasswordHasher, extract_parameters
from argon2.exceptions import Argon2Error, InvalidHashError
from argon2.low_level import ARGON2_VERSION, Type

from app.services.password_policy import normalize_new_password


# RFC 9106's second recommended profile. Argon2 memory_cost is measured in KiB.
_BASE = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16, type=Type.ID)
_NFC = "nfc-v1:"
_DUMMY = _BASE.hash(secrets.token_urlsafe(32))


def hash_password(password: str) -> str:
    return _BASE.hash(password)


def hash_user_password(password: str) -> str:
    return _NFC + _BASE.hash(normalize_new_password(password))


def verify_secret(value: str, encoded: str | None) -> bool:
    """Verify exact input bytes. Unknown identifiers also incur one full verification."""
    try:
        return _BASE.verify(encoded or _DUMMY, value) and bool(encoded)
    except (Argon2Error, ValueError):
        return False


def verify_user_password(password: str, password_hash: str | None) -> bool:
    if password_hash and password_hash.startswith(_NFC):
        password = normalize_new_password(password)
        password_hash = password_hash.removeprefix(_NFC)
    return verify_secret(password, password_hash)


def needs_rehash(password_hash: str) -> bool:
    try:
        params = extract_parameters(password_hash.removeprefix(_NFC))
    except InvalidHashError:
        return True
    return (params.type != Type.ID or params.version != ARGON2_VERSION
            or params.memory_cost < _BASE.memory_cost or params.time_cost < _BASE.time_cost
            or params.parallelism < _BASE.parallelism or params.salt_len < _BASE.salt_len
            or params.hash_len < _BASE.hash_len)


def rehash_verified_password(password: str, original: str) -> str:
    """Keep the original input convention and any cost dimensions above our floor."""
    params = extract_parameters(original.removeprefix(_NFC))
    hasher = PasswordHasher(
        type=Type.ID, memory_cost=max(_BASE.memory_cost, params.memory_cost),
        time_cost=max(_BASE.time_cost, params.time_cost), parallelism=max(_BASE.parallelism, params.parallelism),
        salt_len=max(_BASE.salt_len, params.salt_len), hash_len=max(_BASE.hash_len, params.hash_len),
    )
    if original.startswith(_NFC):
        return _NFC + hasher.hash(normalize_new_password(password))
    return hasher.hash(password)
