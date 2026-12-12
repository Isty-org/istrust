"""Authenticated regional storage envelopes and reversible Fernet migration."""

import base64
import hmac
import json
import secrets

from cryptography.fernet import Fernet, InvalidToken

from app.config import get_settings
from app.services.secret_versions import PurposeKeys, SecretConfigurationError, keys_for

PREFIX = "enc1:"
STABLE_MARKERS = {"totp", "identity-provider"}


class CipherKeyUnavailable(RuntimeError):
    """The reader has no authorized key for this generation."""


class InvalidCiphertext(ValueError):
    """Unreadable data or a mismatched authenticated storage context."""


def keyset() -> PurposeKeys:
    try:
        return keys_for("encryption")
    except SecretConfigurationError:
        raise CipherKeyUnavailable("Encryption configuration unavailable") from None


def _cipher(keys: PurposeKeys, kid: str | None, *, tagged: bool) -> Fernet:
    if kid is None or kid not in keys.keys:
        raise CipherKeyUnavailable("Encryption version unavailable")
    key = keys.keys[kid]
    if tagged:
        # A stripped header must never turn a tagged envelope into a valid
        # bare legacy Fernet message, even during the first single-key import.
        key = base64.urlsafe_b64encode(hmac.digest(base64.urlsafe_b64decode(key), b"istrust:enc1", "sha256"))
    return Fernet(key)


def _seal(value: str, purpose: str, anchor: str | None, keys: PurposeKeys, timestamp: int | None = None) -> str:
    kid = keys.active
    region = get_settings().account_region
    payload = json.dumps([region, purpose, kid, anchor, value], ensure_ascii=False,
                         separators=(",", ":")).encode("utf-8")
    cipher = _cipher(keys, kid, tagged=True)
    token = cipher.encrypt(payload) if timestamp is None else cipher.encrypt_at_time(payload, timestamp)
    return PREFIX + kid + ":" + token.decode("ascii")


def encrypt_secret(value: str, *, purpose: str = "generic") -> str:
    keys = keyset()
    if not keys.versioned:
        return _cipher(keys, keys.active, tagged=False).encrypt(value.encode()).decode("ascii")
    anchor = secrets.token_urlsafe(32) if purpose in STABLE_MARKERS else None
    return _seal(value, purpose, anchor, keys)


def _open(encoded: str, purpose: str, keys: PurposeKeys, *,
          preserve_time: bool = False) -> tuple[str, str | None, str | None, int | None]:
    try:
        if not encoded.startswith(PREFIX):
            cipher = _cipher(keys, keys.legacy, tagged=False)
            raw = encoded.encode("ascii")
            value = cipher.decrypt(raw).decode()
            return (value, encoded if purpose in STABLE_MARKERS else None, None,
                    cipher.extract_timestamp(raw) if preserve_time else None)
        header, raw_text = encoded[len(PREFIX):].split(":", 1)
        cipher = _cipher(keys, header, tagged=True)
        raw = raw_text.encode("ascii")
        decoded = json.loads(cipher.decrypt(raw))
        if not isinstance(decoded, list) or len(decoded) != 5:
            raise ValueError
        region, stored_purpose, kid, anchor, value = decoded
        valid_anchor = isinstance(anchor, str) if purpose in STABLE_MARKERS else anchor is None
        if ([region, stored_purpose, kid] != [get_settings().account_region, purpose, header]
                or not isinstance(value, str) or not valid_anchor):
            raise ValueError
        return value, anchor, header, cipher.extract_timestamp(raw) if preserve_time else None
    except (ValueError, InvalidToken):
        raise InvalidCiphertext("Invalid encrypted field") from None


def decrypt_secret(value: str, *, purpose: str = "generic") -> str:
    return _open(value, purpose, keyset())[0]


def credential_marker(encoded: str | None, purpose: str) -> str | None:
    """Keep outstanding proof bindings stable when the same credential is rewrapped."""
    if not encoded or not encoded.startswith(PREFIX):
        return encoded
    return _open(encoded, purpose, keyset())[1]


def verified_version(encoded: str, purpose: str, keys: PurposeKeys) -> str | None:
    return _open(encoded, purpose, keys)[2]


def rewrap(encoded: str, purpose: str, keys: PurposeKeys) -> str:
    value, anchor, version, timestamp = _open(encoded, purpose, keys, preserve_time=True)
    if version == keys.active:
        return encoded
    if not keys.versioned:
        raise CipherKeyUnavailable("A versioned writer is required")
    return _seal(value, purpose, anchor, keys, timestamp)
