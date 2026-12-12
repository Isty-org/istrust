"""Versioned storage for opaque credentials. Stable search indexes use their own key."""

import base64
import hmac
from typing import Literal

from app.services.secret_versions import PurposeKeys, keys_for

TokenKind = Literal["challenge", "refresh", "code", "admin"]
Purpose = Literal["token", "otp"]


def _legacy(value: str, key: bytes) -> str:
    return hmac.digest(key, value.encode("utf-8"), "sha256").hex()


def _tag(value: str, key: bytes, kid: str, purpose: Purpose, kind: str) -> str:
    context = f"istrust/v1/{purpose}/{kind}\0".encode("ascii")
    digest = hmac.digest(key, context + value.encode("utf-8"), "sha256")
    return f"v1.{kid}." + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _active(value: str, ring: PurposeKeys, purpose: Purpose, kind: str) -> str:
    kid = ring.active
    return _tag(value, ring.keys[kid], kid, purpose, kind) if ring.versioned else _legacy(value, ring.keys[kid])


def token_digest(value: str, kind: TokenKind = "challenge") -> str:
    return _active(value, keys_for("token"), "token", kind)


def token_digests(value: str, kind: TokenKind = "challenge") -> tuple[str, ...]:
    """Generate a bounded indexed IN lookup using only locally configured keys."""
    ring = keys_for("token")
    candidates = [_tag(value, key, kid, "token", kind) for kid, key in ring.keys.items()]
    if ring.legacy is not None:
        candidates.append(_legacy(value, ring.keys[ring.legacy]))
    return tuple(candidates)


def otp_digest(value: str) -> str:
    return _active(value, keys_for("otp"), "otp", "code")


def matches_otp_digest(value: str, stored: object) -> bool:
    if not isinstance(stored, str) or len(stored) > 64 or not stored.isascii():
        return False
    ring = keys_for("otp")
    parts = stored.split(".")
    if len(parts) == 1:
        kid = ring.legacy
        if kid is None or len(stored) != 64:
            return False
        digest = _legacy(value, ring.keys[kid])
    elif len(parts) == 3 and parts[0] == "v1" and parts[1] in ring.keys:
        digest = _tag(value, ring.keys[parts[1]], parts[1], "otp", "code")
    else:
        return False
    return hmac.compare_digest(digest.encode("ascii"), stored.encode("utf-8"))
