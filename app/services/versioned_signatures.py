"""Resolve a local signature envelope without trying unrelated keys or signature formats."""

from dataclasses import dataclass, field
import hmac

from itsdangerous import BadSignature

from app.services.secret_versions import PurposeKeys


@dataclass(frozen=True)
class SignatureKey:
    kid: str | None
    material: bytes = field(repr=False)

    @property
    def prefix(self) -> str:
        return f"v1.{self.kid}." if self.kid is not None else ""


def signature_key(keys: PurposeKeys, usage: str, kid: str | None) -> SignatureKey:
    if kid is None:
        if keys.legacy is None:
            raise BadSignature("Legacy signature unavailable")
        return SignatureKey(None, keys.keys[keys.legacy])
    if kid not in keys.keys:
        raise BadSignature("Unknown signature generation")
    context = f"istrust.v1/{usage}/{kid}".encode("ascii")
    return SignatureKey(kid, hmac.digest(keys.keys[kid], context, "sha256"))


def writer(keys: PurposeKeys, usage: str) -> SignatureKey:
    return signature_key(keys, usage, keys.active if keys.versioned else None)


def reader(keys: PurposeKeys, usage: str, envelope: str) -> tuple[SignatureKey, str]:
    if envelope.startswith("v1."):
        kid, sep, body = envelope[3:].partition(".")
        if not sep:
            raise BadSignature("Incomplete signature envelope")
        return signature_key(keys, usage, kid), body
    return signature_key(keys, usage, None), envelope
