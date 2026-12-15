"""Opt-in ML-DSA profiles. Each public key is bound to one purpose and a list of clients."""


from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import jwt
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from pydantic import BaseModel, ConfigDict, Field

from app.services.jwt_keys import (
    JwtKeyConfigurationError, JwtKeyStore, read_key_material, read_manifest_document,
)
from app.services.jwt_policy import KeyBinding


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _Key(_Strict):
    kid: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    public_key_file: str
    private_key_file: str | None = None
    clients: list[str] = Field(min_length=1)


class _UserKey(_Key):
    purpose: Literal["id", "access"]


class _Issuer(_Strict):
    version: int = Field(ge=1, le=1)
    issuer: str
    region: str


class _ServiceProfile(_Issuer):
    keys: list[_Key] = Field(min_length=1, max_length=16)
    active: dict[str, str]


class _Assignments(_Strict):
    id: dict[str, str]
    access: dict[str, str]


class _UserProfile(_Issuer):
    keys: list[_UserKey] = Field(min_length=1, max_length=32)
    active: _Assignments


@dataclass
class SignatureKeys:
    signing: dict[str, KeyBinding] = field(default_factory=dict, repr=False)
    verification: dict[str, KeyBinding] = field(default_factory=dict, repr=False)
    allowed: dict[str, frozenset[str]] = field(default_factory=dict)
    published: list[dict[str, str]] = field(default_factory=list)

    def sign(self, store: JwtKeyStore, audience: str, claims: dict[str, Any]) -> str:
        binding = self.signing.get(audience)
        if binding is None:
            return store.sign(claims)
        try:
            return binding.encode(claims)
        except (UnsupportedAlgorithm, jwt.PyJWTError, ValueError, TypeError) as exc:
            raise JwtKeyConfigurationError("Configured signature is unavailable") from exc

    def verify(self, kid: str, token: str, issuer: str, audience: str | None) -> dict[str, Any]:
        claims = self.verification[kid].verify(token, issuer=issuer, audience=audience)
        if not isinstance(claims["aud"], str) or claims["aud"] not in self.allowed[kid]:
            raise jwt.InvalidTokenError("Unexpected audience for this signing key")
        return claims


@dataclass
class SignatureProfiles:
    service: SignatureKeys = field(default_factory=SignatureKeys)
    identity: SignatureKeys = field(default_factory=SignatureKeys)
    access: SignatureKeys = field(default_factory=SignatureKeys)


class _Registry:
    """Validate disjoint names and material across all configured purposes."""

    def __init__(self, store: JwtKeyStore):
        self.store = store
        self.names = set(store.snapshot().public_keys)
        self.material: set[bytes] = set()

    def check_issuer(self, profile: _Issuer) -> None:
        cfg = self.store.cfg
        if profile.issuer != cfg.public_base_url or profile.region != cfg.account_region:
            raise JwtKeyConfigurationError("Signature profile belongs to another issuer or region")

    def bind(self, path: Path, entries: list[_Key], active: dict[str, str]) -> SignatureKeys:
        # Keep the optional backend out of the ordinary RSA-only installation.
        from app.services.jwt_mldsa import ALGORITHM, MLDSA44, MLDSA44PrivateKey, MLDSA44PublicKey, codec

        keys = SignatureKeys()
        for entry in entries:
            kid = entry.kid
            if kid in self.names:
                raise JwtKeyConfigurationError("Ambiguous issuer key identifier")
            self.names.add(kid)
            clients = frozenset(entry.clients)
            if len(clients) != len(entry.clients) or any(not c.strip() or len(c) > 128 for c in clients):
                raise JwtKeyConfigurationError("Invalid signature audience list")
            keys.allowed[kid] = clients
            public = serialization.load_pem_public_key(read_key_material(path.parent, entry.public_key_file))
            if not isinstance(public, MLDSA44PublicKey) or public.public_bytes_raw() in self.material:
                raise JwtKeyConfigurationError("Expected distinct ML-DSA-44 public keys")
            self.material.add(public.public_bytes_raw())
            keys.verification[kid] = KeyBinding(kid, public, ALGORITHM, codec)
            keys.published.append({**MLDSA44.to_jwk(public, as_dict=True), "kid": kid})
            if entry.private_key_file is None:
                continue
            private = serialization.load_pem_private_key(
                read_key_material(path.parent, entry.private_key_file), password=None,
            )
            if (not isinstance(private, MLDSA44PrivateKey)
                    or private.public_key().public_bytes_raw() != public.public_bytes_raw()):
                raise JwtKeyConfigurationError("Signature keys do not match")
            for client in clients:
                if active.get(client) == kid:
                    keys.signing[client] = KeyBinding(kid, private, ALGORITHM, codec)
        if keys.signing.keys() != active.keys():
            raise JwtKeyConfigurationError("Active assignment requires a bound key pair")
        return keys


def signature_profiles(store: JwtKeyStore) -> SignatureProfiles:
    profiles = SignatureProfiles()
    service = store.cfg.jwt_mldsa_profile_file
    user = store.cfg.jwt_user_mldsa_profile_file
    if service is None and user is None:
        return profiles
    registry = _Registry(store)
    try:
        if service is not None:
            path = Path(service)
            services = _ServiceProfile.model_validate(read_manifest_document(path))
            registry.check_issuer(services)
            profiles.service = registry.bind(path, services.keys, services.active)
        if user is not None:
            path = Path(user)
            users = _UserProfile.model_validate(read_manifest_document(path))
            registry.check_issuer(users)
            profiles.identity = registry.bind(path, [k for k in users.keys if k.purpose == "id"], users.active.id)
            profiles.access = registry.bind(path, [k for k in users.keys if k.purpose == "access"], users.active.access)
        return profiles
    except (ImportError, UnsupportedAlgorithm, ValueError, TypeError, OSError) as exc:
        raise JwtKeyConfigurationError("Signature profile is unavailable") from exc
