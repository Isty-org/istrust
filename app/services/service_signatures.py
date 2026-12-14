"""Optional service-only signature policy. All decisions come from the local issuer."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jwt
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.services.jwt_keys import (
    JwtKeyConfigurationError, JwtKeyStore, read_key_material, read_manifest_document,
)
from app.services.jwt_policy import KeyBinding


class ServiceKey(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kid: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    public_key_file: str
    private_key_file: str | None = None
    clients: list[str] = Field(min_length=1)


class ServiceProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: int = Field(ge=1, le=1)
    issuer: str
    region: str
    keys: list[ServiceKey] = Field(min_length=1, max_length=16)
    active: dict[str, str]


@dataclass(frozen=True)
class ServiceSignatures:
    signing: dict[str, KeyBinding] = field(repr=False)
    verification: dict[str, KeyBinding] = field(repr=False)
    allowed: dict[str, frozenset[str]]
    published: list[dict[str, str]]


def _load(store: JwtKeyStore, path: Path) -> ServiceSignatures:
    from app.services.jwt_mldsa import (
        ALGORITHM, MLDSA44, MLDSA44PrivateKey, MLDSA44PublicKey, codec,
    )

    cfg = store.cfg
    profile = ServiceProfile.model_validate(read_manifest_document(path))
    if profile.issuer != cfg.public_base_url or profile.region != cfg.account_region:
        raise JwtKeyConfigurationError("Service profile belongs to another issuer or region")
    ordinary = store.snapshot().public_keys
    allowed: dict[str, frozenset[str]] = {}
    signing: dict[str, KeyBinding] = {}
    verification: dict[str, KeyBinding] = {}
    published = []
    seen = set()
    for entry in profile.keys:
        kid = entry.kid
        if kid in verification or kid in ordinary:
            raise JwtKeyConfigurationError("Ambiguous issuer key identifier")
        clients = frozenset(entry.clients)
        if len(clients) != len(entry.clients) or any(not c.strip() or len(c) > 128 for c in clients):
            raise JwtKeyConfigurationError("Invalid service audience list")
        allowed[kid] = clients
        public = serialization.load_pem_public_key(read_key_material(path.parent, entry.public_key_file))
        if not isinstance(public, MLDSA44PublicKey) or public.public_bytes_raw() in seen:
            raise JwtKeyConfigurationError("Expected distinct ML-DSA-44 public keys")
        seen.add(public.public_bytes_raw())
        verification[kid] = KeyBinding(kid, public, ALGORITHM, codec)
        published.append({**MLDSA44.to_jwk(public, as_dict=True), "kid": kid})
        if entry.private_key_file is None:
            continue
        private = serialization.load_pem_private_key(
            read_key_material(path.parent, entry.private_key_file), password=None,
        )
        if (not isinstance(private, MLDSA44PrivateKey)
                or private.public_key().public_bytes_raw() != public.public_bytes_raw()):
            raise JwtKeyConfigurationError("Service keys do not match")
        for client in clients:
            if profile.active.get(client) == kid:
                signing[client] = KeyBinding(kid, private, ALGORITHM, codec)
    if signing.keys() != profile.active.keys():
        raise JwtKeyConfigurationError("Active service profile requires a bound key pair")
    return ServiceSignatures(signing, verification, allowed, published)


def service_signatures(store: JwtKeyStore) -> ServiceSignatures | None:
    path = store.cfg.jwt_mldsa_profile_file
    if path is None:
        return None
    try:
        return _load(store, Path(path))
    except (ImportError, UnsupportedAlgorithm, ValidationError, ValueError, TypeError, OSError) as exc:
        raise JwtKeyConfigurationError("Service signature profile is unavailable") from exc


def sign_service(store: JwtKeyStore, client_id: str, claims: dict[str, Any]) -> str:
    profile = service_signatures(store)
    if profile is None or client_id not in profile.signing:
        return store.sign(claims)
    try:
        return profile.signing[client_id].encode(claims)
    except (UnsupportedAlgorithm, jwt.PyJWTError, ValueError, TypeError) as exc:
        raise JwtKeyConfigurationError("Service signing is unavailable") from exc


def verify_service(store: JwtKeyStore, kid: str, token: str, *, issuer: str,
                   audience: str | None) -> dict[str, Any]:
    profile = service_signatures(store)
    if profile is None or kid not in profile.verification:
        raise jwt.InvalidTokenError("Unknown signing key")
    claims = profile.verification[kid].verify(token, issuer=issuer, audience=audience)
    aud = claims["aud"]
    if (not isinstance(aud, str) or aud not in profile.allowed[kid]
            or claims["typ"] != "access" or claims["sub"] != f"client:{aud}"
            or claims.get("roles") != ["service"]):
        raise jwt.InvalidTokenError("Wrong service signature context")
    return claims
