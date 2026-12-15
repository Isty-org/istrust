"""Signature policy for the client_credentials grant."""

from __future__ import annotations

from typing import Any

import jwt

from app.services.jwt_keys import JwtKeyStore
from app.services.signature_profiles import SignatureKeys, signature_profiles


def service_signatures(store: JwtKeyStore) -> SignatureKeys | None:
    if store.cfg.jwt_mldsa_profile_file is None:
        return None
    return signature_profiles(store).service


def sign_service(store: JwtKeyStore, client_id: str, claims: dict[str, Any]) -> str:
    profile = service_signatures(store)
    if profile is None:
        return store.sign(claims)
    return profile.sign(store, client_id, claims)


def verify_service(keys: SignatureKeys, kid: str, token: str, *, issuer: str,
                   audience: str | None) -> dict[str, Any]:
    if kid not in keys.verification:
        raise jwt.InvalidTokenError("Unknown signing key")
    claims = keys.verify(kid, token, issuer, audience)
    if (claims["typ"] != "access" or claims["sub"] != f"client:{claims['aud']}"
            or claims.get("roles") != ["service"]):
        raise jwt.InvalidTokenError("Wrong service signature context")
    return claims
