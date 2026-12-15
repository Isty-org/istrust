"""Apply issuer-owned user token assignments independently for ID and access."""

from __future__ import annotations

from typing import Any

import jwt

from app.services.jwt_keys import JwtKeyStore
from app.services.jwt_policy import ID_SIGNING_ALGORITHM
from app.services.signature_profiles import SignatureKeys, signature_profiles


def sign_user(store: JwtKeyStore, claims: dict[str, Any]) -> str:
    if store.cfg.jwt_user_mldsa_profile_file is None:
        return store.sign(claims)
    profiles = signature_profiles(store)
    if claims["typ"] == "id":
        keys = profiles.identity
    elif claims["typ"] == "access" and claims.get("roles") == ["user"]:
        keys = profiles.access
    else:
        raise ValueError("Expected a user token")
    return keys.sign(store, claims["aud"], claims)


def verify_user(keys: SignatureKeys, purpose: str, kid: str, token: str, *, issuer: str,
                audience: str | None) -> dict[str, Any]:
    claims = keys.verify(kid, token, issuer, audience)
    if (claims["typ"] != purpose or not isinstance(claims["sub"], str)
            or claims["sub"].startswith("client:")
            or (purpose == "access" and claims.get("roles") != ["user"])
            or (purpose == "id" and "roles" in claims)):
        raise jwt.InvalidTokenError("Wrong user signature context")
    return claims


def id_algorithms(store: JwtKeyStore) -> list[str]:
    algorithms = [ID_SIGNING_ALGORITHM]
    if store.cfg.jwt_user_mldsa_profile_file is not None:
        identity = signature_profiles(store).identity
        if identity.signing:
            from app.services.jwt_mldsa import ALGORITHM
            algorithms.append(ALGORITHM)
    return algorithms


def identity_jwks(store: JwtKeyStore) -> dict[str, Any]:
    jwks = store.jwks()
    if store.cfg.jwt_user_mldsa_profile_file is not None:
        jwks["keys"].extend(signature_profiles(store).identity.published)
    return jwks
