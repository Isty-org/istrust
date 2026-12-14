"""Issuer-owned JWT policy. A key binding fixes both the algorithm and the codec."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, cast

import jwt

ID_SIGNING_ALGORITHM = "RS256"
_STANDARD_CODEC = jwt.PyJWT()


@dataclass(frozen=True)
class KeyBinding:
    kid: str
    key: Any = field(repr=False)
    algorithm: str = ID_SIGNING_ALGORITHM
    codec: jwt.PyJWT = field(default=_STANDARD_CODEC, repr=False)

    def encode(self, claims: dict[str, Any]) -> str:
        return self.codec.encode(claims, self.key, algorithm=self.algorithm,
                                 headers={"kid": self.kid, "typ": "JWT"})

    def verify(self, token: str, *, issuer: str, audience: str | None) -> dict[str, Any]:
        options = {
            "require": ["iss", "aud", "sub", "iat", "nbf", "exp", "typ"],
            "verify_aud": audience is not None,
            "strict_aud": True,
        }
        decoded = self.codec.decode_complete(
            token, self.key, algorithms=[self.algorithm], issuer=issuer,
            audience=audience, options=cast(Any, options),
        )
        if decoded["header"] != {"kid": self.kid, "alg": self.algorithm, "typ": "JWT"}:
            raise jwt.InvalidTokenError("Unexpected token header")
        return cast(dict[str, Any], decoded["payload"])


def lookup_id(token: str) -> str:
    kid = jwt.get_unverified_header(token).get("kid")
    if not isinstance(kid, str) or not kid:
        raise jwt.InvalidTokenError("Unknown signing key")
    return kid
