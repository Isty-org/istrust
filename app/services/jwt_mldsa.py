"""RFC 9964 ML-DSA-44 for the isolated, explicitly enabled JWT codec."""

from __future__ import annotations

import json
from typing import Any

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey, MLDSA44PublicKey,
)
from jwt.algorithms import Algorithm
from jwt.utils import base64url_decode, base64url_encode

ALGORITHM = "ML-DSA-44"


class MLDSA44(Algorithm):
    """Pure ML-DSA with the empty context. Accept only typed, locally bound keys."""

    def prepare_key(self, key: Any) -> MLDSA44PrivateKey | MLDSA44PublicKey:
        if not isinstance(key, (MLDSA44PrivateKey, MLDSA44PublicKey)):
            raise jwt.InvalidKeyError("Expected an ML-DSA-44 key")
        return key

    def sign(self, msg: bytes, key: MLDSA44PrivateKey) -> bytes:
        return key.sign(msg)

    def verify(self, msg: bytes, key: MLDSA44PublicKey, sig: bytes) -> bool:
        try:
            key.verify(sig, msg)
        except InvalidSignature:
            return False
        return True

    @staticmethod
    def to_jwk(key_obj: Any, as_dict: bool = False) -> Any:
        if not isinstance(key_obj, MLDSA44PublicKey):
            raise jwt.InvalidKeyError("Only a public ML-DSA-44 key can be published")
        public = base64url_encode(key_obj.public_bytes_raw()).decode("ascii")
        jwk = {"kty": "AKP", "alg": ALGORITHM, "pub": public, "use": "sig"}
        return jwk if as_dict else json.dumps(jwk)

    @staticmethod
    def from_jwk(jwk: Any) -> MLDSA44PublicKey:
        if isinstance(jwk, str):
            jwk = json.loads(jwk)
        if (not isinstance(jwk, dict) or jwk.get("kty") != "AKP" or jwk.get("alg") != ALGORITHM
                or jwk.get("use", "sig") != "sig" or not isinstance(jwk.get("pub"), str)
                or "priv" in jwk):
            raise jwt.InvalidKeyError("Expected a public ML-DSA-44 JWK")
        return MLDSA44PublicKey.from_public_bytes(base64url_decode(jwk["pub"]))


# PyJWT 2.x exposes registration on its JWS instance. Keep the extension local
# to this codec so unrelated issuers and the default OIDC codec never see it.
codec = jwt.PyJWT()
codec._jws.register_algorithm(ALGORITHM, MLDSA44())
