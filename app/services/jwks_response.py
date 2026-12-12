"""Validators and explicit cache lifetime for the public issuer verification keys."""

import hashlib
import json
from typing import Any

from fastapi import Request, Response

JWKS_MAX_AGE = 60


def public_key_response(request: Request, keyset: dict[str, Any]) -> Response:
    body = json.dumps(keyset, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    etag = '"' + hashlib.sha256(body).hexdigest() + '"'
    headers = {"ETag": etag, "Cache-Control": f"public, max-age={JWKS_MAX_AGE}, must-revalidate"}
    validators = {v.strip().removeprefix("W/") for v in request.headers.get("if-none-match", "").split(",")}
    if etag in validators or "*" in validators:
        return Response(status_code=304, headers=headers)
    return Response(body, media_type="application/json", headers=headers)
