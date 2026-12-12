"""Keep Starlette's cookie format, flags and mutation handling during signing-key rotation."""

from __future__ import annotations

import hashlib
from copy import copy
from typing import cast

from itsdangerous import BadSignature, TimestampSigner
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import Response
from starlette.types import Message, Receive, Scope, Send

from app.services.secret_versions import SecretConfigurationError, keys_for
from app.services.versioned_signatures import SignatureKey, reader, signature_key, writer


def _signer(key: SignatureKey) -> TimestampSigner:
    if key.kid is None:
        return TimestampSigner(key.material)
    return TimestampSigner(key.material, digest_method=hashlib.sha256)


class _RequestSigner:
    """A response may carry forward session state only while its original signer is allowed."""

    def __init__(self) -> None:
        self.source: SignatureKey | None = None
        self.target: SignatureKey | None = None

    def unsign(self, signed: bytes, max_age: int | None) -> bytes:
        key, body = reader(keys_for("cookie"), "session", signed.decode("utf-8"))
        data = _signer(key).unsign(body.encode("utf-8"), max_age=max_age)
        self.source = key
        return data

    def prepare_write(self) -> bool:
        keys = keys_for("cookie")
        if self.source is not None:
            try:
                if signature_key(keys, "session", self.source.kid) != self.source:
                    return False
            except BadSignature:
                return False
        self.target = writer(keys, "session")
        return True

    def sign(self, data: bytes) -> bytes:
        assert self.target is not None
        return self.target.prefix.encode("ascii") + _signer(self.target).sign(data)


class RotatingSessionMiddleware(SessionMiddleware):
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return
        signer = _RequestSigner()

        async def dispatch(scope: Scope, receive: Receive, send_cookie: Send) -> None:

            if "client_secret_once" in scope["session"]:
                del scope["session"]["client_secret_once"]

            async def prepare(message: Message) -> None:
                if message["type"] == "http.response.start":
                    session = scope["session"]
                    if session.modified and session and not signer.prepare_write():
                        session.clear()
                await send_cookie(message)

            await self.app(scope, receive, prepare)

        # Keep Starlette's serialization, Vary, Set-Cookie, expiry and clearing. Give
        # concurrent requests independent signers while sharing its immutable options.
        middleware = copy(self)
        middleware.app = dispatch
        middleware.signer = cast(TimestampSigner, signer)
        started = False

        async def track_start(message: Message) -> None:
            nonlocal started
            if message["type"] in {"http.response.start", "websocket.accept"}:
                started = True
            await send(message)

        try:
            await SessionMiddleware.__call__(middleware, scope, receive, track_start)
        except SecretConfigurationError:
            if started:
                raise
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1013})
            else:
                await Response(status_code=503, headers={"Cache-Control": "no-store"})(scope, receive, send)
