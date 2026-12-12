"""Keep authentication credentials out of response caches and server diagnostics."""

from __future__ import annotations

import logging
from pathlib import Path
from traceback import walk_tb

from fastapi import Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_PRIVATE = "istrust.private_response"
_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_ROOTS = (
    "/admin", "/ui", "/oauth", "/locale",
    "/api/v1/auth", "/api/v1/browser", "/api/v1/federation",
    "/api/v1/provisioning", "/api/v1/regional-registration",
)


def _exception_summary(exc: BaseException) -> str:
    """Report the failure site without exception text, source lines or local values."""
    summary = type(exc).__name__
    tb = exc.__traceback__
    if tb is not None:
        while tb.tb_next:
            tb = tb.tb_next
        code = tb.tb_frame.f_code
        summary += f" at {Path(code.co_filename).name}:{tb.tb_lineno} ({code.co_name})"
    if isinstance(exc, BaseExceptionGroup):
        summary += " [" + ", ".join(_exception_summary(item) for item in exc.exceptions) + "]"
    return summary


def _filter_server_error(record: logging.LogRecord) -> bool:
    # Starlette re-raises exceptions after sending a 500. Retain the original exception
    # for the ASGI caller, but never let Uvicorn format its text, notes or chained causes.
    if record.exc_info and record.exc_info[1] is not None and any(
        frame.f_code is ResponsePrivacyMiddleware._private_response.__code__
        for frame, _ in walk_tb(record.exc_info[2])
    ):
        record.msg = "Authentication request failed: %s"
        record.args = (_exception_summary(record.exc_info[1]),)
        record.exc_info = record.exc_text = None
    return True


class ResponsePrivacyMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        # Logger.addFilter de-duplicates the callable. No handlers or other apps change.
        logging.getLogger("uvicorn.error").addFilter(_filter_server_error)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope["path"].removeprefix(scope.get("root_path", ""))
        private = any(path == root or path.startswith(root + "/") for root in _ROOTS)
        scope[_PRIVATE] = private
        # Uvicorn reads the original scope at response.start for its access log.
        # Only the inner ASGI app needs the query (including state and one-time proofs).
        inner = dict(scope)
        scope["query_string"] = b""
        if private:
            await self._private_response(inner, receive, send)
        else:
            await self.app(inner, receive, send)

    async def _private_response(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_private(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).update(_HEADERS)
            await send(message)

        await self.app(scope, receive, send_private)


async def server_error(request: Request, exc: Exception) -> PlainTextResponse:
    # ServerErrorMiddleware is outside all application middleware.
    return PlainTextResponse("Internal Server Error", status_code=500,
                             headers=_HEADERS if request.scope.get(_PRIVATE) else None)


async def validation_error(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RequestValidationError):
        raise exc
    if not request.scope.get(_PRIVATE):
        return await request_validation_exception_handler(request, exc)
    details = []
    for error in exc.errors():
        kind = error["type"]
        # A missing field can carry the entire request in input. Extra dictionary
        # keys, nested locations and custom validator messages may also be sensitive.
        loc = error["loc"][:1 if kind in {"extra_forbidden", "invalid_key"} else 2]
        message = error["msg"] if kind in {
            "missing", "extra_forbidden", "string_type", "string_too_short",
            "string_too_long", "literal_error", "bool_parsing", "int_parsing", "json_invalid",
        } else "Invalid value"
        details.append({"type": kind, "loc": loc, "msg": message})
    return JSONResponse({"detail": details}, status_code=422)
