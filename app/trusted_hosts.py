"""Reject an unrecognized HTTP Host before any session or redirect handling."""

from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.operator_trust import authority_host, loopback


class TrustedHosts:
    def __init__(self, app: ASGIApp, *, hosts: frozenset[str], development: bool = False):
        self.app, self.hosts, self.development = app, hosts, development

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return
        host = ""
        try:
            values = [val.decode("ascii") for key, val in scope["headers"] if key.lower() == b"host"]
            if len(values) == 1:
                host, _ = authority_host(values[0])
        except (ValueError, UnicodeError):
            pass
        local_health = (host and loopback(host) and scope.get("path") in {"/health", "/ready"}
                        and scope.get("client") and loopback(scope["client"][0]))
        if host in self.hosts or local_health or self.development and (loopback(host) or host == "testserver"):
            await self.app(scope, receive, send)
        elif scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
        else:
            await PlainTextResponse("Unrecognized host", status_code=400, headers={"Cache-Control": "no-store"})(
                scope, receive, send)
