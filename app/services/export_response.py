
"""Close a prepared export even when ASGI delivery is cancelled or fails."""
from collections.abc import Iterator

from starlette.responses import StreamingResponse
from starlette.types import Receive, Scope, Send

from app.services.account_export import PreparedExport

CHUNK_BYTES = 64 * 1024


class AccountExportResponse(StreamingResponse):
    def __init__(self, document: PreparedExport):
        self.document = document
        super().__init__(self._chunks(), media_type="application/json", headers={
            "Content-Disposition": f'attachment; filename="{document.filename}"',
            "Content-Length": str(document.size), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        })

    def _chunks(self) -> Iterator[bytes]:
        while chunk := self.document.content.read(CHUNK_BYTES):
            yield chunk

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.document.content.close()
