"""A limit for the size of requests.

A request's body is read into memory before its sender is checked: an agent's key is in the body. Without a limit, anyone
who reaches the server could use up its memory.
"""

from __future__ import annotations

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from python.srv.services.file_backup.orders import MAX_PART_BYTES

# The largest requests are the parts of an agent's archive, with a line in front.
MAX_REQUEST_BODY_BYTES = MAX_PART_BYTES + 64 * 1024


class BodyLimitMiddleware:
    """Refuses a request whose body is longer than max_bytes: at once when it says so, else when it gets there."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        length = next((value for name, value in scope["headers"] if name == b"content-length"), b"")
        if length.isdigit() and int(length) > self.max_bytes:
            await self._refuse(scope, receive, send)
            return
        received = 0
        answered = False

        async def counted() -> Message:
            nonlocal received
            # To the application it looks as if the client had gone, which it knows how to stop for
            if received > self.max_bytes:
                return {"type": "http.disconnect"}
            message = await receive()
            received += len(message.get("body") or b"")
            if received > self.max_bytes:
                return {"type": "http.disconnect"}
            return message

        async def noted(message: Message) -> None:
            nonlocal answered
            if received > self.max_bytes:
                return  # the application's own answer to the interruption
            answered = True
            await send(message)

        try:
            await self.app(scope, counted, noted)
        except Exception:
            if received <= self.max_bytes:
                raise
        if received > self.max_bytes and not answered:
            await self._refuse(scope, receive, send)

    async def _refuse(self, scope: Scope, receive: Receive, send: Send) -> None:
        message = f"A request holds at most {self.max_bytes} bytes."
        response = JSONResponse(
            status_code=413,
            content={"error": {"code": "request_too_large", "message": message}},
            headers={"Connection": "close"},
        )
        await response(scope, receive, send)
