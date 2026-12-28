"""Bounded request-body helpers shared by security middlewares."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from starlette.requests import Request


async def read_body_with_limit(request: Request, max_bytes: int) -> bytes | None:
    """Read the request body up to *max_bytes* without unbounded buffering.

    Returns ``None`` when the declared or streamed body exceeds the limit.
    The read body is cached on the request so downstream middlewares and
    handlers receive it (Starlette's BaseHTTPMiddleware contract).
    """
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                return None
        except ValueError:
            pass

    cached = getattr(request, "_body", None)
    if cached is not None:
        return cached if len(cached) <= max_bytes else None

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    body = b"".join(chunks)
    request._body = body
    return body


def set_content_length(request: Request, length: int) -> None:
    """Update Content-Length in the raw ASGI scope after rewriting a body."""
    headers = [
        (k, v)
        for k, v in request.scope.get("headers", [])
        if k.lower() != b"content-length"
    ]
    headers.append((b"content-length", str(length).encode("ascii")))
    request.scope["headers"] = headers
    request.__dict__.pop("_headers", None)
