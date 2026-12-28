"""ASGI middleware for automatic request payload sanitization.

Intercepts requests, scans headers and query parameters for injection
patterns (NoSQL, command injection, path traversal), and sanitizes
request bodies (JSON, form-urlencoded, and multipart form-data) for
SQL injection and XSS.
"""


from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlencode

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

from araxys.core.body import (
    json_depth_exceeds,
    read_body_with_limit,
    set_content_length,
)
from araxys.core.exceptions import SanitizationError
from araxys.core.ip import get_client_ip
from araxys.core.types import SecurityEvent, SecurityEventType
from araxys.sanitize.filters import sanitize_payload
from araxys.sanitize.scanner import scan_headers, scan_query_params, scan_value

if TYPE_CHECKING:
    from starlette.requests import Request

    from araxys.core.config import SanitizeConfig

# Module-level event bus reference — set by shield.py on init.
_event_bus: Any = None


class SanitizeMiddleware(BaseHTTPMiddleware):
    """Middleware that sanitizes HTTP requests.

    Scanning phases (all methods):
    1. Header scanning — when ``scan_headers`` is enabled
    2. Query param scanning — when ``scan_query_params`` is enabled

    Body sanitization (POST/PUT/PATCH only with JSON):
    3. JSON body sanitization — SQLi blocking and XSS stripping

    Parameters
    ----------
    app:
        The ASGI application.
    config:
        Sanitization configuration.
    """

    METHODS_WITH_BODY = {"POST", "PUT", "PATCH", "DELETE"}

    def __init__(
        self,
        app: Any,
        config: SanitizeConfig,
        trusted_proxies: list[str] | None = None,
        trust_proxy_headers: bool = False,
    ) -> None:
        super().__init__(app)
        self._config = config
        self._trusted_proxies = trusted_proxies or []
        self._trust_proxy_headers = trust_proxy_headers

    @staticmethod
    def _scan_body_leaves(
        data: Any, config: SanitizeConfig
    ) -> str | None:
        """Recursively walk *data* keys and leaf strings with *scan_value*.

        Returns the first threat description found, or ``None``.
        """
        if isinstance(data, str):
            return scan_value(data, config)

        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(key, str):
                    threat = scan_value(key, config)
                    if threat is not None:
                        return threat
                threat = SanitizeMiddleware._scan_body_leaves(value, config)
                if threat is not None:
                    return threat

        if isinstance(data, list):
            for item in data:
                threat = SanitizeMiddleware._scan_body_leaves(item, config)
                if threat is not None:
                    return threat

        # int, float, bool, None — skip
        return None

    def _block_response(self, threat_type: str) -> JSONResponse:
        """Create a 400 rejection response."""
        return JSONResponse(
            status_code=400,
            content={
                "detail": "Request blocked — malicious content",
                "threat_type": threat_type,
            },
        )

    async def _emit_and_block(
        self, request: Request, threat_type: str
    ) -> JSONResponse:
        """Emit a SANITIZE_BLOCKED event, then return a block response."""
        if _event_bus is not None:
            ip = get_client_ip(
                request,
                trusted_proxies=self._trusted_proxies,
                trust_proxy_headers=self._trust_proxy_headers,
            )
            await _event_bus.emit(
                SecurityEvent(
                    event_type=SecurityEventType.SANITIZE_BLOCKED,
                    severity="warning",
                    message=f"Sanitization blocked: {threat_type}",
                    timestamp=datetime.now(UTC),
                    source_ip=ip,
                    metadata={
                        "path": request.url.path,
                        "method": request.method,
                        "threat_type": threat_type,
                    },
                )
            )
        return self._block_response(threat_type)

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        # Skip all scanning for excluded paths
        if request.url.path in self._config.exclude_paths:
            return await call_next(request)

        # Phase 1 — Header scanning (all methods)
        if self._config.scan_headers:
            threat = scan_headers(request, self._config)
            if threat is not None:
                return await self._emit_and_block(request, threat)

        # Phase 2 — Query param scanning (all methods)
        if self._config.scan_query_params:
            threat = scan_query_params(request, self._config)
            if threat is not None:
                return await self._emit_and_block(request, threat)

        # Skip methods without body for body sanitization
        if request.method not in self.METHODS_WITH_BODY:
            return await call_next(request)

        # Body size limit — check Content-Length before reading body
        content_length_header = request.headers.get("content-length")
        if content_length_header is not None:
            try:
                if int(content_length_header) > self._config.max_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Request body too large"},
                    )
            except (ValueError, TypeError):
                pass  # Malformed Content-Length header — let body reading handle

        # Only process known content types
        content_type = request.headers.get("content-type", "")
        content_type = content_type.split(";")[0].strip().lower()
        is_json = content_type == "application/json"
        is_form = content_type == "application/x-www-form-urlencoded"
        is_multipart = content_type == "multipart/form-data"

        if not (is_json or is_form or is_multipart):
            return await call_next(request)

        # Read body with a hard streaming cap (covers chunked bodies and
        # multipart, not just Content-Length).
        body = await read_body_with_limit(request, self._config.max_body_bytes)
        if body is None:
            return JSONResponse(
                status_code=413,
                content={"detail": "Request body too large"},
            )
        if not body:
            return await call_next(request)

        if is_json:
            return await self._process_json_body(request, body, call_next)
        elif is_form:
            return await self._process_form_body(request, body, call_next)
        else:
            return await self._process_multipart_body(
                request, body, call_next
            )

    async def _process_json_body(
        self, request: Request, body: bytes, call_next: RequestResponseEndpoint
    ) -> Response:
        """Sanitize an ``application/json`` body."""
        if json_depth_exceeds(body, self._config.max_json_depth):
            return JSONResponse(
                status_code=400,
                content={
                    "detail": "Request blocked — malicious content",
                    "threat_type": "Excessive nesting depth",
                },
            )
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
            return JSONResponse(
                status_code=400,
                content={"detail": "Malformed or excessively nested JSON body"},
            )

        try:
            sanitized = sanitize_payload(
                data,
                block_sqli=self._config.block_sqli,
                strip_xss_content=self._config.strip_xss,
                max_depth=self._config.max_depth,
            )
        except SanitizationError as exc:
            return JSONResponse(
                status_code=400,
                content={
                    "detail": "Request blocked — malicious content",
                    "threat_type": exc.threat_type,
                },
            )

        # Scan leaf strings
        if self._scanning_enabled:
            threat = self._scan_body_leaves(sanitized, self._config)
            if threat is not None:
                return await self._emit_and_block(request, threat)

        sanitized_bytes = json.dumps(sanitized).encode()
        request.state._araxys_sanitized_body = sanitized_bytes
        request._body = sanitized_bytes
        set_content_length(request, len(sanitized_bytes))
        return await call_next(request)

    async def _process_form_body(
        self, request: Request, body: bytes, call_next: RequestResponseEndpoint
    ) -> Response:
        """Sanitize an ``application/x-www-form-urlencoded`` body."""
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return JSONResponse(
                status_code=400,
                content={"detail": "Malformed form body"},
            )

        parsed = parse_qs(text, keep_blank_values=True)

        if self._scanning_enabled:
            for key, values in parsed.items():
                threat = scan_value(key, self._config)
                if threat:
                    return await self._emit_and_block(request, threat)
                for value in values:
                    threat = scan_value(value, self._config)
                    if threat:
                        return await self._emit_and_block(request, threat)

        # XSS strip and SQLi-aware sanitize on form values
        if self._config.strip_xss or self._config.block_sqli:
            sanitized: dict[str, list[str]] = {}
            for key, values in parsed.items():
                sanitized_values: list[str] = []
                for value in values:
                    try:
                        s = sanitize_payload(
                            value,
                            block_sqli=self._config.block_sqli,
                            strip_xss_content=self._config.strip_xss,
                            max_depth=1,
                        )
                        sanitized_values.append(s if isinstance(s, str) else str(s))
                    except SanitizationError as exc:
                        return JSONResponse(
                            status_code=400,
                            content={
                        "detail": (
                            "Request blocked — malicious content detected"
                        ),
                                "threat_type": exc.threat_type,
                            },
                        )
                sanitized[key] = sanitized_values
        else:
            sanitized = parsed

        sanitized_bytes = urlencode(sanitized, doseq=True).encode("utf-8")
        request.state._araxys_sanitized_body = sanitized_bytes
        request._body = sanitized_bytes
        set_content_length(request, len(sanitized_bytes))
        return await call_next(request)

    async def _process_multipart_body(
        self,
        request: Request,
        body: bytes,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        """Sanitize text fields in a ``multipart/form-data`` body.

        File uploads are passed through untouched — only text form
        fields are scanned.  The sanitized text fields are re-encoded into
        a rewritten multipart body so downstream handlers actually receive
        the stripped values.
        """
        # Body was already cached by read_body_with_limit; form() parses it.
        request._body = body
        try:
            form = await request.form()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"detail": "Malformed multipart body"},
            )

        if not (
            self._scanning_enabled
            or self._config.strip_xss
            or self._config.block_sqli
        ):
            return await call_next(request)

        from starlette.datastructures import UploadFile

        sanitized_items: list[tuple[str, Any]] = []
        for field_name, field_value in form.multi_items():
            if isinstance(field_value, UploadFile):
                sanitized_items.append((field_name, field_value))
                continue
            # It's a text form field
            str_value = str(field_value)
            if self._scanning_enabled:
                threat = scan_value(field_name, self._config)
                if threat:
                    return await self._emit_and_block(request, threat)
                threat = scan_value(str_value, self._config)
                if threat:
                    return await self._emit_and_block(request, threat)
            try:
                s = sanitize_payload(
                    str_value,
                    block_sqli=self._config.block_sqli,
                    strip_xss_content=self._config.strip_xss,
                    max_depth=1,
                )
                sanitized_items.append(
                    (field_name, s if isinstance(s, str) else str(s))
                )
            except SanitizationError as exc:
                return JSONResponse(
                    status_code=400,
                    content={
                        "detail": "Request blocked — malicious content",
                        "threat_type": exc.threat_type,
                    },
                )

        boundary = self._extract_boundary(
            request.headers.get("content-type", "")
        )
        if boundary is None:
            return await call_next(request)
        rewritten = await self._encode_multipart(boundary, sanitized_items)
        request._body = rewritten
        request.state._araxys_sanitized_form = dict(sanitized_items)
        set_content_length(request, len(rewritten))
        return await call_next(request)

    @staticmethod
    def _extract_boundary(content_type: str) -> str | None:
        for part in content_type.split(";")[1:]:
            part = part.strip()
            if part.lower().startswith("boundary="):
                value = part.split("=", 1)[1].strip()
                return value.strip('"')
        return None

    @staticmethod
    async def _encode_multipart(
        boundary: str, items: list[tuple[str, Any]]
    ) -> bytes:
        from starlette.datastructures import UploadFile

        out: list[bytes] = []
        for name, value in items:
            out.append(f"--{boundary}\r\n".encode())
            safe_name = name.replace('"', "%22")
            if isinstance(value, UploadFile):
                filename = (value.filename or "").replace('"', "%22")
                content_type = value.content_type or "application/octet-stream"
                out.append(
                    (
                        f'Content-Disposition: form-data; name="{safe_name}"; '
                        f'filename="{filename}"\r\n'
                        f"Content-Type: {content_type}\r\n\r\n"
                    ).encode()
                )
                data = await value.read()
                await value.seek(0)
                out.append(data)
                out.append(b"\r\n")
            else:
                out.append(
                    (
                        f'Content-Disposition: form-data; '
                        f'name="{safe_name}"\r\n\r\n'
                    ).encode()
                )
                out.append(str(value).encode("utf-8"))
                out.append(b"\r\n")
        out.append(f"--{boundary}--\r\n".encode())
        return b"".join(out)

    @property
    def _scanning_enabled(self) -> bool:
        """True when any leaf-scanning detector is enabled."""
        return any((
            self._config.check_nosql_injection,
            self._config.check_command_injection,
            self._config.check_path_traversal,
        ))
