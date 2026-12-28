"""CORSMiddleware — origin matching, preflight handling, header injection.

Fail-closed by default: no configured origins means all cross-origin
requests are denied.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

from araxys.core.exceptions import ConfigurationError

if TYPE_CHECKING:
    from starlette.requests import Request

    from araxys.core.config import CORSConfig


class CORSMiddleware(BaseHTTPMiddleware):
    """CORS policy enforcement middleware.

    Sits in the outermost shield position. Intercepts every request,
    checks the Origin header against the configured allowlist, and
    injects ``Access-Control-*`` headers into the response.

    Parameters
    ----------
    app:
        The ASGI application.
    cors_config:
        CORS policy configuration.
    """

    def __init__(self, app: Any, cors_config: CORSConfig) -> None:
        super().__init__(app)
        if "*" in cors_config.allow_origins and cors_config.allow_credentials:
            raise ConfigurationError(
                "CORS: allow_origins=['*'] cannot be combined with "
                "allow_credentials=True (browsers reject the invalid "
                "wildcard + credentials pair). List explicit origins instead."
            )
        self._config = cors_config

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        origin = request.headers.get("origin")

        # No Origin header → same-origin request, pass through
        if origin is None:
            return await call_next(request)

        # Reject null origins when configured (secure default).
        # Null origins come from file://, sandboxed iframes, data: URIs.
        if origin == "null" and self._config.deny_null_origin:
            return JSONResponse(
                status_code=400,
                content={"detail": "Origin 'null' is not allowed"},
            )

        # Match origin against allowlist
        matched_origin = self._match_origin(origin)
        if matched_origin is None:
            return JSONResponse(
                status_code=400,
                content={"detail": "Origin not allowed"},
            )

        # Preflight request
        if request.method == "OPTIONS":
            requested_method = request.headers.get(
                "access-control-request-method"
            )
            if requested_method and requested_method.upper() not in {
                m.upper() for m in self._config.allow_methods
            }:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "CORS method not allowed"},
                )
            requested_headers = request.headers.get(
                "access-control-request-headers", ""
            )
            allowed_headers = {
                h.lower() for h in self._config.allow_headers
            }
            if requested_headers and "*" not in allowed_headers:
                for requested in requested_headers.split(","):
                    if requested.strip().lower() not in allowed_headers:
                        return JSONResponse(
                            status_code=400,
                            content={"detail": "CORS header not allowed"},
                        )
            return self._build_preflight_response(matched_origin)

        # Normal request
        response = await call_next(request)
        self._inject_cors_headers(response, matched_origin)
        return response

    def _match_origin(self, origin: str) -> str | None:
        """Check if *origin* is allowed.

        Returns the origin value to echo back in the ACAO header,
        or ``None`` if the origin is not allowed.

        Supports exact matches, ``"*"`` wildcard, and scheme-qualified
        single-label subdomain wildcards like ``"https://*.example.com"``.
        Scheme-less globs and multi-label matches are rejected to avoid
        scheme downgrade / cross-domain over-matching.
        """
        allow_origins = self._config.allow_origins
        if not allow_origins:
            return None
        if "*" in allow_origins:
            return "*"
        if origin in allow_origins:
            return origin

        try:
            parsed = urlsplit(origin)
            origin_scheme = parsed.scheme.lower()
            origin_hostname = parsed.hostname
            origin_port = parsed.port
        except (ValueError, UnicodeError, TypeError):
            # Malformed Origin (bad/extra port, invalid host, percent-encoded
            # port, etc.) is simply untrusted — never let it raise a 500.
            return None
        if (
            origin_scheme not in ("http", "https")
            or not origin_hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            return None
        origin_host = origin_hostname.lower()

        for allowed in allow_origins:
            if "*" not in allowed or "://" not in allowed:
                continue
            try:
                pattern = urlsplit(allowed)
                pattern_scheme = pattern.scheme.lower()
                pattern_port = pattern.port
                pattern_hostname = pattern.hostname
            except (ValueError, UnicodeError, TypeError):
                continue
            if pattern_scheme != origin_scheme:
                continue
            if pattern_port != origin_port:
                continue
            pat_host = (pattern_hostname or "").lower()
            if not pat_host.startswith("*."):
                continue
            suffix = pat_host[1:]  # ".example.com"
            if origin_host.endswith(suffix):
                label = origin_host[: -len(suffix)]
                # Exactly one label: no dots, no empty label
                if label and "." not in label:
                    return origin
        return None

    def _build_preflight_response(self, matched_origin: str) -> Response:
        """Build a 200 response with preflight CORS headers."""
        headers: dict[str, str] = {
            "Access-Control-Allow-Origin": matched_origin,
            "Access-Control-Allow-Methods": ", ".join(self._config.allow_methods),
            "Access-Control-Allow-Headers": ", ".join(self._config.allow_headers),
            "Access-Control-Max-Age": str(self._config.max_age),
        }
        if self._config.allow_credentials:
            headers["Access-Control-Allow-Credentials"] = "true"
        return Response(status_code=200, headers=headers)

    def _inject_cors_headers(self, response: Response, matched_origin: str) -> None:
        """Inject CORS headers into an existing response."""
        response.headers["Access-Control-Allow-Origin"] = matched_origin
        response.headers["Vary"] = "Origin"
        if self._config.expose_headers:
            response.headers["Access-Control-Expose-Headers"] = ", ".join(
                self._config.expose_headers
            )
        if self._config.allow_credentials:
            response.headers["Access-Control-Allow-Credentials"] = "true"
