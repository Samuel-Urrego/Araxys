"""FastAPI dependencies for JWT authentication.

Provides ``require_jwt()`` — a dependency factory that extracts
the bearer token from the ``Authorization`` header, decodes it,
and enforces scope requirements.

Also provides ``create_jwks_router()`` — a factory that creates a
FastAPI router with a JWKS endpoint for public key discovery.

Usage::

    from araxys.jwt_auth.dependencies import require_jwt

    @app.get("/protected")
    async def protected(user: TokenPayload = Depends(require_jwt(Scope.READ))):
        return {"user_id": user.sub}

    # JWKS endpoint (optional):
    from araxys.jwt_auth.dependencies import create_jwks_router
    app.include_router(create_jwks_router(jwt_manager))
"""


from __future__ import annotations

import hmac
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, HTTPException, Request, Security, status
from fastapi.security import OAuth2PasswordBearer

from araxys.core.exceptions import TokenExpired, TokenInvalid, TokenRevoked
from araxys.core.ip import get_client_ip
from araxys.jwt_auth.tokens import compute_bind_hash

if TYPE_CHECKING:
    from collections.abc import Callable

    from araxys.core.types import Scope
    from araxys.jwt_auth.tokens import JWTManager, TokenPayload

_oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token", auto_error=False)

_GENERIC_INVALID = "Invalid or expired token"


async def resolve_jwt_user(
    jwt_manager: JWTManager,
    token: str,
    request: Request,
    *,
    scopes: list[Scope] | None = None,
    trusted_proxies: list[str] | None = None,
    trust_proxy_headers: bool | None = None,
) -> TokenPayload:
    """Shared JWT validation for dependencies and admin/DLQ guards.

    Enforces signature, type, expiry, revocation (JTI + family blacklist),
    token binding (fail-closed when enabled), and required scopes.
    Never leaks internal verification reasons or binding details.
    """
    try:
        payload = await jwt_manager.validate_token(token, expected_type="access")
    except TokenExpired:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_GENERIC_INVALID,
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
    except TokenRevoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_GENERIC_INVALID,
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
    except TokenInvalid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_GENERIC_INVALID,
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    # Fail-closed token binding: when binding is enabled, a token without
    # a bind claim is not acceptable.
    if jwt_manager._config.token_binding:
        if not payload.bind:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=_GENERIC_INVALID,
                headers={"WWW-Authenticate": "Bearer"},
            )
        proxies = (
            trusted_proxies
            if trusted_proxies is not None
            else getattr(jwt_manager, "trusted_proxies", None)
        )
        trust_headers = (
            trust_proxy_headers
            if trust_proxy_headers is not None
            else bool(getattr(jwt_manager, "trust_proxy_headers", False))
        )
        client_ip = get_client_ip(
            request,
            trusted_proxies=proxies,
            trust_proxy_headers=trust_headers,
        )
        user_agent = request.headers.get("user-agent", "")
        expected_bind = compute_bind_hash(client_ip, user_agent)
        if not hmac.compare_digest(payload.bind, expected_bind):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=_GENERIC_INVALID,
                headers={"WWW-Authenticate": "Bearer"},
            )

    if scopes:
        token_scopes = set(payload.scopes)
        required = {s.value for s in scopes}
        missing = required - token_scopes
        if missing:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient scopes. Missing: {', '.join(missing)}",
            )
    return payload


def require_jwt(
    *scopes: Scope,
    jwt_manager: JWTManager | None = None,
    trusted_proxies: list[str] | None = None,
    trust_proxy_headers: bool | None = None,
) -> Callable[..., TokenPayload]:
    """Create a FastAPI dependency that validates JWT access tokens.

    Parameters
    ----------
    *scopes:
        Required scopes for the endpoint.
    jwt_manager:
        The JWT manager instance. Typically set by AraxysShield.
    """

    async def _dependency(
        request: Request,
        token: str | None = Security(_oauth2_scheme),
    ) -> TokenPayload:
        if jwt_manager is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="JWT manager not configured",
            )
        if token is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return await resolve_jwt_user(
            jwt_manager,
            token,
            request,
            scopes=list(scopes) if scopes else None,
            trusted_proxies=trusted_proxies,
            trust_proxy_headers=trust_proxy_headers,
        )

    return _dependency  # type: ignore


def create_jwks_router(jwt_manager: JWTManager | None = None) -> APIRouter:
    """Create a FastAPI router with a JWKS endpoint for public key discovery.

    The endpoint is mounted at ``/.well-known/jwks.json``.

    Parameters
    ----------
    jwt_manager:
        The JWT manager instance. Must have ``jwks_enabled=True`` and a
        ``jwks_store`` configured. If ``None`` or JWKS is not enabled,
        the endpoint returns 404.

    Returns
    -------
    APIRouter
        A FastAPI router with the JWKS endpoint registered.
    """
    router = APIRouter()

    @router.get("/.well-known/jwks.json", include_in_schema=False)
    async def jwks_endpoint() -> dict[str, Any]:
        if jwt_manager is None or not jwt_manager._config.jwks_enabled:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="JWKS endpoint not enabled",
            )
        try:
            return await jwt_manager.get_jwks()
        except RuntimeError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    return router
