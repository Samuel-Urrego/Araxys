"""FastAPI dependencies for API key authentication.

Provides ``require_api_key()`` — a dependency factory that extracts
the key from the ``X-API-Key`` header and verifies it.

Usage::

    from araxys.api_keys.dependencies import require_api_key

    @app.get("/data")
    async def get_data(key: APIKeyRecord = Depends(require_api_key(Scope.READ))):
        return {"owner": key.owner}
"""



from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader

from araxys.core.exceptions import InvalidAPIKey
from araxys.core.ip import get_client_ip

if TYPE_CHECKING:
    from collections.abc import Callable

    from araxys.api_keys.manager import APIKeyManager
    from araxys.api_keys.models import APIKeyRecord
    from araxys.core.types import Scope

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def require_api_key(
    *scopes: Scope,
    manager: APIKeyManager | None = None,
    trusted_proxies: list[str] | None = None,
    trust_proxy_headers: bool | None = None,
) -> Callable[..., APIKeyRecord]:
    """Create a FastAPI dependency that validates API keys.

    Parameters
    ----------
    *scopes:
        Required scopes for the endpoint.
    manager:
        The API key manager instance. Typically set by AraxysShield.
    """

    async def _dependency(
        request: Request,
        raw_key: str | None = Security(_api_key_header),
    ) -> APIKeyRecord:
        if manager is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="API key manager not configured",
            )
        if raw_key is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing API key — provide it in the X-API-Key header",
            )
        proxies = (
            trusted_proxies
            if trusted_proxies is not None
            else getattr(manager, "trusted_proxies", None)
        )
        trust_headers = (
            trust_proxy_headers
            if trust_proxy_headers is not None
            else bool(getattr(manager, "trust_proxy_headers", False))
        )
        client_ip = get_client_ip(
            request,
            trusted_proxies=proxies,
            trust_proxy_headers=trust_headers,
        )
        try:
            return await manager.verify_key(
                raw_key,
                list(scopes) if scopes else None,
                client_ip=client_ip,
            )
        except InvalidAPIKey as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(exc),
            ) from exc

    return _dependency  # type: ignore
