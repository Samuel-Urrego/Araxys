"""FastAPI router factory for OAuth2 callback handling.

Uses an in-memory state store with TTL to securely associate PKCE
verifiers with authorization states.

Usage::

    from araxys.oauth import OAuth2Flow, google, create_oauth_router

    flow = OAuth2Flow(google(client_id="...", client_secret="..."), secret_key)
    app.include_router(create_oauth_router({"google": flow}))
"""

from __future__ import annotations

import hmac
import logging
import time
from collections import OrderedDict
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse

logger = logging.getLogger("araxys.oauth")

if TYPE_CHECKING:
    from araxys.oauth.flow import OAuth2Flow


# ── In-Memory State Store ─────────────────────────────────────────


class _StateStore:
    """Bounded in-memory store for OAuth2 state ↔ PKCE verifier + redirect_uri."""

    def __init__(self, ttl_seconds: int = 600, max_entries: int = 10_000) -> None:
        self._store: OrderedDict[str, tuple[str, str, float]] = OrderedDict()
        self._ttl = ttl_seconds
        self._max_entries = max_entries

    def _cleanup(self) -> None:
        now = time.time()
        # Fixed TTL + insertion order means expired entries are at the head;
        # this is O(1) amortized instead of scanning the whole dict.
        while self._store:
            state, (_v, _r, expires) = next(iter(self._store.items()))
            if expires > now:
                break
            self._store.popitem(last=False)

    def put(self, state: str, verifier: str, redirect_uri: str = "") -> None:
        self._cleanup()
        while len(self._store) >= self._max_entries:
            self._store.popitem(last=False)
        self._store[state] = (verifier, redirect_uri, time.time() + self._ttl)

    def pop(self, state: str) -> tuple[str | None, str]:
        self._cleanup()
        entry = self._store.pop(state, None)
        if entry is None:
            return None, ""
        verifier, redirect_uri, expires = entry
        if time.time() > expires:
            return None, ""
        return verifier, redirect_uri


_STATE_COOKIE_MAX_AGE = 600


def _state_cookie_name(provider: str) -> str:
    return f"oauth_state_{provider}"


def _clear_state_cookie(response: Response, provider: str) -> None:
    response.delete_cookie(
        _state_cookie_name(provider),
        path="/",
        httponly=True,
        samesite="lax",
    )


# ── Router Factory ────────────────────────────────────────────────


def create_oauth_router(
    flows: dict[str, OAuth2Flow],
    *,
    prefix: str = "/oauth",
    on_login: Any = None,
) -> APIRouter:
    """Create a FastAPI router with OAuth2 login/callback routes.

    Parameters
    ----------
    flows:
        Mapping of provider name → ``OAuth2Flow`` instance.
    prefix:
        URL prefix for the router (default ``/oauth``).
    on_login:
        Optional async callback ``(provider, tokens, userinfo) -> Response``
        called after successful authentication.
    """
    router = APIRouter(prefix=prefix)
    state_store = _StateStore()

    @router.get("/login/{provider}")
    async def login(
        provider: str,
        request: Request,
    ) -> RedirectResponse:
        """Redirect the user to the OAuth2 provider."""
        flow = flows.get(provider)
        if flow is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Unknown provider: {provider}",
            )

        base = str(request.base_url).rstrip("/")
        redirect_uri = f"{base}{prefix}/callback/{provider}"

        url, state, verifier = flow.authorization_url(redirect_uri)
        state_store.put(state, verifier, redirect_uri)

        redirect = RedirectResponse(url=url, status_code=302)
        # Bind the state to this browser: callback must present the same
        # short-lived HttpOnly cookie (prevents login CSRF).
        redirect.set_cookie(
            key=_state_cookie_name(provider),
            value=state,
            max_age=_STATE_COOKIE_MAX_AGE,
            path="/",
            httponly=True,
            samesite="lax",
            secure=request.url.scheme == "https",
        )
        return redirect

    @router.get("/callback/{provider}")
    async def callback(
        provider: str,
        request: Request,
        response: Response,
        code: str = Query(...),
        state: str = Query(...),
    ) -> Any:
        """Handle the OAuth2 callback."""
        flow = flows.get(provider)
        if flow is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Unknown provider: {provider}",
            )

        cookie_name = _state_cookie_name(provider)
        cookie_state = request.cookies.get(cookie_name)
        if (
            not cookie_state
            or not hmac.compare_digest(cookie_state, state)
        ):
            _clear_state_cookie(response, provider)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired OAuth state",
            )

        verifier, stored_redirect = state_store.pop(state)
        _clear_state_cookie(response, provider)
        if verifier is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired OAuth state",
            )

        # Construct absolute callback URL from request base URL
        redirect_uri = stored_redirect or (
            str(request.base_url).rstrip("/") + f"{prefix}/callback/{provider}"
        )

        try:
            tokens = await flow.exchange_code(code, redirect_uri, verifier)
        except Exception:
            logger.exception("OAuth token exchange failed for %s", provider)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="OAuth authentication failed",
            ) from None

        try:
            user = await flow.userinfo(tokens.access_token)
        except Exception:
            logger.exception("OAuth userinfo fetch failed for %s", provider)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="OAuth authentication failed",
            ) from None

        if on_login:
            return await on_login(provider, tokens, user)

        return {"provider": provider, "user": user}

    return router
