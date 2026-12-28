"""Brute force attempt tracking and lockout middleware.

Provides a pluggable ``BruteForceBackend`` protocol with InMemory and
Redis implementations, and a ``BruteForceMiddleware`` that intercepts
login requests to detect and block brute force attacks.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

from araxys.core.ip import get_client_ip
from araxys.core.types import SecurityEvent, SecurityEventType

if TYPE_CHECKING:
    from starlette.requests import Request

    from araxys.core.config import BruteForceConfig

# Module-level event bus reference — set by shield.py on init.
_event_bus: Any = None


# ── Protocol ──────────────────────────────────────────────────────────────


@runtime_checkable
class BruteForceBackend(Protocol):
    """Pluggable backend for brute force attempt tracking and lockout.

    Implementations must track attempts per identifier and support
    time-based lockout with expiration.
    """

    async def record_attempt(self, identifier: str) -> int:
        """Record a failed attempt and return the current count."""
        ...

    async def is_locked(self, identifier: str) -> bool:
        """Return ``True`` if the identifier is currently locked out."""
        ...

    async def set_lockout(self, identifier: str, duration_seconds: int) -> None:
        """Lock the identifier for *duration_seconds*."""
        ...

    async def reset(self, identifier: str) -> None:
        """Clear both attempt count and lockout for the identifier."""
        ...

    async def get_attempts(self, identifier: str) -> int:
        """Return the current attempt count for the identifier."""
        ...

    async def decrement_attempt(self, identifier: str) -> None:
        """Roll back a reserved attempt (non-401/e.g. validation response)."""
        ...


# ── InMemory Implementation ────────────────────────────────────────────────


class InMemoryBruteForceBackend:
    """In-memory brute force backend using dicts with TTL.

    Attempt counters are stored with a timestamp so stale counters
    expire even without a ``reset()`` call.  Lockout state is tracked
    via ``time.monotonic`` timestamps.  Expired lockouts are cleaned
    up lazily on ``is_locked`` calls.
    """

    def __init__(
        self, attempt_ttl_seconds: int = 3600, max_entries: int = 10_000
    ) -> None:
        # identifier -> (count, recorded_at_monotonic)
        self._attempts: dict[str, tuple[int, float]] = {}
        self._lockouts: dict[str, float] = {}
        self._attempt_ttl = attempt_ttl_seconds
        self._max_entries = max_entries

    def _evict_if_needed(self) -> None:
        """Bound in-memory maps: drop expired entries, then oldest."""
        now = time.monotonic()
        if len(self._attempts) > self._max_entries:
            expired = [
                k
                for k, (_c, ts) in self._attempts.items()
                if now - ts >= self._attempt_ttl
            ]
            for k in expired:
                self._attempts.pop(k, None)
            while len(self._attempts) > self._max_entries:
                self._attempts.pop(next(iter(self._attempts)), None)
        if len(self._lockouts) > self._max_entries:
            expired_locks = [
                k for k, exp in self._lockouts.items() if now >= exp
            ]
            for k in expired_locks:
                self._lockouts.pop(k, None)
            while len(self._lockouts) > self._max_entries:
                self._lockouts.pop(next(iter(self._lockouts)), None)

    async def record_attempt(self, identifier: str) -> int:
        now = time.monotonic()
        entry = self._attempts.get(identifier)
        if entry is not None:
            count, _ts = entry
            if now - _ts >= self._attempt_ttl:
                count = 0  # expired — start fresh
        else:
            count = 0
        count += 1
        self._attempts[identifier] = (count, now)
        self._evict_if_needed()
        return count

    async def decrement_attempt(self, identifier: str) -> None:
        entry = self._attempts.get(identifier)
        if entry is None:
            return
        count, ts = entry
        if count <= 1:
            self._attempts.pop(identifier, None)
        else:
            self._attempts[identifier] = (count - 1, ts)

    async def is_locked(self, identifier: str) -> bool:
        expiry = self._lockouts.get(identifier)
        if expiry is None:
            return False
        if time.monotonic() >= expiry:
            del self._lockouts[identifier]
            # Lockout expiry starts a fresh attempt window.
            self._attempts.pop(identifier, None)
            return False
        return True

    async def set_lockout(self, identifier: str, duration_seconds: int) -> None:
        self._lockouts[identifier] = time.monotonic() + duration_seconds

    async def reset(self, identifier: str) -> None:
        self._attempts.pop(identifier, None)
        self._lockouts.pop(identifier, None)

    async def get_attempts(self, identifier: str) -> int:
        entry = self._attempts.get(identifier)
        if entry is None:
            return 0
        count, ts = entry
        if time.monotonic() - ts >= self._attempt_ttl:
            del self._attempts[identifier]
            return 0
        return count


# ── Redis Implementation ────────────────────────────────────────────────────


class RedisBruteForceBackend:
    """Redis-backed brute force backend.

    Uses ``INCR`` + ``EXPIRE`` for attempt tracking and a separate
    lockout key for lockout state.

    Key patterns:
        ``araxys:brute_force:{identifier}`` — attempt counter
        ``araxys:brute_force:lockout:{identifier}`` — lockout flag
    """

    _ATTEMPT_KEY_PREFIX = "araxys:brute_force:"
    _LOCKOUT_KEY_PREFIX = "araxys:brute_force:lockout:"

    def __init__(self, redis: Any, attempt_ttl_seconds: int = 3600) -> None:
        self._redis = redis
        self._attempt_ttl = attempt_ttl_seconds

    async def record_attempt(self, identifier: str) -> int:
        key = f"{self._ATTEMPT_KEY_PREFIX}{identifier}"
        pipe = self._redis.pipeline()
        pipe.incr(key)
        pipe.expire(key, self._attempt_ttl, nx=True)
        results = await pipe.execute()
        return int(results[0])

    async def is_locked(self, identifier: str) -> bool:
        key = f"{self._LOCKOUT_KEY_PREFIX}{identifier}"
        exists = await self._redis.exists(key)
        return bool(exists)

    async def set_lockout(self, identifier: str, duration_seconds: int) -> None:
        key = f"{self._LOCKOUT_KEY_PREFIX}{identifier}"
        attempt_key = f"{self._ATTEMPT_KEY_PREFIX}{identifier}"
        await self._redis.setex(key, duration_seconds, "1")
        # Attempt counter expires with the lockout so the next window is fresh
        await self._redis.expire(attempt_key, duration_seconds)

    async def reset(self, identifier: str) -> None:
        attempt_key = f"{self._ATTEMPT_KEY_PREFIX}{identifier}"
        lockout_key = f"{self._LOCKOUT_KEY_PREFIX}{identifier}"
        await self._redis.delete(attempt_key, lockout_key)

    async def get_attempts(self, identifier: str) -> int:
        key = f"{self._ATTEMPT_KEY_PREFIX}{identifier}"
        val = await self._redis.get(key)
        return int(val) if val else 0

    async def decrement_attempt(self, identifier: str) -> None:
        key = f"{self._ATTEMPT_KEY_PREFIX}{identifier}"
        new_val = await self._redis.decr(key)
        if new_val <= 0:
            await self._redis.delete(key)


# ── Middleware ──────────────────────────────────────────────────────────────


class BruteForceMiddleware(BaseHTTPMiddleware):
    """Brute force protection middleware.

    Tracks failed login attempts per identifier (default: ``username``).
    After *max_attempts* consecutive failures the identifier is locked
    for *lockout_duration_seconds*. A successful login (2xx response)
    resets the counter.

    The middleware extracts the identifier from the request body (JSON
    or form data) using the configured *identifier_field*.

    Parameters
    ----------
    app:
        The ASGI application.
    config:
        Brute force protection configuration.
    backend:
        Backend for attempt and lockout storage.
    """

    def __init__(
        self,
        app: Any,
        config: BruteForceConfig,
        backend: BruteForceBackend,
        trusted_proxies: list[str] | None = None,
        trust_proxy_headers: bool = False,
    ) -> None:
        super().__init__(app)
        self._config = config
        self._backend = backend
        self._trusted_proxies = trusted_proxies or []
        self._trust_proxy_headers = trust_proxy_headers

    def _is_protected_path(self, path: str) -> bool:
        return any(
            fnmatch.fnmatch(path, pattern)
            for pattern in self._config.protected_paths
        )

    @staticmethod
    def _normalize_identifier(identifier: str) -> str:
        return identifier.strip().casefold()

    def _lockout_key(self, identifier: str, request: Request) -> str:
        if self._config.lockout_scope == "identifier":
            return identifier
        ip = get_client_ip(
            request,
            trusted_proxies=self._trusted_proxies,
            trust_proxy_headers=self._trust_proxy_headers,
        )
        return f"{identifier}|{ip}"

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        # Restrict brute-force tracking to configured auth endpoints so
        # arbitrary 401s cannot lock a victim username.
        if not self._is_protected_path(request.url.path):
            return await call_next(request)

        identifier = await self._extract_identifier(request)
        if identifier is None:
            return await call_next(request)

        identifier = self._normalize_identifier(identifier)
        key = self._lockout_key(identifier, request)

        # Check lockout before processing
        if await self._backend.is_locked(key):
            return JSONResponse(
                status_code=423,
                content={
                    "detail": "Account locked due to too many attempts",
                    "retry_after_seconds": self._config.lockout_duration_seconds,
                },
            )

        # Progressive delay — slow down brute force without hard lock
        if self._config.progressive_delay:
            attempts = await self._backend.get_attempts(key)
            if attempts > 0:
                delay = min(2 ** (attempts - 1), 30)  # 1s, 2s, 4s... cap 30s
                await asyncio.sleep(delay)

        # Atomic reservation BEFORE password verification: concurrent
        # requests cannot all pass the pre-threshold check.
        attempts = await self._backend.record_attempt(key)
        if attempts > self._config.max_attempts:
            await self._backend.set_lockout(
                key, self._config.lockout_duration_seconds
            )
            await self._emit_event(identifier)
            return JSONResponse(
                status_code=423,
                content={
                    "detail": "Account locked due to too many attempts",
                    "retry_after_seconds": self._config.lockout_duration_seconds,
                },
            )

        response = await call_next(request)

        # Post-response: manage lockout / reset / rollback
        if response.status_code == 401:
            if attempts >= self._config.max_attempts:
                await self._backend.set_lockout(
                    key, self._config.lockout_duration_seconds
                )
                await self._emit_event(identifier)
        elif response.status_code < 300:
            await self._backend.reset(key)
        elif hasattr(self._backend, "decrement_attempt"):
            await self._backend.decrement_attempt(key)

        return response

    async def _extract_identifier(self, request: Request) -> str | None:
        """Extract the identifier from the request body.

        Tries JSON first, then form data. Returns ``None`` if the
        identifier field is not present or the body cannot be parsed.
        """
        field = self._config.identifier_field
        # Bound body buffering (skip oversized bodies without reading all).
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > self._config.max_body_bytes:
                    return None
            except ValueError:
                pass
        body_bytes = await request.body()
        if len(body_bytes) > self._config.max_body_bytes:
            return None
        # Cache the body back on the request so downstream handlers
        # (or other middleware) can also read the body.  Without this,
        # Starlette's BaseHTTPMiddleware can consume the stream, making
        # request.body() / request.json() hang or return empty for
        # handlers further down the chain.
        request._body = body_bytes
        if not body_bytes:
            return None

        # Try JSON
        try:
            data = json.loads(body_bytes)
            if isinstance(data, dict) and field in data:
                return str(data[field])
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass

        # Try form data
        try:
            content_type = request.headers.get("content-type", "")
            if "application/x-www-form-urlencoded" in content_type:
                from urllib.parse import parse_qs

                parsed = parse_qs(body_bytes.decode("utf-8"))
                if field in parsed:
                    return parsed[field][0]
        except Exception:
            pass

        return None

    async def _emit_event(self, identifier: str) -> None:
        """Emit a BRUTE_FORCE_LOCKOUT security event."""
        if _event_bus is None:
            return
        event = SecurityEvent(
            event_type=SecurityEventType.BRUTE_FORCE_LOCKOUT,
            severity="warning",
            message=f"Brute force lockout: {identifier}",
            timestamp=datetime.now(UTC),
            metadata={
                "identifier": identifier,
                "max_attempts": self._config.max_attempts,
            },
        )
        await _event_bus.emit(event)
