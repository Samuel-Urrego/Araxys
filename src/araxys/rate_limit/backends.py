"""Rate limit backend protocol and implementations.

Backends track request counts per key and manage temporary bans.
The ``InMemoryBackend`` is the default; ``RedisBackend`` is available
when the ``redis`` extra is installed.
"""


from __future__ import annotations

import time
from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from redis.asyncio import Redis

    from araxys.db_security.pool import ConnectionPool


@runtime_checkable
class RateLimitBackend(Protocol):
    """Interface for rate-limit storage backends."""

    async def increment(self, key: str, window_seconds: int) -> int:
        """Increment the counter for *key* and return the current count.

        The counter must auto-expire after *window_seconds*.
        """
        ...

    async def get_count(self, key: str) -> int:
        """Return the current count for *key*, or 0 if not present."""
        ...

    async def ban(self, ip: str, duration_seconds: int) -> None:
        """Temporarily ban *ip* for *duration_seconds*."""
        ...

    async def is_banned(self, ip: str) -> bool:
        """Return ``True`` if *ip* is currently banned."""
        ...

    async def get_ban_expiry(self, ip: str) -> int:
        """Return the remaining seconds of the ban, or 0."""
        ...

    async def get_violation_count(self, ip: str) -> int:
        """Return the number of rate-limit violations for *ip*."""
        ...

    async def increment_violations(self, ip: str) -> int:
        """Increment and return the violation count for *ip*."""
        ...


class InMemoryBackend:
    """In-memory rate-limit backend for development and testing.

    NOT suitable for production multi-process deployments — counters are
    per-process and not shared across workers.
    """

    def __init__(self, max_entries: int = 10_000) -> None:
        # key -> (count, window_start)
        self._counters: dict[str, tuple[int, float]] = {}
        # key -> previous window's final count (for sliding window)
        self._prev_counts: dict[str, int] = {}
        self._window_sizes: dict[str, int] = {}
        # ip -> ban_expires_at (unix timestamp)
        self._bans: dict[str, float] = {}
        # ip -> (violation_count, last_violation_timestamp)
        self._violations: dict[str, tuple[int, float]] = {}
        self._max_entries = max_entries

    def _evict_if_needed(self) -> None:
        """Bound all in-memory maps to prevent key-flood memory exhaustion."""
        now = time.monotonic()
        if len(self._counters) > self._max_entries:
            expired = [
                k
                for k, (_c, start) in self._counters.items()
                if now - start >= self._window_sizes.get(k, 60)
            ]
            for k in expired:
                self._counters.pop(k, None)
                self._prev_counts.pop(k, None)
                self._window_sizes.pop(k, None)
            while len(self._counters) > self._max_entries:
                oldest = next(iter(self._counters))
                self._counters.pop(oldest, None)
                self._prev_counts.pop(oldest, None)
                self._window_sizes.pop(oldest, None)
        if len(self._prev_counts) > self._max_entries:
            while len(self._prev_counts) > self._max_entries:
                self._prev_counts.pop(next(iter(self._prev_counts)), None)
        if len(self._bans) > self._max_entries:
            expired_bans = [
                k for k, exp in self._bans.items() if now >= exp
            ]
            for k in expired_bans:
                self._bans.pop(k, None)
            while len(self._bans) > self._max_entries:
                self._bans.pop(next(iter(self._bans)), None)
        if len(self._violations) > self._max_entries:
            while len(self._violations) > self._max_entries:
                self._violations.pop(next(iter(self._violations)), None)

    async def increment(self, key: str, window_seconds: int) -> int:
        now = time.monotonic()
        self._window_sizes[key] = window_seconds

        if key in self._counters:
            count, window_start = self._counters[key]
            if now - window_start >= window_seconds:
                # Window expired — save previous count and reset
                self._prev_counts[key] = count
                self._counters[key] = (1, now)
                self._evict_if_needed()
                return 1
            new_count = count + 1
            self._counters[key] = (new_count, window_start)
            self._evict_if_needed()
            return new_count
        else:
            self._counters[key] = (1, now)
            self._evict_if_needed()
            return 1

    async def get_count(self, key: str) -> int:
        if key not in self._counters:
            return 0
        count, window_start = self._counters[key]
        window = self._window_sizes.get(key, 60)
        if time.monotonic() - window_start >= window:
            self._prev_counts[key] = count
            del self._counters[key]
            return 0
        return count

    async def get_sliding_count(self, key: str) -> float:
        """Return the sliding-window count: current + previous*(1 - elapsed/window).

        This prevents the 2x burst that fixed windows allow at boundaries.
        """
        if key not in self._counters:
            return 0.0
        count, window_start = self._counters[key]
        window = self._window_sizes.get(key, 60)
        elapsed = time.monotonic() - window_start
        if elapsed >= window:
            self._prev_counts[key] = count
            del self._counters[key]
            return 0.0

        prev = self._prev_counts.get(key, 0)
        weight = 1.0 - (elapsed / window)
        return count + prev * weight

    async def ban(self, ip: str, duration_seconds: int) -> None:
        self._bans[ip] = time.monotonic() + duration_seconds
        self._evict_if_needed()

    async def is_banned(self, ip: str) -> bool:
        if ip not in self._bans:
            return False
        if time.monotonic() >= self._bans[ip]:
            del self._bans[ip]
            return False
        return True

    async def get_ban_expiry(self, ip: str) -> int:
        if ip not in self._bans:
            return 0
        remaining = self._bans[ip] - time.monotonic()
        if remaining <= 0:
            del self._bans[ip]
            return 0
        return int(remaining)

    async def get_violation_count(self, ip: str) -> int:
        entry = self._violations.get(ip)
        if entry is None:
            return 0
        return entry[0]

    async def increment_violations(self, ip: str) -> int:
        now = time.monotonic()
        entry = self._violations.get(ip)
        if entry is not None:
            count, _ts = entry
        else:
            count = 0
        self._violations[ip] = (count + 1, now)
        self._evict_if_needed()
        return count + 1

    def _cleanup_violations(self, ttl_seconds: int) -> None:
        now = time.monotonic()
        expired = [
            ip
            for ip, (_count, ts) in self._violations.items()
            if now - ts >= ttl_seconds
        ]
        for ip in expired:
            del self._violations[ip]


class RedisBackend:
    """Redis-backed rate-limit backend for production deployments.

    Requires the ``redis`` extra: ``pip install araxys[redis]``.
    """

    def __init__(
        self,
        redis_url: str | None = None,
        *,
        pool: ConnectionPool | None = None,
    ) -> None:
        self._pool = pool
        self._redis: Redis | None = None
        if pool is None and redis_url:
            try:
                from redis.asyncio import from_url
            except ImportError as exc:
                raise ImportError(
                    "RedisBackend requires the 'redis' package. "
                    "Install it with: pip install araxys[redis]"
                ) from exc
            self._redis = from_url(redis_url, decode_responses=True)

    def _rate_key(self, key: str) -> str:
        return f"araxys:rate:{key}"

    def _ban_key(self, ip: str) -> str:
        return f"araxys:ban:{ip}"

    def _violation_key(self, ip: str) -> str:
        return f"araxys:violations:{ip}"

    async def increment(self, key: str, window_seconds: int) -> int:
        rkey = self._rate_key(key)
        if self._pool:
            conn = await self._pool.acquire()
            try:
                pipe = conn.pipeline()
                pipe.incr(rkey)
                pipe.expire(rkey, window_seconds, nx=True)
                results = await pipe.execute()
                return int(results[0])
            finally:
                await self._pool.release(conn)
        assert self._redis is not None
        pipe = self._redis.pipeline()
        pipe.incr(rkey)
        pipe.expire(rkey, window_seconds, nx=True)
        results = await pipe.execute()
        return int(results[0])

    async def get_count(self, key: str) -> int:
        rkey = self._rate_key(key)
        if self._pool:
            conn = await self._pool.acquire()
            try:
                val = await conn.get(rkey)
                return int(val) if val else 0
            finally:
                await self._pool.release(conn)
        assert self._redis is not None
        val = await self._redis.get(rkey)
        return int(val) if val else 0

    async def ban(self, ip: str, duration_seconds: int) -> None:
        bkey = self._ban_key(ip)
        if self._pool:
            conn = await self._pool.acquire()
            try:
                await conn.setex(bkey, duration_seconds, "1")
                return
            finally:
                await self._pool.release(conn)
        assert self._redis is not None
        await self._redis.setex(bkey, duration_seconds, "1")

    async def is_banned(self, ip: str) -> bool:
        bkey = self._ban_key(ip)
        if self._pool:
            conn = await self._pool.acquire()
            try:
                result = await conn.exists(bkey)
                return bool(result)
            finally:
                await self._pool.release(conn)
        assert self._redis is not None
        result = await self._redis.exists(bkey)
        return bool(result)

    async def get_ban_expiry(self, ip: str) -> int:
        bkey = self._ban_key(ip)
        if self._pool:
            conn = await self._pool.acquire()
            try:
                ttl = await conn.ttl(bkey)
                return max(0, ttl)  # type: ignore[no-any-return]
            finally:
                await self._pool.release(conn)
        assert self._redis is not None
        ttl = await self._redis.ttl(bkey)
        return max(0, ttl)  # type: ignore[no-any-return]

    async def get_violation_count(self, ip: str) -> int:
        vkey = self._violation_key(ip)
        if self._pool:
            conn = await self._pool.acquire()
            try:
                val = await conn.get(vkey)
                return int(val) if val else 0
            finally:
                await self._pool.release(conn)
        assert self._redis is not None
        val = await self._redis.get(vkey)
        return int(val) if val else 0

    async def increment_violations(self, ip: str) -> int:
        rkey = self._violation_key(ip)
        if self._pool:
            conn = await self._pool.acquire()
            try:
                pipe = conn.pipeline()
                pipe.incr(rkey)
                pipe.expire(rkey, 3600, nx=True)
                results = await pipe.execute()
                return int(results[0])
            finally:
                await self._pool.release(conn)
        assert self._redis is not None
        pipe = self._redis.pipeline()
        pipe.incr(rkey)
        pipe.expire(rkey, 3600, nx=True)
        results = await pipe.execute()
        return int(results[0])
