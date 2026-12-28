"""API Key storage protocol and in-memory implementation.

The user can implement the ``APIKeyStorage`` protocol with their own
database backend (SQLAlchemy, MongoDB, etc.).
"""


from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from redis.asyncio import Redis

    from araxys.api_keys.models import APIKeyRecord
    from araxys.db_security.pool import ConnectionPool


@runtime_checkable
class APIKeyStorage(Protocol):
    """Interface for API key persistence."""

    async def store(self, record: APIKeyRecord) -> None:
        """Persist a new API key record."""
        ...

    async def get_by_prefix(self, prefix: str) -> APIKeyRecord | None:
        """Retrieve an API key record by its prefix."""
        ...

    async def revoke(self, prefix: str) -> bool:
        """Revoke an API key. Returns True if the key was found and revoked."""
        ...

    async def list_keys(self, owner: str | None = None) -> list[APIKeyRecord]:
        """List all active keys, optionally filtered by owner."""
        ...


class InMemoryAPIKeyStorage:
    """In-memory API key storage for development and testing.

    Stores a list of records per 8-char prefix so prefix collisions never
    overwrite existing keys; verification matches the full key hash.
    """

    def __init__(self) -> None:
        self._keys: dict[str, list[APIKeyRecord]] = {}

    @staticmethod
    def _is_expired(record: APIKeyRecord) -> bool:
        return bool(record.expires_at and record.expires_at < datetime.now(UTC))

    async def store(self, record: APIKeyRecord) -> None:
        bucket = self._keys.setdefault(record.prefix, [])
        for i, existing in enumerate(bucket):
            if existing.key_hash == record.key_hash:
                bucket[i] = record
                return
        bucket.append(record)

    def _active(self, prefix: str) -> list[APIKeyRecord]:
        bucket = self._keys.get(prefix, [])
        result: list[APIKeyRecord] = []
        for record in bucket:
            if self._is_expired(record):
                continue
            if record.is_active:
                result.append(record)
        return result

    async def get_by_prefix(self, prefix: str) -> APIKeyRecord | None:
        active = self._active(prefix)
        return active[0] if active else None

    async def get_by_prefix_all(self, prefix: str) -> list[APIKeyRecord]:
        return self._active(prefix)

    async def revoke(self, prefix: str) -> bool:
        bucket = self._keys.get(prefix)
        if not bucket:
            return False
        found = False
        updated: list[APIKeyRecord] = []
        for record in bucket:
            if record.is_active and not self._is_expired(record):
                record = record.model_copy(update={"is_active": False})
                found = True
            updated.append(record)
        self._keys[prefix] = updated
        return found

    async def update_last_used(
        self, prefix: str, key_hash: str, timestamp: datetime
    ) -> None:
        bucket = self._keys.get(prefix, [])
        for i, record in enumerate(bucket):
            if record.key_hash == key_hash and record.is_active:
                bucket[i] = record.model_copy(
                    update={"last_used_at": timestamp}
                )

    async def list_keys(self, owner: str | None = None) -> list[APIKeyRecord]:
        keys = [
            k
            for bucket in self._keys.values()
            for k in bucket
            if k.is_active and not self._is_expired(k)
        ]
        if owner:
            keys = [k for k in keys if k.owner == owner]
        return keys


class RedisAPIKeyStorage:
    """Redis-backed API key storage for persistence across processes."""

    def __init__(
        self,
        redis_url: str | None = None,
        key_prefix: str = "araxys:apikey:",
        *,
        pool: ConnectionPool | None = None,
    ) -> None:
        self._pool = pool
        self._redis: Redis | None = None
        self._prefix = key_prefix
        if pool is None and redis_url:
            try:
                from redis.asyncio import Redis
            except ImportError:
                raise ImportError(
                    "The 'redis' extra is required to use RedisAPIKeyStorage. "
                    "Run 'pip install araxys[redis]'"
                ) from None

            self._redis = Redis.from_url(redis_url, decode_responses=True)

    def _get_key(self, prefix: str) -> str:
        return f"{self._prefix}{prefix}"

    @staticmethod
    def _decode_records(data: str) -> list[APIKeyRecord]:
        """Decode either the legacy single-record JSON or the list format."""
        import json

        from araxys.api_keys.models import APIKeyRecord

        parsed = json.loads(data)
        if isinstance(parsed, list):
            return [APIKeyRecord.model_validate(item) for item in parsed]
        return [APIKeyRecord.model_validate(parsed)]

    async def _save_records(
        self, conn: Redis, prefix: str, records: list[APIKeyRecord]
    ) -> None:
        import json

        key = self._get_key(prefix)
        payload = json.dumps([r.model_dump(mode="json") for r in records])
        await conn.set(key, payload)
        # TTL is the earliest future expiry among stored records (if any)
        expiries = [
            r.expires_at
            for r in records
            if r.expires_at is not None and r.expires_at > datetime.now(UTC)
        ]
        if expiries:
            ttl = int((min(expiries) - datetime.now(UTC)).total_seconds())
            if ttl > 0:
                await conn.expire(key, ttl)

    async def store(self, record: APIKeyRecord) -> None:
        if self._pool:
            conn = await self._pool.acquire()
            try:
                await self._store_with(conn, record)
                return
            finally:
                await self._pool.release(conn)
        assert self._redis is not None
        await self._store_with(self._redis, record)

    async def _store_with(self, conn: Redis, record: APIKeyRecord) -> None:
        key = self._get_key(record.prefix)
        raw = await conn.get(key)
        records = self._decode_records(raw) if raw else []
        replaced = False
        for i, existing in enumerate(records):
            if existing.key_hash == record.key_hash:
                records[i] = record
                replaced = True
                break
        if not replaced:
            records.append(record)
        await self._save_records(conn, record.prefix, records)

    async def _get_records(self, prefix: str) -> list[APIKeyRecord]:
        key = self._get_key(prefix)
        data: str | None
        if self._pool:
            conn = await self._pool.acquire()
            try:
                data = await conn.get(key)
            finally:
                await self._pool.release(conn)
        else:
            assert self._redis is not None
            data = await self._redis.get(key)
        if not data:
            return []
        return self._decode_records(data)

    async def get_by_prefix_all(self, prefix: str) -> list[APIKeyRecord]:
        now = datetime.now(UTC)
        return [
            r
            for r in await self._get_records(prefix)
            if r.is_active and not (r.expires_at and r.expires_at < now)
        ]

    async def get_by_prefix(self, prefix: str) -> APIKeyRecord | None:
        records = await self.get_by_prefix_all(prefix)
        return records[0] if records else None

    async def revoke(self, prefix: str) -> bool:
        records = await self._get_records(prefix)
        found = False
        updated: list[APIKeyRecord] = []
        now = datetime.now(UTC)
        for record in records:
            if record.is_active and not (
                record.expires_at and record.expires_at < now
            ):
                record = record.model_copy(update={"is_active": False})
                found = True
            updated.append(record)
        if not updated:
            return False
        if self._pool:
            conn = await self._pool.acquire()
            try:
                await self._save_records(conn, prefix, updated)
            finally:
                await self._pool.release(conn)
        else:
            assert self._redis is not None
            await self._save_records(self._redis, prefix, updated)
        return found

    async def update_last_used(
        self, prefix: str, key_hash: str, timestamp: datetime
    ) -> None:
        if self._pool:
            conn = await self._pool.acquire()
            try:
                await self._update_last_used_with(conn, prefix, key_hash, timestamp)
            finally:
                await self._pool.release(conn)
        else:
            assert self._redis is not None
            await self._update_last_used_with(
                self._redis, prefix, key_hash, timestamp
            )

    async def _update_last_used_with(
        self,
        conn: Redis,
        prefix: str,
        key_hash: str,
        timestamp: datetime,
    ) -> None:
        raw = await conn.get(self._get_key(prefix))
        if not raw:
            return
        records = self._decode_records(raw)
        changed = False
        for i, record in enumerate(records):
            if record.key_hash == key_hash and record.is_active:
                records[i] = record.model_copy(
                    update={"last_used_at": timestamp}
                )
                changed = True
        if changed:
            await self._save_records(conn, prefix, records)

    async def list_keys(self, owner: str | None = None) -> list[APIKeyRecord]:

        if self._pool:
            conn = await self._pool.acquire()
            try:
                keys = await self._scan_list_keys(conn, owner)
                return keys
            finally:
                await self._pool.release(conn)
        assert self._redis is not None
        return await self._scan_list_keys(self._redis, owner)

    async def _scan_list_keys(
        self, conn: Redis, owner: str | None,
    ) -> list[APIKeyRecord]:
        now = datetime.now(UTC)
        keys: list[APIKeyRecord] = []
        async for key in conn.scan_iter(match=f"{self._prefix}*"):
            data = await conn.get(key)
            if not data:
                continue
            for record in self._decode_records(data):
                if (
                    record.is_active
                    and not (record.expires_at and record.expires_at < now)
                    and (not owner or record.owner == owner)
                ):
                    keys.append(record)
        return keys
