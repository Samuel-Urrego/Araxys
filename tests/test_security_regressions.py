"""Regression tests for the 2026-12-27 security fixes (v0.14.1)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import jwt as pyjwt
import pytest
import structlog
from fastapi import Depends, FastAPI, File, Form, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse
from httpx import ASGITransport, AsyncClient
from starlette.requests import Request

from araxys.account_protection.detection import EnumerationDetector
from araxys.account_protection.middleware import AccountProtectionMiddleware
from araxys.admin import create_admin_router
from araxys.api_keys.dependencies import require_api_key
from araxys.api_keys.manager import APIKeyManager
from araxys.api_keys.storage import InMemoryAPIKeyStorage
from araxys.audit.encryption import AuditEncryption
from araxys.audit.logger import AuditLogger
from araxys.brute_force.limiter import BruteForceMiddleware, InMemoryBruteForceBackend
from araxys.core.config import (
    AccountProtectionConfig,
    AraxysConfig,
    AuditConfig,
    BruteForceConfig,
    CORSConfig,
    JWTConfig,
    MFAConfig,
    PromptInjectionConfig,
    RateLimitConfig,
    SanitizeConfig,
    SecureHeadersConfig,
    SessionConfig,
    WebhookConfig,
)
from araxys.core.exceptions import (
    ConfigurationError,
    InvalidAPIKey,
    SanitizationError,
    TokenInvalid,
    TokenRevoked,
)
from araxys.core.ip import get_client_ip
from araxys.core.types import (
    AuditEntry,
    AuditEventType,
    Scope,
    SecurityEvent,
    SecurityEventType,
)
from araxys.cors.middleware import CORSMiddleware
from araxys.headers.middleware import SecureHeadersMiddleware
from araxys.jwt_auth.dependencies import require_jwt
from araxys.jwt_auth.storage import InMemoryJWKSStore, InMemoryTokenStorage
from araxys.jwt_auth.tokens import JWTManager
from araxys.malware.detectors import detect_magic_bytes_mismatch
from araxys.malware.middleware import MalwareMiddleware
from araxys.mfa.dependencies import verify_recovery_code
from araxys.mfa.manager import MFAManager
from araxys.mfa.totp import TOTP
from araxys.oauth.router import _StateStore, create_oauth_router
from araxys.prompt_injection.middleware import PromptInjectionMiddleware
from araxys.rate_limit.backends import InMemoryBackend, RedisBackend
from araxys.rate_limit.limiter import RateLimiter
from araxys.rate_limit.middleware import RateLimitMiddleware
from araxys.sanitize.detectors import detect_command_injection
from araxys.sanitize.filters import detect_sqli, detect_xss, sanitize_value
from araxys.sanitize.middleware import SanitizeMiddleware
from araxys.shield import AraxysShield
from araxys.webhooks.delivery import WebhookDelivery, derive_webhook_key
from araxys.webhooks.emitter import SecurityEventBus

SECRET = "test-secret-key-must-be-32-chars!!"


def _request(
    *,
    client_ip: str = "10.0.0.5",
    headers: dict[str, str] | None = None,
    port: int = 50000,
) -> Request:
    raw = [
        (k.lower().encode(), v.encode()) for k, v in (headers or {}).items()
    ]
    scope: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/test",
        "headers": raw,
        "http_version": "1.1",
        "scheme": "http",
        "client": (client_ip, port),
        "server": ("test", 80),
        "query_string": b"",
        "extensions": {},
    }
    return Request(scope)


# ── JWT / session ────────────────────────────────────────────────────────


class TestJWTSecurityRegressions:
    async def test_rotation_preserves_family_and_binding(self) -> None:
        storage = InMemoryTokenStorage()
        mgr = JWTManager(
            JWTConfig(token_binding=True), SECRET, storage
        )
        pair = await mgr.create_token_pair(
            "user-1",
            [Scope.READ],
            bind_ip="203.0.113.5",
            bind_user_agent="ua/1",
        )
        access1 = mgr.decode_token(pair.access_token)
        refresh1 = mgr.decode_token(pair.refresh_token, expected_type="refresh")
        assert access1.family == refresh1.family
        assert access1.bind == refresh1.bind
        assert refresh1.bind is not None

        rotated = await mgr.rotate_tokens(pair.refresh_token)
        access2 = mgr.decode_token(rotated.access_token)
        refresh2 = mgr.decode_token(rotated.refresh_token, expected_type="refresh")
        assert refresh2.family == refresh1.family
        assert access2.family == refresh1.family
        assert refresh2.bind == refresh1.bind
        assert access2.bind == refresh1.bind
        assert access2.scopes == ["read"]
        assert refresh2.scopes == ["read"]

    async def test_rotate_tokens_rejects_scope_escalation(self) -> None:
        storage = InMemoryTokenStorage()
        mgr = JWTManager(JWTConfig(), SECRET, storage)
        pair = await mgr.create_token_pair("u", [Scope.READ])
        with pytest.raises(TokenInvalid):
            await mgr.rotate_tokens(pair.refresh_token, [Scope.ADMIN])
        # Subsetting is allowed
        rotated = await mgr.rotate_tokens(pair.refresh_token, [Scope.READ])
        assert rotated.access_token

    async def test_reuse_detection_revokes_descendant_family(self) -> None:
        storage = InMemoryTokenStorage()
        mgr = JWTManager(JWTConfig(), SECRET, storage)
        p1 = await mgr.create_token_pair("u", [Scope.READ])
        p2 = await mgr.rotate_tokens(p1.refresh_token)
        p3 = await mgr.rotate_tokens(p2.refresh_token)

        with pytest.raises(TokenRevoked):
            await mgr.rotate_tokens(p1.refresh_token)
        # Descendants are now revoked too
        with pytest.raises(TokenRevoked):
            await mgr.rotate_tokens(p3.refresh_token)
        with pytest.raises(TokenRevoked):
            await mgr.validate_token(p2.access_token)

    async def test_logout_with_rotated_token_revokes_family_and_access(self) -> None:
        storage = InMemoryTokenStorage()
        mgr = JWTManager(JWTConfig(), SECRET, storage)
        p1 = await mgr.create_token_pair("u", [Scope.READ])
        p2 = await mgr.rotate_tokens(p1.refresh_token)

        await mgr.revoke_refresh_token(p1.refresh_token)
        with pytest.raises(TokenRevoked):
            await mgr.rotate_tokens(p2.refresh_token)
        for token in (p1.access_token, p2.access_token):
            with pytest.raises(TokenRevoked):
                await mgr.validate_token(token)

    async def test_require_jwt_registers_and_enforces_blacklist(self) -> None:
        storage = InMemoryTokenStorage()
        mgr = JWTManager(JWTConfig(), SECRET, storage)
        app = FastAPI()

        @app.get("/me")
        async def me(
            user: Any = Depends(
                require_jwt(Scope.READ, jwt_manager=mgr)
            ),
        ) -> dict[str, str]:
            return {"sub": user.sub}

        pair = await mgr.create_token_pair("user-1", [Scope.READ])
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r = await c.get(
                "/me", headers={"Authorization": f"Bearer {pair.access_token}"}
            )
            assert r.status_code == 200
            payload = mgr.decode_token(pair.access_token)
            await storage.blacklist_jti(payload.jti, 3600)
            r2 = await c.get(
                "/me", headers={"Authorization": f"Bearer {pair.access_token}"}
            )
            assert r2.status_code == 401
            assert "Invalid or expired token" in r2.json()["detail"]

    async def test_token_binding_fails_closed(self) -> None:
        storage = InMemoryTokenStorage()
        mgr = JWTManager(JWTConfig(token_binding=True), SECRET, storage)
        app = FastAPI()

        @app.get("/me")
        async def me(
            user: Any = Depends(require_jwt(jwt_manager=mgr)),
        ) -> dict[str, str]:
            return {"sub": user.sub}

        # Token without bind claim (created without bind_ip) must be rejected
        unbound = await mgr.create_token_pair("u")
        bound = await mgr.create_token_pair(
            "u", bind_ip="127.0.0.1", bind_user_agent="agent/1"
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r = await c.get(
                "/me",
                headers={"Authorization": f"Bearer {unbound.access_token}"},
            )
            assert r.status_code == 401
            r_ok = await c.get(
                "/me",
                headers={
                    "Authorization": f"Bearer {bound.access_token}",
                    "User-Agent": "agent/1",
                },
            )
            assert r_ok.status_code == 200
            r_bad = await c.get(
                "/me",
                headers={
                    "Authorization": f"Bearer {bound.access_token}",
                    "User-Agent": "other-agent",
                },
            )
            assert r_bad.status_code == 401

    async def test_admin_rejects_blacklisted_jwt_and_rotates_ttl(self) -> None:
        app = FastAPI()
        shield = AraxysShield(
            app, AraxysConfig(secret_key=SECRET)
        )
        app.include_router(create_admin_router(shield))
        pair = await shield.jwt_manager.create_token_pair(
            "admin", [Scope.ADMIN]
        )
        key = await shield.api_key_manager.create_key(
            "owner", [Scope.READ], ttl_days=1
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r = await c.get(
                "/admin/health",
                headers={"Authorization": f"Bearer {pair.access_token}"},
            )
            assert r.status_code == 200
            payload = shield.jwt_manager.decode_token(pair.access_token)
            await shield._token_storage.blacklist_jti(payload.jti, 3600)
            r2 = await c.get(
                "/admin/health",
                headers={"Authorization": f"Bearer {pair.access_token}"},
            )
            assert r2.status_code == 401

            # Admin rotation must preserve the key expiry
            admin_key = await shield.api_key_manager.create_key(
                "admin", [Scope.ADMIN]
            )
            rot = await c.post(
                f"/admin/api-keys/{key.prefix}/rotate",
                headers={"X-API-Key": admin_key.raw_key},
            )
            assert rot.status_code == 200
            keys = await shield.api_key_manager.list_keys("owner")
            assert len(keys) == 1
            assert keys[0].expires_at is not None

    async def test_jwks_does_not_leak_pem(self, rsa_public_key_pem: str) -> None:
        store = InMemoryJWKSStore()
        store.add_key("k1", rsa_public_key_pem, is_active=True)
        jwks = await store.get_jwks()
        assert "_pem" not in jwks["keys"][0]

    async def test_missing_claims_raise_token_invalid(self) -> None:
        mgr = JWTManager(JWTConfig(), SECRET, InMemoryTokenStorage())
        token = pyjwt.encode(
            {"sub": "u", "token_type": "access"}, SECRET, algorithm="HS256"
        )
        with pytest.raises(TokenInvalid):
            mgr.decode_token(token)


# ── Brute force / MFA ────────────────────────────────────────────────────


class TestBruteForceSecurityRegressions:
    @staticmethod
    def _app(config: BruteForceConfig) -> FastAPI:
        app = FastAPI()
        backend = InMemoryBruteForceBackend()

        @app.post("/login")
        async def login() -> JSONResponse:
            return JSONResponse(status_code=401, content={"detail": "no"})

        app.add_middleware(
            BruteForceMiddleware,
            config=config,
            backend=backend,
            trusted_proxies=["127.0.0.1"],
        )
        return app

    async def test_username_case_cannot_bypass_lockout(self) -> None:
        app = self._app(
            BruteForceConfig(max_attempts=3, lockout_duration_seconds=60)
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            for _ in range(3):
                r = await c.post("/login", json={"username": "Alice"})
                assert r.status_code == 401
            for variant in ("ALICE", "alice", "aLiCe"):
                r = await c.post("/login", json={"username": variant})
                assert r.status_code == 423

    async def test_concurrent_attempts_cannot_bypass_lockout(self) -> None:
        app = FastAPI()
        backend = InMemoryBruteForceBackend()

        @app.post("/login")
        async def login() -> JSONResponse:
            await asyncio.sleep(0.02)
            return JSONResponse(status_code=401, content={"detail": "no"})

        app.add_middleware(
            BruteForceMiddleware,
            config=BruteForceConfig(max_attempts=3, lockout_duration_seconds=60),
            backend=backend,
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            responses = await asyncio.gather(
                *[
                    c.post("/login", json={"username": "race"})
                    for _ in range(10)
                ]
            )
        statuses = [r.status_code for r in responses]
        assert statuses.count(401) == 3
        assert statuses.count(423) == 7

    async def test_non_auth_path_failures_do_not_lock(self) -> None:
        app = FastAPI()
        backend = InMemoryBruteForceBackend()

        @app.post("/notes")
        async def notes() -> JSONResponse:
            return JSONResponse(status_code=401, content={"detail": "no"})

        @app.post("/login")
        async def login() -> JSONResponse:
            return JSONResponse(status_code=401, content={"detail": "no"})

        app.add_middleware(
            BruteForceMiddleware,
            config=BruteForceConfig(max_attempts=2, lockout_duration_seconds=60),
            backend=backend,
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            for _ in range(5):
                r = await c.post("/notes", json={"username": "victim"})
                assert r.status_code == 401
            r = await c.post("/login", json={"username": "victim"})
            assert r.status_code == 401

    async def test_lockout_is_scoped_by_ip(self) -> None:
        app = self._app(
            BruteForceConfig(max_attempts=2, lockout_duration_seconds=60)
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            for _ in range(2):
                r = await c.post(
                    "/login",
                    json={"username": "victim"},
                    headers={"X-Forwarded-For": "203.0.113.1"},
                )
                assert r.status_code == 401
            locked = await c.post(
                "/login",
                json={"username": "victim"},
                headers={"X-Forwarded-For": "203.0.113.1"},
            )
            assert locked.status_code == 423
            other = await c.post(
                "/login",
                json={"username": "victim"},
                headers={"X-Forwarded-For": "203.0.113.2"},
            )
            assert other.status_code == 401

    def test_totp_replay_rejected(self) -> None:
        TOTP._last_used_steps.clear()
        secret = TOTP.generate_secret()
        code = TOTP._compute(secret, int(time.time()), 6, 30)
        assert TOTP.verify(secret, code)
        assert not TOTP.verify(secret, code)

        manager = MFAManager(
            MFAConfig(enabled=True), "test-key-32-chars-long!!!!!!!!!!!!"
        )
        secret2 = TOTP.generate_secret()
        code2 = TOTP._compute(secret2, int(time.time()), 6, 30)
        assert manager.verify(secret2, code2)
        assert not manager.verify(secret2, code2)

    def test_recovery_code_save_callback_invoked(self) -> None:
        code = "ABCD-EFGH-IJKL"
        hashed = [MFAManager.hash_recovery_code(code)]
        saved: list[list[str]] = []
        remaining = verify_recovery_code(
            code, hashed, save_codes=lambda rem: saved.append(list(rem))
        )
        assert remaining == []
        assert saved == [[]]


# ── IP / rate limit ──────────────────────────────────────────────────────


class TestIPAndRateLimitRegressions:
    def test_get_client_ip_uses_rightmost_untrusted(self) -> None:
        proxies = ["10.0.0.0/8"]
        req = _request(
            client_ip="10.0.0.5",
            headers={"x-forwarded-for": "6.6.6.6, 203.0.113.7"},
        )
        assert get_client_ip(req, proxies) == "203.0.113.7"

        req2 = _request(
            client_ip="10.0.0.5",
            headers={"x-forwarded-for": "203.0.113.7, 10.0.0.2"},
        )
        assert get_client_ip(req2, proxies) == "203.0.113.7"

        req3 = _request(
            client_ip="10.0.0.5",
            headers={"x-forwarded-for": "not-an-ip, 198.51.100.4"},
        )
        assert get_client_ip(req3, proxies) == "198.51.100.4"

        req4 = _request(
            client_ip="10.0.0.5",
            headers={"x-forwarded-for": "garbage"},
        )
        assert get_client_ip(req4, proxies) == "10.0.0.5"
        assert get_client_ip(req, None) == "10.0.0.5"

    async def test_rate_limit_xff_spoof_cannot_reset_bucket(self) -> None:
        app = FastAPI()

        @app.get("/data")
        async def data() -> dict[str, str]:
            return {"ok": "1"}

        app.add_middleware(
            RateLimitMiddleware,
            backend=InMemoryBackend(),
            config=RateLimitConfig(max_requests=2, window_seconds=60),
            trusted_proxies=["127.0.0.1"],
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r1 = await c.get(
                "/data", headers={"X-Forwarded-For": "1.1.1.1, 203.0.113.9"}
            )
            r2 = await c.get(
                "/data", headers={"X-Forwarded-For": "2.2.2.2, 203.0.113.9"}
            )
            r3 = await c.get(
                "/data", headers={"X-Forwarded-For": "3.3.3.3, 203.0.113.9"}
            )
            assert r1.status_code == 200
            assert r2.status_code == 200
            assert r3.status_code == 429

    async def test_inmemory_maps_are_bounded(self) -> None:
        backend = InMemoryBackend(max_entries=10)
        for i in range(100):
            await backend.increment(f"key:{i}", 60)
            await backend.ban(f"10.0.0.{i}", 60)
            await backend.increment_violations(f"10.0.1.{i}")
        assert len(backend._counters) <= 10
        assert len(backend._window_sizes) <= 10
        assert len(backend._prev_counts) <= 10
        assert len(backend._bans) <= 10
        assert len(backend._violations) <= 10

    def test_rate_limit_api_key_is_hashed(self) -> None:
        limiter = RateLimiter(
            InMemoryBackend(),
            RateLimitConfig(per_api_key=True),
        )
        key = limiter._make_api_key_key("sk_live_SUPERSECRET", "/x")
        assert "SUPERSECRET" not in key
        assert key.startswith("apikey:")

    def test_redis_sliding_fails_loudly(self) -> None:
        with pytest.raises(ConfigurationError, match="sliding"):
            RateLimiter(
                RedisBackend(),
                RateLimitConfig(algorithm="sliding"),
            )


# ── API keys ─────────────────────────────────────────────────────────────


class TestAPIKeySecurityRegressions:
    async def test_allowed_ips_enforced_in_dependency(self) -> None:
        storage = InMemoryAPIKeyStorage()
        manager = APIKeyManager(storage)
        key = await manager.create_key(
            "alice", [Scope.READ], allowed_ips=["10.0.0.0/8"]
        )
        # verify_key fails closed without a client IP
        with pytest.raises(InvalidAPIKey, match="IP"):
            await manager.verify_key(key.raw_key, [Scope.READ])

        app = FastAPI()

        @app.get("/x")
        async def x(
            record: Any = Depends(
                require_api_key(
                    Scope.READ,
                    manager=manager,
                    trusted_proxies=["127.0.0.1"],
                )
            ),
        ) -> dict[str, str]:
            return {"owner": record.owner}

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            ok = await c.get(
                "/x",
                headers={
                    "X-API-Key": key.raw_key,
                    "X-Forwarded-For": "10.1.2.3",
                },
            )
            assert ok.status_code == 200
            bad = await c.get(
                "/x",
                headers={
                    "X-API-Key": key.raw_key,
                    "X-Forwarded-For": "8.8.8.8",
                },
            )
            assert bad.status_code == 403

    async def test_prefix_collision_keeps_both_keys_verifiable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        storage = InMemoryAPIKeyStorage()
        manager = APIKeyManager(storage)
        tokens = iter(["AAAAAAAAAAAA", "AAAAAAABBBBB"])
        monkeypatch.setattr(
            "araxys.api_keys.manager.secrets.token_urlsafe",
            lambda _n: next(tokens),
        )
        first = await manager.create_key("alice", [Scope.READ])
        second = await manager.create_key("mallory", [Scope.ADMIN])
        assert first.prefix == second.prefix
        rec1 = await manager.verify_key(first.raw_key)
        rec2 = await manager.verify_key(second.raw_key)
        assert rec1.owner == "alice"
        assert rec2.owner == "mallory"
        assert rec2.scopes == [Scope.ADMIN]
        assert len(await manager.list_keys()) == 2

    async def test_revocation_not_resurrected_by_last_used_update(self) -> None:
        storage = InMemoryAPIKeyStorage()
        manager = APIKeyManager(storage)
        key = await manager.create_key("alice", [Scope.READ])
        rec = await manager.verify_key(key.raw_key)
        assert await manager.revoke_key(key.prefix)
        await storage.update_last_used(key.prefix, rec.key_hash, datetime.now(UTC))
        assert await storage.get_by_prefix(key.prefix) is None


# ── Audit / crypto ───────────────────────────────────────────────────────


class TestAuditSecurityRegressions:
    def test_encrypt_does_not_run_pbkdf2_per_entry(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        def boom(self: Any, key_material: bytes) -> bytes:
            raise AssertionError("PBKDF2 must not run on encrypt")

        monkeypatch.setattr(PBKDF2HMAC, "derive", boom)
        enc = AuditEncryption(SECRET)
        entry = AuditEntry(
            event_type=AuditEventType.LOGIN_SUCCESS,
            user_id="u",
            detail="ok",
        )
        start = time.perf_counter()
        for _ in range(20):
            blob = enc.encrypt_entry(entry)
            assert enc.decrypt_entry(blob)["user_id"] == "u"
        assert time.perf_counter() - start < 2.0

    def test_legacy_encryption_format_still_decrypts(self) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        enc = AuditEncryption(SECRET)
        entry = AuditEntry(
            event_type=AuditEventType.LOGIN_SUCCESS,
            user_id="legacy",
        )
        plaintext = enc._serialize_entry(entry)
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = enc._derive_legacy_key(salt)
        packed = salt + nonce + AESGCM(key).encrypt(nonce, plaintext, None)
        legacy = base64.b64encode(packed).decode()
        assert enc.decrypt_entry(legacy)["user_id"] == "legacy"

    async def test_structlog_receives_masked_pii(self, tmp_path: Path) -> None:
        log_file = tmp_path / "audit.log"
        logger = AuditLogger(
            AuditConfig(
                encrypt=False,
                log_file=str(log_file),
                pii_fields=["ip_address", "user_id", "detail"],
            ),
            secret_key=SECRET,
        )
        with structlog.testing.capture_logs() as logs:
            await logger.log(
                AuditEntry(
                    event_type=AuditEventType.LOGIN_FAILED,
                    ip_address="203.0.113.55",
                    user_id="alice@example.com",
                    detail="secret detail",
                )
            )
        rendered = json.dumps(logs, default=str)
        assert "203.0.113.55" not in rendered
        assert "alice@example.com" not in rendered
        assert "secret detail" not in rendered
        assert "***" in rendered

    async def test_verify_integrity_detects_truncate_and_delete(
        self, tmp_path: Path
    ) -> None:
        log_file = tmp_path / "audit.log"
        logger = AuditLogger(
            AuditConfig(encrypt=False, log_file=str(log_file)),
            secret_key=SECRET,
        )
        for i in range(3):
            await logger.log(
                AuditEntry(
                    event_type=AuditEventType.API_KEY_CREATED,
                    detail=f"e{i}",
                )
            )
        assert logger.verify_integrity()["valid"] is True

        lines = log_file.read_text(encoding="utf-8").splitlines()
        log_file.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        result = logger.verify_integrity()
        assert result["valid"] is False

        log_file.unlink()
        result2 = logger.verify_integrity()
        assert result2["valid"] is False

    async def test_verify_integrity_flags_tampered_ciphertext(
        self, tmp_path: Path
    ) -> None:
        log_file = tmp_path / "audit_enc.log"
        logger = AuditLogger(
            AuditConfig(encrypt=True, log_file=str(log_file)),
            secret_key=SECRET,
        )
        await logger.log(
            AuditEntry(event_type=AuditEventType.LOGIN_SUCCESS, detail="x")
        )
        raw = log_file.read_text(encoding="utf-8").strip()
        tampered = raw[:-1] + ("A" if raw[-1] != "A" else "B")
        log_file.write_text(tampered + "\n", encoding="utf-8")
        result = logger.verify_integrity()
        assert result["valid"] is False
        assert result["violations"]

    async def test_verify_integrity_across_rotation_and_restart(
        self, tmp_path: Path
    ) -> None:
        log_file = tmp_path / "rot.log"
        cfg = AuditConfig(
            encrypt=False,
            log_file=str(log_file),
            log_rotation_bytes=200,
            log_backup_count=5,
        )
        logger = AuditLogger(cfg, secret_key=SECRET)
        for i in range(4):
            await logger.log(
                AuditEntry(
                    event_type=AuditEventType.LOGIN_SUCCESS,
                    detail="x" * 300 + str(i),
                )
            )
        assert (tmp_path / "rot.log.1").exists()
        result = logger.verify_integrity()
        assert result["valid"] is True

        # Restart with a fresh logger over the same file + sidecar
        restarted = AuditLogger(cfg, secret_key=SECRET)
        assert restarted.verify_integrity()["valid"] is True
        await restarted.log(
            AuditEntry(event_type=AuditEventType.LOGIN_SUCCESS, detail="after")
        )
        res = restarted.verify_integrity()
        assert res["valid"] is True
        assert res["entry_count"] == 5


class TestAccountProtectionRegressions:
    async def test_enumeration_event_does_not_crash_audit(
        self, tmp_path: Path
    ) -> None:
        app = FastAPI()
        config = AraxysConfig(
            secret_key=SECRET,
            audit=AuditConfig(encrypt=False, log_file=str(tmp_path / "a.log")),
            account_protection=AccountProtectionConfig(
                enabled=True,
                enumeration_threshold=2,
                minimum_response_time_ms=0,
                timing_jitter_ms=0,
            ),
        )
        shield = AraxysShield(app, config)

        @app.get("/auth/fail")
        async def fail() -> JSONResponse:
            return JSONResponse(status_code=401, content={"detail": "bad"})

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r1 = await c.get("/auth/fail")
            r2 = await c.get("/auth/fail")
        assert r1.status_code == 401
        assert r2.status_code == 401
        assert shield.audit_logger is not None
        entries = shield.audit_logger.read_entries()
        assert any(
            e["event_type"] == "account_enumeration_detected" for e in entries
        )
        # Still auditable after the SecurityEvent conversion
        assert shield.audit_logger.verify_integrity()["valid"] is True

    def test_enumeration_detection_can_be_disabled(self) -> None:
        cfg = AccountProtectionConfig(
            enabled=True, enumeration_detection_enabled=False
        )
        assert EnumerationDetector.from_config(cfg) is None

    async def test_non_json_body_and_content_length_preserved(self) -> None:
        app = FastAPI()
        cfg = AccountProtectionConfig(
            enabled=True,
            minimum_response_time_ms=0,
            timing_jitter_ms=0,
            generic_unauthorized_message="Invalid credentials",
        )
        app.add_middleware(AccountProtectionMiddleware, config=cfg)

        @app.get("/auth/plain")
        async def plain() -> PlainTextResponse:
            return PlainTextResponse("Unauthorized", status_code=401)

        @app.get("/auth/json")
        async def js() -> JSONResponse:
            return JSONResponse(
                {"detail": "Very long internal error detail"},
                status_code=401,
            )

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r_plain = await c.get("/auth/plain")
            r_json = await c.get("/auth/json")
        assert r_plain.status_code == 401
        assert r_plain.text == "Unauthorized"
        assert r_plain.headers["content-length"] == str(
            len(r_plain.content)
        )
        assert r_json.status_code == 401
        assert r_json.json()["detail"] == "Invalid credentials"
        assert r_json.headers["content-length"] == str(
            len(r_json.content)
        )


# ── Sanitizers / middleware ──────────────────────────────────────────────


class TestSanitizerRegressions:
    @pytest.mark.parametrize(
        "payload",
        [
            "admin' OR 'x'='x",
            "') OR ('1'='1",
            '" OR ""="',
            "' OR '1'='1",
            "admin' OR '1'='1",
        ],
    )
    def test_sqli_tautology_bypass_closed(self, payload: str) -> None:
        assert detect_sqli(payload) is not None
        with pytest.raises(SanitizationError):
            sanitize_value(payload)

    def test_entity_encoded_xss_uri_closed(self) -> None:
        payloads = [
            '<a href="&#106;avascript:alert(1)">x</a>',
            '<svg><a xlink:href="&#x6a;avascript:alert(1)">x</a></svg>',
        ]
        for payload in payloads:
            assert detect_xss(payload) is not None
            cleaned = sanitize_value(payload)
            assert "javascript" not in cleaned.lower()
            assert "<" not in cleaned

    def test_markdown_and_dash_false_positives_fixed(self) -> None:
        assert detect_sqli("# Heading\n") is None
        assert sanitize_value("# Heading\n") == "# Heading\n"
        assert detect_command_injection("dash") is None
        assert sanitize_value("dash") == "dash"
        assert detect_command_injection("foo;id") is not None
        assert detect_command_injection("a|id") is not None

    async def test_json_keys_are_scanned_and_sanitized(self) -> None:
        cfg = SanitizeConfig(
            block_sqli=False,
            check_nosql_injection=True,
            check_command_injection=False,
            check_path_traversal=False,
        )
        app = FastAPI()

        @app.post("/echo")
        async def echo(request: Request) -> dict[str, Any]:
            data: dict[str, Any] = await request.json()
            return data

        app.add_middleware(SanitizeMiddleware, config=cfg)
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            blocked = await c.post("/echo", json={"$where": "1==1"})
            assert blocked.status_code == 400
            xss_key = await c.post(
                "/echo",
                json={"<script>alert(1)</script>name": "ok"},
            )
            assert xss_key.status_code == 200
            body = xss_key.json()
            assert all("<script>" not in key for key in body)

    async def test_multipart_text_fields_sanitized_downstream(self) -> None:
        app = FastAPI()

        @app.post("/upload")
        async def upload(
            bio: str = Form(...),
            file: UploadFile = File(...),
        ) -> dict[str, str]:
            content = await file.read()
            return {"bio": bio, "content": content.decode()}

        app.add_middleware(
            SanitizeMiddleware, config=SanitizeConfig()
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            resp = await c.post(
                "/upload",
                data={"bio": "<script>alert(1)</script>hello"},
                files={"file": ("a.txt", b"filecontent", "text/plain")},
            )
        assert resp.status_code == 200
        data = resp.json()
        assert "<script>" not in data["bio"]
        assert "hello" in data["bio"]
        assert data["content"] == "filecontent"

    async def test_multipart_and_streaming_body_caps(self) -> None:
        app = FastAPI()

        @app.post("/upload")
        async def upload(request: Request) -> dict[str, str]:
            return {"ok": "1"}

        app.add_middleware(
            SanitizeMiddleware,
            config=SanitizeConfig(max_body_bytes=64, strip_xss=False, block_sqli=False),
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            resp = await c.post(
                "/upload",
                content=b"x" * 200,
                headers={"Content-Type": "application/json"},
            )
            assert resp.status_code == 413

    async def test_deep_json_nesting_returns_controlled_400(self) -> None:
        app = FastAPI()

        @app.post("/nested")
        async def nested() -> dict[str, str]:
            return {"ok": "1"}

        app.add_middleware(SanitizeMiddleware, config=SanitizeConfig())
        body = ("[" * 1000 + "0" + "]" * 1000).encode()
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            resp = await c.post(
                "/nested",
                content=body,
                headers={"Content-Type": "application/json"},
            )
            assert resp.status_code == 400


# ── Webhooks ─────────────────────────────────────────────────────────────


class TestWebhookSecurityRegressions:
    async def test_timestamp_inside_hmac_and_master_key_verifies(self) -> None:
        bus = SecurityEventBus()
        config = WebhookConfig(
            enabled=True,
            urls={"rate_limit_exceeded": ["https://hooks.example.com/x"]},
            retry_max=0,
        )
        delivery = WebhookDelivery(config, bus, SECRET)
        captured: list[tuple[bytes, dict[str, str]]] = []

        class FakeClient:
            async def post(
                self,
                url: str,
                *,
                content: bytes,
                headers: dict[str, str],
            ) -> httpx.Response:
                captured.append((content, dict(headers)))
                return httpx.Response(200)

        with patch.object(
            delivery, "_get_client", new=AsyncMock(return_value=FakeClient())
        ):
            ok = await delivery._deliver_with_retry(
                "https://hooks.example.com/x",
                SecurityEvent(
                    event_type=SecurityEventType.RATE_LIMIT_EXCEEDED,
                    severity="warning",
                    message="hi",
                ),
            )
        assert ok is True
        body, headers = captured[0]
        sig = headers["X-Signature-256"]
        ts = headers["X-Webhook-Timestamp"]
        assert WebhookDelivery.verify_signature(
            body, sig, SECRET, timestamp_header=ts
        )
        # Replaced timestamp invalidates signature (replay protection)
        assert not WebhookDelivery.verify_signature(
            body, sig, SECRET, timestamp_header=str(int(ts) + 1)
        )
        # Missing timestamp is rejected (fail closed) when tolerance > 0
        assert not WebhookDelivery.verify_signature(body, sig, SECRET)
        # Wrong key rejected
        assert not WebhookDelivery.verify_signature(
            body, sig, "another-32-char-secret-key!!!!!!", timestamp_header=ts
        )
        # Callers holding the derived key explicitly
        derived = derive_webhook_key(SECRET.encode())
        assert WebhookDelivery.verify_signature(
            body,
            sig,
            derived,
            timestamp_header=ts,
            key_is_derived=True,
        )

    def test_shield_webhooks_and_sessions_construct_outside_loop(self) -> None:
        app = FastAPI()
        cfg = AraxysConfig(
            secret_key=SECRET,
            session=SessionConfig(enabled=True),
            webhooks=WebhookConfig(
                enabled=True,
                urls={},
            ),
        )
        shield = AraxysShield(app, cfg)
        assert shield.event_bus is not None
        # Clean up module-level bus references set by shield init so later
        # async tests don't inherit a task from this loop-less construction.
        import importlib

        for mod_name in (
            "araxys.brute_force.limiter",
            "araxys.csrf.middleware",
            "araxys.graphql.middleware",
            "araxys.headers.audit_middleware",
            "araxys.honeypot.trap",
            "araxys.ip_access.middleware",
            "araxys.rate_limit.middleware",
            "araxys.sanitize.middleware",
            "araxys.xxe.middleware",
        ):
            importlib.import_module(mod_name).__dict__["_event_bus"] = None


# ── CORS / OAuth / headers ───────────────────────────────────────────────


class TestCORSAndHeadersRegressions:
    @staticmethod
    def _app(cfg: CORSConfig) -> FastAPI:
        app = FastAPI()

        @app.get("/x")
        async def x() -> dict[str, str]:
            return {"ok": "1"}

        app.add_middleware(CORSMiddleware, cors_config=cfg)
        return app

    async def test_cors_glob_is_scheme_and_label_restricted(self) -> None:
        app = self._app(
            CORSConfig(
                allow_origins=["https://*.example.com"],
                allow_methods=["GET", "OPTIONS"],
            )
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            ok = await c.get(
                "/x", headers={"Origin": "https://app.example.com"}
            )
            assert ok.status_code == 200
            assert (
                ok.headers["access-control-allow-origin"]
                == "https://app.example.com"
            )
            for bad in (
                "http://app.example.com",
                "https://a.b.example.com",
                "https://evil.com/.example.com",
                "https://evil.com?x=.example.com",
            ):
                r = await c.get("/x", headers={"Origin": bad})
                assert r.status_code == 400
                assert "access-control-allow-origin" not in r.headers

    async def test_schemeless_glob_does_not_match(self) -> None:
        app = self._app(CORSConfig(allow_origins=["*.example.com"]))
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            for origin in (
                "https://app.example.com",
                "http://app.example.com",
            ):
                r = await c.get("/x", headers={"Origin": origin})
                assert r.status_code == 400

    def test_cors_wildcard_with_credentials_rejected(self) -> None:
        app = FastAPI()
        with pytest.raises(ConfigurationError):
            CORSMiddleware(
                app,
                CORSConfig(allow_origins=["*"], allow_credentials=True),
            )

    async def test_oauth_state_cookie_binding_generic_errors_and_bound_store(
        self,
    ) -> None:
        class FakeTokens:
            access_token = "at"

        class FakeFlow:
            def authorization_url(
                self, redirect_uri: str
            ) -> tuple[str, str, str]:
                return ("https://provider.example/auth?state=st1", "st1", "v1")

            async def exchange_code(
                self, code: str, redirect_uri: str, verifier: str
            ) -> FakeTokens:
                return FakeTokens()

            async def userinfo(self, token: str) -> dict[str, str]:
                return {"sub": "u1"}

        flow = FakeFlow()
        app = FastAPI()
        app.include_router(
            create_oauth_router({"fake": flow})  # type: ignore[dict-item]
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            login = await c.get("/oauth/login/fake", follow_redirects=False)
            assert login.status_code == 302
            assert "oauth_state_fake=st1" in login.headers.get("set-cookie", "")
            # Callback without or with wrong state cookie fails and does not
            # consume the server-side state (victim can still complete)
            c.cookies.clear()
            assert (
                await c.get("/oauth/callback/fake?code=c&state=st1")
            ).status_code == 400
            c.cookies.set("oauth_state_fake", "wrong")
            assert (
                await c.get("/oauth/callback/fake?code=c&state=st1")
            ).status_code == 400
            c.cookies.set("oauth_state_fake", "st1")
            good = await c.get("/oauth/callback/fake?code=c&state=st1")
            assert good.status_code == 200
            assert good.json()["user"]["sub"] == "u1"

            # Error details are generic (no upstream exception text leaked)
            login2 = await c.get("/oauth/login/fake", follow_redirects=False)
            assert login2.status_code == 302

            async def boom(
                code: str, redirect_uri: str, verifier: str
            ) -> FakeTokens:
                raise RuntimeError("upstream secret body")

            flow.exchange_code = boom  # type: ignore[method-assign]
            c.cookies.set("oauth_state_fake", "st1")
            fail = await c.get("/oauth/callback/fake?code=c&state=st1")
            assert fail.status_code == 400
            assert "upstream secret" not in fail.text
            assert fail.json()["detail"] == "OAuth authentication failed"

        store = _StateStore(ttl_seconds=60, max_entries=3)
        for i in range(10):
            store.put(f"s{i}", "v")
        assert len(store._store) <= 3

    async def test_no_store_headers_and_default_shield_csp(self) -> None:
        app = FastAPI()

        @app.post("/auth/login")
        async def login() -> dict[str, str]:
            return {"access_token": "tok"}

        @app.get("/public")
        async def public() -> dict[str, str]:
            return {"ok": "1"}

        app.add_middleware(
            SecureHeadersMiddleware, config=SecureHeadersConfig()
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r = await c.post("/auth/login")
            assert r.headers.get("cache-control") == "no-store"
            assert r.headers.get("pragma") == "no-cache"
            p = await c.get("/public")
            assert "cache-control" not in p.headers

        shield_app = FastAPI()
        AraxysShield(shield_app, AraxysConfig(secret_key=SECRET))

        @shield_app.get("/x")
        async def x() -> dict[str, str]:
            return {"ok": "1"}

        transport2 = ASGITransport(app=shield_app)
        async with AsyncClient(
            transport=transport2, base_url="http://test"
        ) as c2:
            resp = await c2.get("/x")
            assert "content-security-policy" in resp.headers
            assert "permissions-policy" in resp.headers


# ── Integration / packaging ──────────────────────────────────────────────


class TestIntegrationRegressions:
    async def test_malware_middleware_preserves_multipart_and_blocks_eicar(
        self,
    ) -> None:
        from araxys.core.config import MalwareConfig

        app = FastAPI()

        @app.post("/upload")
        async def upload(file: UploadFile = File(...)) -> dict[str, str]:
            data = await file.read()
            return {"filename": file.filename or "", "data": data.decode()}

        app.add_middleware(
            MalwareMiddleware, config=MalwareConfig(enabled=True)
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            ok = await c.post(
                "/upload",
                files={"file": ("notes.txt", b"hello world", "text/plain")},
            )
            assert ok.status_code == 200
            assert ok.json() == {"filename": "notes.txt", "data": "hello world"}

            eicar = (
                b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
                b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            )
            bad = await c.post(
                "/upload",
                files={"file": ("eicar.txt", eicar, "text/plain")},
            )
            assert bad.status_code == 400

    def test_import_araxys_without_optional_extras(self) -> None:
        repo_src = str(Path(__file__).resolve().parents[1] / "src")
        code = (
            "import builtins\n"
            "_orig = builtins.__import__\n"
            "def blocked(name, *a, **k):\n"
            "    if name.split('.')[0] in {'redis', 'cbor2'}:\n"
            "        raise ImportError('blocked ' + name)\n"
            "    return _orig(name, *a, **k)\n"
            "builtins.__import__ = blocked\n"
            "import araxys\n"
            "print('ok')\n"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = repo_src + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "ok" in proc.stdout


# ── 0.14.2 retest regressions ────────────────────────────────────────────


class TestRetestRegressions:
    def test_xff_default_ignored_including_loopback_and_chains(self) -> None:
        # Default: forwarding headers are ignored entirely; peer identity only.
        for xff in (
            "203.0.113.9",
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "::ffff:127.0.0.1",
            "127.0.0.1, 203.0.113.9",
            "203.0.113.9, 127.0.0.1",
            "10.0.0.5, 127.0.0.1",
        ):
            req = _request(
                client_ip="127.0.0.1",
                headers={"x-forwarded-for": xff},
            )
            assert get_client_ip(req) == "127.0.0.1", xff
            assert get_client_ip(req, trusted_proxies=[]) == "127.0.0.1"

        # A private/loopback XFF chain never overrides a real peer either.
        req_private = _request(
            client_ip="192.168.1.5",
            headers={"x-forwarded-for": "127.0.0.1, 10.0.0.1"},
        )
        assert get_client_ip(req_private) == "192.168.1.5"

        # Even a rewritten-looking peer (port 0) is only ever that peer.
        rewritten = _request(
            client_ip="203.0.113.1",
            port=0,
            headers={"x-forwarded-for": "203.0.113.1"},
        )
        assert get_client_ip(rewritten) == "203.0.113.1"

        # Explicit opt-in parses the rightmost valid untrusted hop.
        req2 = _request(
            client_ip="127.0.0.1",
            headers={"x-forwarded-for": "1.1.1.1, bogus, 203.0.113.7"},
        )
        assert (
            get_client_ip(req2, trust_proxy_headers=True) == "203.0.113.7"
        )

    def test_trusted_proxy_parsing_has_no_value_based_shortcut(self) -> None:
        # Explicit trusted proxy config resolves correctly, including chains.
        for xff in (
            "203.0.113.5",
            "127.0.0.1, 203.0.113.5",
            "203.0.113.5, 127.0.0.1",
        ):
            req = _request(
                client_ip="127.0.0.1",
                headers={"x-forwarded-for": xff},
            )
            assert (
                get_client_ip(req, trusted_proxies=["127.0.0.1"])
                == "203.0.113.5"
            ), xff

        # Loopback/private values are not implicitly trusted as proxy hops.
        req = _request(
            client_ip="10.0.0.5",
            headers={"x-forwarded-for": "127.0.0.1, 203.0.113.7"},
        )
        assert (
            get_client_ip(req, trusted_proxies=["10.0.0.0/8"])
            == "203.0.113.7"
        )
        # Default config ignores the same chain regardless of value class.
        assert get_client_ip(req) == "10.0.0.5"

    async def test_loopback_xff_does_not_bypass_ban(self) -> None:
        app = FastAPI()
        shield = AraxysShield(app, AraxysConfig(secret_key=SECRET))

        @app.get("/healthz")
        async def healthz() -> dict[str, str]:
            return {"status": "ok"}

        await shield.rate_backend.ban("127.0.0.1", 60)  # type: ignore[attr-defined]
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r_none = await c.get("/healthz")
            r_loop = await c.get(
                "/healthz", headers={"X-Forwarded-For": "127.0.0.1"}
            )
            r_chain1 = await c.get(
                "/healthz",
                headers={"X-Forwarded-For": "127.0.0.1, 203.0.113.9"},
            )
            r_chain2 = await c.get(
                "/healthz",
                headers={"X-Forwarded-For": "203.0.113.9, 127.0.0.1"},
            )
            r_openapi = await c.get(
                "/openapi.json", headers={"X-Forwarded-For": "127.0.0.1"}
            )
        assert r_none.status_code == 403
        assert r_loop.status_code == 403
        assert r_chain1.status_code == 403
        assert r_chain2.status_code == 403
        assert r_openapi.status_code == 403

    async def test_loopback_xff_gets_no_separate_rate_bucket(self) -> None:
        async def run(sequence: list[dict[str, str]]) -> list[int]:
            backend = InMemoryBackend()
            app = FastAPI()

            @app.get("/data")
            async def data() -> dict[str, str]:
                return {"ok": "1"}

            app.add_middleware(
                RateLimitMiddleware,
                backend=backend,
                config=RateLimitConfig(
                    max_requests=1,
                    window_seconds=60,
                    ban_threshold=100,
                ),
            )
            transport = ASGITransport(app=app)
            async with AsyncClient(
                transport=transport, base_url="http://test"
            ) as c:
                statuses: list[int] = []
                for headers in sequence:
                    r = await c.get("/data", headers=headers)
                    statuses.append(r.status_code)
                return statuses

        assert await run(
            [
                {},
                {"X-Forwarded-For": "127.0.0.1"},
                {"X-Forwarded-For": "127.0.0.1, 203.0.113.9"},
            ]
        ) == [200, 429, 429]
        assert await run(
            [
                {"X-Forwarded-For": "203.0.113.9, 127.0.0.1"},
                {},
            ]
        ) == [200, 429]

    async def test_xff_default_does_not_evade_rate_limit_or_ban(self) -> None:
        backend = InMemoryBackend()
        app = FastAPI()

        @app.get("/data")
        async def data() -> dict[str, str]:
            return {"ok": "1"}

        app.add_middleware(
            RateLimitMiddleware,
            backend=backend,
            config=RateLimitConfig(
                max_requests=1,
                window_seconds=60,
                ban_threshold=1,
                ban_duration_seconds=30,
            ),
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r1 = await c.get(
                "/data", headers={"X-Forwarded-For": "203.0.113.10"}
            )
            r2 = await c.get(
                "/data", headers={"X-Forwarded-For": "203.0.113.11"}
            )
            r3 = await c.get(
                "/data", headers={"X-Forwarded-For": "203.0.113.12"}
            )
        assert r1.status_code == 200
        assert r2.status_code == 429
        assert r3.status_code == 429
        assert await backend.is_banned("127.0.0.1")
        assert not await backend.is_banned("203.0.113.10")

    async def test_xff_default_does_not_bypass_lockout(self) -> None:
        app = FastAPI()
        backend = InMemoryBruteForceBackend()

        @app.post("/login")
        async def login() -> JSONResponse:
            return JSONResponse(status_code=401, content={"detail": "no"})

        app.add_middleware(
            BruteForceMiddleware,
            config=BruteForceConfig(max_attempts=2, lockout_duration_seconds=60),
            backend=backend,
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            for xff in ("203.0.113.1", "203.0.113.2"):
                r = await c.post(
                    "/login",
                    json={"username": "victim"},
                    headers={"X-Forwarded-For": xff},
                )
                assert r.status_code == 401
            # Fresh XFF does not reset the lockout bucket.
            locked = await c.post(
                "/login",
                json={"username": "victim"},
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
            assert locked.status_code == 423

    async def test_trusted_proxy_xff_resolves_lockout_identity(self) -> None:
        app = FastAPI()
        backend = InMemoryBruteForceBackend()

        @app.post("/login")
        async def login() -> JSONResponse:
            return JSONResponse(status_code=401, content={"detail": "no"})

        app.add_middleware(
            BruteForceMiddleware,
            config=BruteForceConfig(max_attempts=1, lockout_duration_seconds=60),
            backend=backend,
            trusted_proxies=["127.0.0.1"],
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r1 = await c.post(
                "/login",
                json={"username": "u"},
                headers={"X-Forwarded-For": "198.51.100.1"},
            )
            assert r1.status_code == 401
            same_ip = await c.post(
                "/login",
                json={"username": "u"},
                headers={"X-Forwarded-For": "198.51.100.1"},
            )
            assert same_ip.status_code == 423
            other_ip = await c.post(
                "/login",
                json={"username": "u"},
                headers={"X-Forwarded-For": "198.51.100.2"},
            )
            assert other_ip.status_code == 401

    async def test_api_key_allowed_ips_respects_xff_trust_config(self) -> None:
        storage = InMemoryAPIKeyStorage()
        untrusted_mgr = APIKeyManager(storage)
        key = await untrusted_mgr.create_key(
            "alice", [Scope.READ], allowed_ips=["10.0.0.0/8"]
        )

        def make_app(manager: APIKeyManager) -> FastAPI:
            app = FastAPI()

            @app.get("/x")
            async def x(
                record: Any = Depends(
                    require_api_key(Scope.READ, manager=manager)
                ),
            ) -> dict[str, str]:
                return {"owner": record.owner}

            return app

        transport = ASGITransport(app=make_app(untrusted_mgr))
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            denied = await c.get(
                "/x",
                headers={
                    "X-API-Key": key.raw_key,
                    "X-Forwarded-For": "10.1.2.3",
                },
            )
            assert denied.status_code == 403

        trusted_mgr = APIKeyManager(
            InMemoryAPIKeyStorage(), trusted_proxies=["127.0.0.1"]
        )
        key2 = await trusted_mgr.create_key(
            "alice", [Scope.READ], allowed_ips=["10.0.0.0/8"]
        )
        transport2 = ASGITransport(app=make_app(trusted_mgr))
        async with AsyncClient(transport=transport2, base_url="http://test") as c:
            allowed = await c.get(
                "/x",
                headers={
                    "X-API-Key": key2.raw_key,
                    "X-Forwarded-For": "10.1.2.3",
                },
            )
            assert allowed.status_code == 200

    async def test_honeypot_ban_and_audit_ip_ignore_untrusted_xff(
        self, tmp_path: Path
    ) -> None:
        app = FastAPI()
        shield = AraxysShield(
            app,
            AraxysConfig(
                secret_key=SECRET,
                audit=AuditConfig(
                    encrypt=False, log_file=str(tmp_path / "a.log")
                ),
            ),
        )
        assert shield.audit_logger is not None
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            r = await c.get(
                "/.env", headers={"X-Forwarded-For": "203.0.113.77"}
            )
        assert r.status_code == 200  # fake trap response
        entries = shield.audit_logger.read_entries()
        trap_entries = [
            e for e in entries if e["event_type"] == "honeypot_triggered"
        ]
        assert trap_entries
        assert trap_entries[0]["ip_address"] == "127.0.0.1"
        assert await shield.rate_backend.is_banned("127.0.0.1")  # type: ignore[attr-defined]
        assert not await shield.rate_backend.is_banned("203.0.113.77")  # type: ignore[attr-defined]

    async def test_deep_json_rejected_before_parsing(self) -> None:
        body = ("[" * 1000 + "0" + "]" * 1000).encode()
        headers = {"Content-Type": "application/json"}

        app_prompt = FastAPI()

        @app_prompt.post("/x")
        async def x1() -> dict[str, str]:
            return {"ok": "1"}

        app_prompt.add_middleware(
            PromptInjectionMiddleware,
            config=PromptInjectionConfig(),
        )
        async with AsyncClient(
            transport=ASGITransport(app=app_prompt), base_url="http://test"
        ) as c:
            r1 = await c.post("/x", content=body, headers=headers)
            assert r1.status_code == 400

        app_san = FastAPI()

        @app_san.post("/x")
        async def x2() -> dict[str, str]:
            return {"ok": "1"}

        app_san.add_middleware(SanitizeMiddleware, config=SanitizeConfig())
        async with AsyncClient(
            transport=ASGITransport(app=app_san), base_url="http://test"
        ) as c:
            r2 = await c.post("/x", content=body, headers=headers)
            assert r2.status_code == 400

        app_shield = FastAPI()
        AraxysShield(
            app_shield,
            AraxysConfig(
                secret_key=SECRET,
                prompt_injection=PromptInjectionConfig(),
            ),
        )

        @app_shield.post("/x")
        async def x3() -> dict[str, str]:
            return {"ok": "1"}

        async with AsyncClient(
            transport=ASGITransport(app=app_shield), base_url="http://test"
        ) as c:
            r3 = await c.post("/x", content=body, headers=headers)
            assert r3.status_code == 400

    async def test_malformed_origin_returns_400_not_500(self) -> None:
        app = FastAPI()

        @app.get("/healthz")
        async def health() -> dict[str, str]:
            return {"status": "ok"}

        app.add_middleware(
            CORSMiddleware,
            cors_config=CORSConfig(
                allow_origins=["http://127.0.0.1:8010"],
                allow_methods=["GET", "OPTIONS"],
            ),
        )
        malformed = [
            "http://127.0.0.1:8010.evil.example",
            "http://127.0.0.1:8010:80",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:8010%2f.evil.example",
            "http://[::1",
        ]
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            ok = await c.get(
                "/healthz", headers={"Origin": "http://127.0.0.1:8010"}
            )
            assert ok.status_code == 200
            assert (
                ok.headers.get("access-control-allow-origin")
                == "http://127.0.0.1:8010"
            )
            for origin in malformed:
                r = await c.get("/healthz", headers={"Origin": origin})
                assert r.status_code == 400, origin
                assert "access-control-allow-origin" not in r.headers

    def test_magic_bytes_mz_benign_text_vs_executable(self) -> None:
        assert (
            detect_magic_bytes_mismatch(
                b"MZ is a common abbreviation in engineering.\n",
                filename="mz1.txt",
            )
            is None
        )
        assert (
            detect_magic_bytes_mismatch(b"MZ\n", filename="mz2.txt") is None
        )
        assert (
            detect_magic_bytes_mismatch(
                b"mz is lowercase prose", filename="mz3.txt"
            )
            is None
        )
        assert (
            detect_magic_bytes_mismatch(
                b"MZ\x90\x00", filename="mz4.txt"
            )
            is not None
        )
        assert (
            detect_magic_bytes_mismatch(
                b"mz\x90\x00\x03", filename="mz5.txt"
            )
            is not None
        )
        pe = bytearray(b"MZ" + b"\x00" * 100)
        pe[0x3C:0x40] = b"PE\x00\x00"
        assert (
            detect_magic_bytes_mismatch(bytes(pe), filename="mz6.txt")
            is not None
        )

    async def test_malware_middleware_mz_text_allowed_binary_blocked(
        self,
    ) -> None:
        from araxys.core.config import MalwareConfig

        app = FastAPI()

        @app.post("/upload")
        async def upload(file: UploadFile = File(...)) -> dict[str, str]:
            data = await file.read()
            return {"data": data.decode("utf-8", "replace")}

        app.add_middleware(
            MalwareMiddleware, config=MalwareConfig(enabled=True)
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            benign = await c.post(
                "/upload",
                files={
                    "file": (
                        "mz1.txt",
                        b"MZ is a common abbreviation.\n",
                        "text/plain",
                    )
                },
            )
            assert benign.status_code == 200
            binary = await c.post(
                "/upload",
                files={
                    "file": ("mz2.txt", b"MZ\x90\x00", "text/plain")
                },
            )
            assert binary.status_code == 400

    async def test_query_params_sqli_blocked_and_benign_punctuation_allowed(
        self,
    ) -> None:
        app = FastAPI()

        @app.get("/notes")
        async def notes() -> dict[str, str]:
            return {"ok": "1"}

        @app.post("/notes")
        async def create_note() -> dict[str, str]:
            return {"ok": "1"}

        @app.post("/login")
        async def login() -> dict[str, str]:
            return {"ok": "1"}

        app.add_middleware(
            SanitizeMiddleware,
            config=SanitizeConfig(
                check_command_injection=True,
                block_sqli=True,
            ),
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as c:
            for payload in (
                "' OR '1'='1",
                "' OR 1=1--",
                "hello' UNION SELECT 1,2,3--",
                "' AND 1=randomblob(500000000)--",
            ):
                r = await c.get("/notes", params={"q": payload})
                assert r.status_code == 400, payload
            r_tag = await c.get("/notes", params={"tag": "a' UNION SELECT 1--"})
            assert r_tag.status_code == 400

            # Benign punctuation must not trip SQLi/shell false positives.
            for benign in ("don't", "long--dash", "x=1; y=2"):
                r = await c.get("/notes", params={"q": benign})
                assert r.status_code == 200, benign
            body = {"title": "a;b", "body": "x; y"}
            assert (await c.post("/notes", json=body)).status_code == 200
            body2 = {"title": "long--dash", "body": "a -- b"}
            assert (await c.post("/notes", json=body2)).status_code == 200
            login_resp = await c.post(
                "/login", json={"username": "u", "password": "a--b"}
            )
            assert login_resp.status_code == 200
            assert (
                await c.post(
                    "/login",
                    json={"username": "u", "password": "x=1; y=2"},
                )
            ).status_code == 200
            # Real shell/SQLi attempts still blocked
            assert (
                await c.post(
                    "/login", json={"username": "u", "password": "foo;id"}
                )
            ).status_code == 400
            assert (
                await c.post(
                    "/login",
                    json={"username": "u", "password": "' OR 1=1--"},
                )
            ).status_code == 400
