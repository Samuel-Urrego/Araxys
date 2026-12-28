# Module reference (v0.14.3)

Detailed behaviour of every module shipped in `src/araxys/`, with the defaults that matter.
For every configuration field see [configuration.md](configuration.md); for the threat model,
cryptography and known gaps see [security.md](security.md).

## Contents

- [Middleware chain](#middleware-chain)
- [Request protection](#request-protection): CORS, IP access, CSRF, secure headers, headers audit, rate limiting, honeypots, sanitization, XXE, malware scanning, prompt injection, GraphQL
- [Identity & accounts](#identity--accounts): JWT, API keys, MFA, OAuth2/OIDC, RBAC, WebAuthn, sessions, brute force & password policy, account enumeration prevention
- [Audit, events & operations](#audit-events--operations): audit logging, webhooks + DLQ, Prometheus, OpenTelemetry, admin API, CLI, DB security, secrets rotation, threat intelligence, AWS WAF bridge
- [Project layout](#project-layout)

---

## Middleware chain

`AraxysShield` registers middleware inner-first because Starlette runs the most recently
added middleware first. Effective order in v0.14.3:

```
CORS → Headers Audit → Secure Headers → CSRF → Telemetry → Rate Limit → Brute Force
     → IP Access → Account Protection → Honeypot → Malware → GraphQL → Prompt Injection
     → XXE → Sanitize → route handler (+ Depends)
```

`AraxysShield(app, config)` exposes the shared components on the instance: `audit_logger`,
`api_key_manager`, `jwt_manager`, `event_bus`, `csrf_handler`, `password_policy`,
`mfa_manager`, `webauthn_manager`, plus properties `db_pool`, `db_auditor`, `rate_backend`
and `session_manager`. `await shield.shutdown()` stops background tasks.

---

## Request protection

### CORS policy

- Always registered, even with default config.
- Per-origin allowlist with exact match and `*`; scheme-qualified single-label globs
  (`https://*.example.com`); empty `allow_origins` denies all cross-origin
  traffic (fail-closed); `Origin: null` is rejected by default.
- Handles `OPTIONS` preflight, `Access-Control-Allow-*`, `Expose-Headers`, `Max-Age`.

```python
config = AraxysConfig(
    secret_key="...",
    cors={"allow_origins": ["https://app.example.com"], "allow_methods": ["GET", "POST", "PUT"]},
)
```

### IP access control

- Modes: `allow` (default-deny), `block` (default-allow), `hybrid`; CIDR support for IPv4 and
  IPv6.
- `X-Forwarded-For` is honoured only when the direct peer is in `trusted_proxies` or
  `trust_proxy_headers=True`; it is walked from the right (first untrusted valid hop).
  Default ignores all forwarding headers for rate limits, bans, lockouts, API-key IP ACLs,
  honeypot and audit IP. Disable uvicorn proxy headers for direct exposure.
- Backends: in-memory or Redis (`ip_control.redis_url`, or the shared pool from
  `db_security`). Blocked requests get `403`.

```python
config = AraxysConfig(
    secret_key="...",
    ip_control={"enabled": True, "mode": "allow", "allowlist": ["10.0.1.0/24", "192.168.1.100"]},
)
```

### CSRF protection

- Double-submit cookie pattern, constant-time comparison via `secrets.compare_digest`.
- Two modes: automatic ASGI middleware (`csrf={"enabled": True}`) for state-changing methods,
  or per-route `Depends(csrf_protected(CSRFConfig()))`.
- Configurable expiry (default 1 h), cookie name (`csrf_token`), header name
  (`X-CSRF-Token`), `SameSite=strict`, `Secure` cookie, path exclusions and safe methods.

```python
from fastapi import Depends
from araxys import CSRFConfig
from araxys.csrf.dependencies import csrf_protected

@app.post("/submit", dependencies=[Depends(csrf_protected(CSRFConfig()))])
async def submit_form():
    return {"status": "ok"}
```

### Secure headers

| Header | Default |
|---|---|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Cross-Origin-Embedder-Policy` | unset (`coep` accepts e.g. `require-corp`) |
| `Content-Security-Policy` | unset unless `content_security_policy` or `csp_directives` is set |
| `Permissions-Policy` | unset unless configured |
| `Server` | removed (`hide_server=True`) |

`X-XSS-Protection` is intentionally not enabled (modern browsers ignore it; the legacy
`0` value only disables old filters in obsolete browsers).

### Security headers audit

- Sampling middleware (`headers_audit`) checks nine OWASP response headers: HSTS, CSP,
  X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, COEP
  and X-XSS-Protection legacy presence.
- Emits `header_audit_warning` / `header_audit_fail` to the event bus.
- CLI: `araxys audit-headers check <url>` with a Rich table or JSON output.

### Rate limiting

- Fixed or sliding-window counter per IP + endpoint; optional per-user and per-API-key
  counters, plus per-path limits (`path_limits`).
- `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`,
  `X-RateLimit-Window` headers on responses; `429` JSON body with `retry_after`.
- Escalating bans: `ban_threshold` violations trigger a ban that grows by
  `escalation_multiplier` up to `max_ban_duration_seconds`.
- Default excluded paths: `/docs`, `/redoc`, `/openapi.json`, `/healthz`.
- Backend: in-memory or Redis (`redis_url` / `db_security` pool).

### Honeypot endpoints

- Registers fake routes (defaults: `/admin/config`, `/wp-admin`, `/wp-login.php`, `/.env`,
  `/.git/config`, `/phpmyadmin`, `/server-status`).
- Trap responses return `200` with fake content so scanners are not alerted, then the IP is
  banned in the rate-limit backend for `ban_duration_seconds` (default 3600 s). Later requests
  from that IP receive `429` until expiry.
- Emits `honeypot_triggered` and writes an audit entry.

### Payload sanitization

- **25 SQL injection regex patterns** (`SQLI_PATTERNS`): UNION, DROP, blind and time-based
  payloads, comment tricks, etc. → request blocked with `400`.
- **9 XSS patterns** plus dangerous tags/attributes; XSS is stripped with `bleach` rather
  than blocking.
- Recursive scan of JSON bodies, form fields, query parameters and headers up to
  `max_depth`; bodies larger than `max_body_bytes` (10 MB) get `413`.
- Optional NoSQL (`$where`, `$gt`), command-injection and path-traversal checks are off by
  default; `exclude_paths` skips upload endpoints.

### XXE protection

- Regex + heuristics over XML bodies: `DOCTYPE`, `ENTITY`, `SYSTEM`, parameter entities and
  entity-expansion ("billion laughs" / quadratic blowup) detection.
- ASGI middleware (`XXEMiddleware`) for XML content types, or per-endpoint `Depends(xxe_guard(...))`.
- stdlib-only scanner; `defusedxml` is an optional extra (`araxys[xxe]`).
- Emits `xxe_detected`, returns `400`.

### Malware scan (file uploads)

- Heuristic, stdlib-only detectors: magic bytes vs extension, MIME/content mismatch, ZIP and
  TAR archive bombs (compression ratio, depth, member count, uncompressed size), Office VBA
  macros, double extensions (e.g. `invoice.pdf.exe`), path traversal in filenames, declared
  size mismatch, optional polyglot detection (off by default).
- Rejections return `400`; `excluded_paths` / `excluded_content_types` bypass scanning.
- Requires the `malware` config block; file size cap 10 MB by default.

### Prompt injection detection

- Heuristic detectors: direct instruction injection, jailbreak (e.g. DAN-style), delimiter
  escape, zero-width characters, homoglyphs (Cyrillic in Latin words), scored against
  `threshold` (default `0.0` = any match flags).
- Reads query params, JSON bodies, form fields and multipart uploads without mutating them;
  returns `400` on detection.
- File scanning (`file_scanning`): metadata (EXIF, PDF info, Office properties) and
  hidden/invisible text in JPEG, PNG, TIFF, WebP, PDF, DOCX, PPTX, XLSX.
- Guard dependency `PromptInjectionGuard` for targeted use.

### GraphQL security

- Four validators built on the `graphql-core` AST: max depth, max breadth, cost budget,
  introspection toggle.
- ASGI middleware intercepts GraphQL POSTs, returns GraphQL-formatted errors and emits
  `graphql_blocked`. `graphql-core` is a core dependency; `araxys[graphql]` adds
  `strawberry-graphql`.

---

## Identity & accounts

### JWT authentication

- Algorithms: HS256 (default, from `secret_key`), RS256, ES256 (PEM string or file path).
- Access + refresh token pairs following OAuth2 practice; refresh tokens carry a JTI and are
  blacklisted on rotation. Reusing a rotated refresh token is rejected (`401`) — replay
  detection. Defaults: access 30 min, refresh 7 days.
- Scope embedding (`read`, `write`, `admin`), configurable `issuer`, `audience`, clock-skew
  `leeway_seconds`.
- JWKS endpoint generation from the public key (`jwks_enabled`, `create_jwks_router`).
- Optional token binding: access + refresh tokens bound to client IP + User-Agent
  (`token_binding`, fail-closed when the claim is missing).
- Rotation preserves family and binding; scope changes can only narrow; logout/rotation/
  reuse revokes the whole family including access tokens. `validate_token()` and
  `require_jwt()`/admin/DLQ enforce revocation.
- Storage: in-memory or Redis (`redis_url` / `db_security` pool).

```python
import asyncio
from araxys import AraxysConfig, AraxysShield, Scope

shield = AraxysShield(app, AraxysConfig(secret_key="..."))

async def demo():
    pair = await shield.jwt_manager.create_token_pair(
        subject="user-123", scopes=[Scope.READ, Scope.WRITE]
    )
    payload = shield.jwt_manager.decode_token(pair.access_token, expected_type="access")
    new_pair = await shield.jwt_manager.rotate_tokens(pair.refresh_token)
    return payload, new_pair
```

> **Fixed in v0.14.1:** `require_jwt()` is directly injectable and enforces revocation,
> token binding and scopes. `decode_token()` remains a synchronous signature/claims helper;
> use `validate_token()` or the dependency when revocation matters.

### API keys

- Generated with `secrets.token_urlsafe` (256-bit entropy), stored as SHA-256 hashes; the raw
  key is returned only once (`APIKeyResponse.raw_key`).
- Lookup by an 8-character prefix (collisions stored side-by-side and verified by full hash);
  scopes `read`, `write`, `admin`; optional TTL, label, `allowed_ips` (enforced fail-closed
  using the resolved client IP), and `key_type` (`secret` / `public`).
- `require_api_key(*scopes, manager=shield.api_key_manager, trusted_proxies=[...])`
  dependency reads `X-API-Key` and passes the client IP for `allowed_ips`.
- Pluggable `APIKeyStorage` protocol; in-memory or Redis built in.

```python
from fastapi import Depends
from araxys import Scope
from araxys.api_keys.dependencies import require_api_key
from araxys.api_keys.models import APIKeyRecord

@app.get("/data")
async def get_data(
    key: APIKeyRecord = Depends(require_api_key(Scope.READ, manager=shield.api_key_manager)),
):
    return {"data": "protected", "owner": key.owner}
```

Create keys with `await shield.api_key_manager.create_key(owner=..., scopes=[Scope.READ], ttl_days=90)`
or via the CLI (`araxys keys create --owner service-a --scopes read,write --ttl 90`).

### MFA / TOTP

- RFC 6238 TOTP generation and verification: 6 or 8 digits, 30 s period, ±1 step window,
  configurable issuer.
- One-time recovery codes (default 8 × 16 bytes of entropy). `shield.mfa_manager` when
  `mfa={"enabled": True}`.

### OAuth2 / OIDC

- Authorization Code + PKCE flow, state store, multi-provider router with built-in providers
  (`araxys.oauth.providers`).
- OIDC Discovery (RFC 8414): async `OIDCDiscoveryClient` fetches
  `/.well-known/openid-configuration`, validates `OIDCProviderMetadata` (issuer,
  authorization_endpoint, token_endpoint, jwks_uri), caches by issuer with TTL (default 300 s),
  `verify_ssl=True`, raises `OIDCDiscoveryError` on timeout / invalid JSON / missing fields.
- `OAuth2Provider.from_issuer(...)` builds a provider from discovery.

### RBAC

- `Permission` and `Role` models with a resource:action permission model; `RBACManager`
  handles role assignment and permission checks.

### WebAuthn / passkeys

- FIDO2 registration and authentication ceremonies; COSE key parsing for EC2 and RSA keys;
  attestation verification for `none` and `packed` formats.
- `CredentialStore` protocol with in-memory and Redis stores; `ChallengeStore` with TTL;
  `RelyingPartyConfig` from `webauthn` config. Requires `cbor2` (`araxys[webauthn]`).

### Sessions

- Server-side sessions with max concurrent sessions per user (oldest auto-revoked), absolute
  TTL, optional idle timeout, `touch_session()`, listing/revocation and a background cleanup
  loop. Emits `session_created` / `session_revoked` / `session_idle_timeout`.

### Brute force & password policy

- Attempt tracking per normalized identifier (`identifier_field`, default `username`) on
  configured `protected_paths` only; atomic pre-reservation prevents concurrent bypass;
  lockout after `max_attempts` (default 5) for `lockout_duration_seconds` (default 900 s)
  → `423 Locked`; keyed by username + client IP by default (`lockout_scope`); auto-reset on
  success; optional progressive delays (1 s, 2 s, 4 s, …); attempt TTL 3600 s.
- Password policy: length 8–128, upper, lower, digit, special (all configurable on
  `PasswordPolicyConfig`); optional HIBP check via k-anonymity, with `hibp_fail_closed`.
- Use the validator directly in handlers:

```python
from araxys.brute_force.password_policy import PasswordPolicy, PasswordPolicyConfig

policy = PasswordPolicy(PasswordPolicyConfig())
errors = policy.validate(password)  # [] when valid
```

> **Still true in v0.14.3:** `password_policy_dependency()` is not injectable with FastAPI
> 0.136.1; call `PasswordPolicy(...).validate(password)` from the handler
> (see [security.md §4](security.md#4-limitations-and-known-gaps-v0143)).

### Account enumeration prevention (v0.13)

- Unified error messages for login / API-key / MFA failures, randomized timing jitter, a
  minimum response-time floor, and constant-time fake-hash lookups for unknown API keys.
- Sliding-window detection of repeated `401`s from one IP emits
  `account_enumeration_detected` and audit entries.
- `AccountProtectionMiddleware` only rewrites responses for `enumeration_paths`
  (default `/auth/*`, `/login`, `/register`, `/api/login`).

---

## Audit, events & operations

### Encrypted audit logging

- Enabled by default. Pipeline: PII masking (file + structlog) → keyed HMAC-SHA256 hash
  chain with persisted `<log_file>.head` anchor → one HKDF-derived key → AES-256-GCM (fresh
  12-byte nonce) → `v2:` base64(nonce ‖ ciphertext ‖ tag) → log file. Optional rotation,
  aiofiles async writes, and HTTP log shipping. Legacy PBKDF2 entries remain decryptable.
- **The file writer is the encrypted path.** structlog output and `log_shipping` receive the
  masked record in plaintext. Details and limits: [security.md](security.md#3-audit-log-cryptography).

### Security event webhooks

- `SecurityEventBus` async pub/sub (30 event types in `SecurityEventType`, including
  `rate_limit_exceeded`, `honeypot_triggered`, `ip_blocked`, `csrf_validation_failed`,
  `brute_force_lockout`, `sanitize_blocked`, `xxe_detected`, `account_enumeration_detected`,
  `graphql_blocked`, `threat_intel_match`, `secret_rotated`, `audit_tamper_detected`).
- Per-event-type URL lists, HMAC-SHA256 signed payloads, retries after 1 s / 2 s / 4 s,
  fire-and-forget delivery with an SSRF guard.
- Optional dead-letter queue (Redis): failed deliveries are retained and retried by
  `DLQConsumer`; DLQ admin routes list/inspect/replay/purge.

### Prometheus metrics

- Opt-in (`metrics={"enabled": True}`, needs `araxys[prometheus]`); mounts `/metrics`
  (configurable `path`), optionally protected by `auth_token` via
  `Authorization: Bearer` only (constant-time compare; `?token=` was removed in 0.14.1).
- Nine counters + one `middleware_duration` histogram; subscribes to the event bus.

### OpenTelemetry

- Opt-in (`telemetry={"enabled": True}`, needs `araxys[opentelemetry]`); graceful no-op when
  the SDK is missing. `araxys_span()` helper and auto-spanning HTTP middleware; configurable
  `service_name`, OTLP endpoint, sample rate.

### Admin API

`araxys.admin.router` provides JSON endpoints (mount it behind your own authentication):

| Method | Path |
|---|---|
| `GET` | `/health` |
| `GET` | `/sessions` · `DELETE /sessions/{session_id}` |
| `GET` | `/ips/blocked` · `DELETE /ips/blocked/{ip}` |
| `GET` | `/api-keys` · `POST /api-keys/{prefix}/rotate` |
| `GET` | `/rate-limit/stats` |
| `POST` | `/secrets/rotate` · `GET /secrets/status` |

### CLI

Installed as the `araxys` console script (Typer + Rich). Storage is configured with
`ARAXYS_REDIS_URL`; on legacy Windows consoles set `PYTHONIOENCODING=utf-8` so Rich emoji
render.

```bash
araxys keys create --owner "service-a" --scopes "read,write" --ttl 90
araxys keys list
araxys keys revoke <prefix>
araxys audit-headers check https://example.com
araxys threat-intel refresh | stats | purge | feeds
araxys waf generate | apply
araxys secrets rotate [--target NAME]
araxys secrets status
```

### Database security

- Redis connection pools: standalone, Sentinel and Cluster modes with health checks, leak
  detection and reconnect logic; optional PostgreSQL async pool (`asyncpg`).
- TLS to Redis with CA cert and SHA-256 certificate pinning.
- Secret resolver chain: environment → HashiCorp Vault (`hvac`) → AWS Secrets Manager
  (`boto3`), with `fail_closed` option.
- Query auditor (slow-query threshold) and SQL parameterization validation
  (`warn` / `block`).

### Dynamic secrets rotation (v0.14)

- `SecretsRotationScheduler` periodically re-resolves secrets through the resolver chain and
  hot-swaps Redis pools after a `PING` validates the new URL.
- Emits `secret_rotating`, `secret_rotated`, `secret_rotation_failed`.
- Admin endpoints `POST /admin/secrets/rotate`, `GET /admin/secrets/status`; CLI
  `araxys secrets rotate|status`.

### Threat intelligence feeds (v0.14)

- Eight sources: FireHOL levels 1–3, Spamhaus DROP and EDROP, Blocklist.de, AbuseIPDB (API
  key), AlienVault OTX.
- `IPResolver` deduplicates across feeds, excludes CIDRs, tracks TTLs with eviction and syncs
  to the IP-access backend; background scheduler fetches feeds on staggered intervals.
- Emits `threat_intel_loaded` / `threat_intel_match`.

### AWS WAF bridge (v0.14)

- `SchemaReader` + `WafRuleGenerator` turn an OpenAPI document into IP sets, regex pattern
  sets, rule groups and Web ACL JSON; `WafClient` applies them with `boto3`.
- `WafEscalationSubscriber` promotes repeat offenders (multi-strike window) to an AWS WAF IP
  set, with TTL eviction and dry-run mode. Needs `araxys[aws_waf]`.
- CLI: `araxys waf generate|apply`.

---

## Project layout

```
src/araxys/
├── core/               # AraxysConfig, exceptions, shared types (Scope, AuditEntry, events)
├── shield.py           # AraxysShield orchestrator, backend factories, shutdown()
├── cli.py              # Typer CLI
├── cors/  csrf/  ip_access/  honeypot/  rate_limit/  brute_force/  sanitize/  xxe/
├── malware/  prompt_injection/  graphql/  headers/  account_protection/  oidc/
├── jwt_auth/  api_keys/  mfa/  oauth/  rbac/  webauthn/  sessions/
├── audit/              # encryption.py, logger.py, writer.py, shipping.py, masking.py
├── webhooks/           # emitter, delivery, dlq, dlq_routes
├── metrics/  telemetry/  admin/  db_security/  threat_intel/  waf/
├── websocket/          # placeholder config stub (not wired into the shield)
```

Tests live in `tests/` (2,024 tests on v0.14.3). The historical README is archived at
[`archive/README-v0.14.0-original.md`](archive/README-v0.14.0-original.md).
