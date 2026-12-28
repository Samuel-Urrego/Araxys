<p align="center">
  <img src="assets/araxyslogo.png" alt="Araxys" width="380">
</p>

<h3 align="center">Plug &amp; play security for FastAPI — one shield, every layer.</h3>

<p align="center">
  Rate limiting · honeypots · JWT &amp; API keys · MFA · OAuth2/OIDC · RBAC · passkeys · CSRF · CORS ·
  XXE · malware &amp; prompt-injection scanning · GraphQL limits · AES-256-GCM encrypted audit log
</p>

<p align="center">
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/version-0.14.3-2563eb?style=flat-square" alt="Version 0.14.3"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e?style=flat-square" alt="MIT License"></a>
  <a href="#testing"><img src="https://img.shields.io/badge/tests-2024%20passing-16a34a?style=flat-square" alt="2024 tests passing"></a>
  <a href="docs/security.md"><img src="https://img.shields.io/badge/audit-AES--256--GCM%20%2B%20hash%20chain-dc2626?style=flat-square" alt="AES-256-GCM encrypted audit log"></a>
  <a href="docs/configuration.md"><img src="https://img.shields.io/badge/Redis-optional-dc382d?style=flat-square&logo=redis&logoColor=white" alt="Redis optional"></a>
</p>

https://github.com/user-attachments/assets/94f61485-63be-4cb4-9338-0e33e1a8e199

<p align="center">
  <sub><strong>Araxys in 14 seconds</strong> · <a href="docs/media/araxys-overview.mp4">backup MP4</a> · <a href="docs/media/araxys-overview.png">poster</a> · <a href="docs/media/src/overview/">HyperFrames recipe</a> · silent, 1280×720</sub>
</p>

```python
from fastapi import FastAPI
from araxys import AraxysConfig, AraxysShield

app = FastAPI()
shield = AraxysShield(app, AraxysConfig(secret_key="replace-with-openssl-rand-hex-32!"))
```

Araxys wraps a FastAPI app in an ordered middleware pipeline and exposes its identity,
policy and observability managers as attributes on `shield`. No base classes, no route
rewrites, no required Redis — and progressively more guards when you switch them on.

> **Verified against v0.14.3 source and locked deps** (Python 3.11.16, FastAPI 0.136.1,
> Starlette 1.0.0, Pydantic 2.13.4). Every code sample on this page was executed against
> the package; the sample caveats are in [Limitations](#security-notes--limitations).

---

## Why Araxys

Most FastAPI apps are exposed to the same handful of low-effort attacks long before anyone
writes a bespoke mitigation: scanners walking into `/.env`, credential floods on `/login`,
injection payloads in JSON bodies, and audit trails that are either missing or stored in
plaintext. Araxys bundles those controls behind one config object so the protection is
present on day one and can be tuned per route later.

| Threat | What Araxys does about it | Default |
|---|---|---|
| Request floods & abusive IPs | Fixed/sliding-window rate limits with escalating bans (`429`), optional IP allow/block CIDRs | On |
| Scanners probing admin paths | Honeypot traps answer a fake `200`, then ban the IP (`429` afterwards) | On |
| SQL injection / XSS / oversized bodies | 23 SQLi patterns block with `400`; 9 XSS patterns stripped with bleach; 10 MB body cap (`413`) | On |
| Insecure browser responses | HSTS, `X-Frame-Options: DENY`, `nosniff`, COOP/CORP, referrer policy, `Server` hidden | On |
| Tampering with security logs | Per-entry AES-256-GCM + SHA-256 hash chain, PII masking before writes | On (file output needs `log_file`) |
| Cross-origin abuse | Explicit CORS allowlist, fail-closed on empty origins, denies `Origin: null` | On |
| Credential stuffing / lockouts | Brute-force lockout (`423`), password policy, optional HIBP check, account-enumeration masking | Opt-in |
| XXE, malicious uploads, prompt injection, GraphQL abuse | XML DTD/entity scan, heuristic upload scan, LLM prompt-injection detectors, depth/breadth/cost/introspection limits | Opt-in |
| Stolen tokens & CSRF | Rotating refresh tokens with JTI blacklist, scoped hashed API keys, optional token binding, double-submit CSRF | Build with managers / opt-in |

---

## Feature matrix

| Area | What you get | Enable with |
|---|---|---|
| **Request pipeline** | CORS, secure headers, headers audit, CSRF middleware, telemetry, rate limit, brute force, IP access, account protection, honeypot, malware, GraphQL, prompt injection, XXE, sanitize | Config blocks; several on by default |
| **Authentication** | JWT HS256/RS256/ES256, JWKS endpoint, rotating refresh tokens; API keys (SHA-256-hashed, scoped); MFA/TOTP + recovery codes; OAuth2 PKCE + OIDC discovery; WebAuthn/passkeys; RBAC; sessions | `shield.jwt_manager`, `shield.api_key_manager`, `mfa`, `webauthn`, `oauth`, `rbac`, `session` |
| **Input defense** | SQLi/XSS sanitization, NoSQL/command/path-traversal checks, XXE protection, malware upload scan, prompt-injection + file metadata scan, GraphQL limits | `sanitize`, `xxe`, `malware`, `prompt_injection`, `graphql_security` |
| **Audit & events** | AES-256-GCM encrypted audit log, PII masking, hash chain, log rotation/shipping, security event bus, signed webhooks with retry + DLQ, Prometheus `/metrics`, OpenTelemetry spans | `audit`, `webhooks`, `metrics`, `telemetry` |
| **Infrastructure** | Redis pools (standalone/Sentinel/Cluster) + Postgres pool, TLS cert pinning, env→Vault→AWS secret resolution, SQL query auditing, dynamic secrets rotation, 8 threat-intel feeds, AWS WAF bridge, Admin API, `araxys` CLI | `db_security`, `threat_intel`, `aws_waf` + `waf_escalation`, `rotation` |

Full per-module details: [`docs/modules.md`](docs/modules.md).

---

## Quickstart

### 1. Install

```bash
# Core install — `import araxys` works with no optional extras (fixed in 0.14.1)
pip install araxys

# Optional extras only when you use those features
pip install "araxys[redis]"        # shared rate-limit/API-key/JWT/session backends
pip install "araxys[webauthn]"     # passkeys (cbor2)
```

> **v0.14.1 packaging fix:** optional modules are imported lazily, so a bare
> `pip install araxys` no longer fails on `cbor2`/`redis`. Using Redis pools still requires
> the `redis` extra and WebAuthn requires `cbor2`.

### 2. Protect the app

```python
from fastapi import FastAPI
from araxys import AraxysConfig, AraxysShield

app = FastAPI()

@app.get("/")
async def root():
    return {"ok": True}

shield = AraxysShield(
    app,
    AraxysConfig(
        secret_key="replace-with-openssl-rand-hex-32!",  # >= 32 chars, required
        # redis_url="redis://localhost:6379",            # shared state for multi-worker deployments
        rate_limit={"max_requests": 100, "window_seconds": 60},
        honeypot={"paths": ["/admin/config", "/.env"]},
        audit={"encrypt": True, "log_file": "audit.log"},
    ),
)
```

With just that, every request passes through CORS → secure headers → rate limiting →
honeypot → payload sanitization → audit, and responses carry `X-RateLimit-*` headers. A
request to `/.env` receives a fake `200`; further requests from that IP get `429` until the
honeypot ban expires (1 hour by default).

### 3. Add authentication when you need it

**API key** — create once, send in `X-API-Key`:

```python
from fastapi import Depends
from araxys import AraxysConfig, AraxysShield, Scope
from araxys.api_keys.dependencies import require_api_key
from araxys.api_keys.models import APIKeyRecord

shield = AraxysShield(app, AraxysConfig(secret_key="replace-with-openssl-rand-hex-32!"))

@app.post("/keys")
async def create_key():
    key = await shield.api_key_manager.create_key(
        owner="service-a", scopes=[Scope.READ, Scope.WRITE], ttl_days=90
    )
    return {"raw_key": key.raw_key}  # shown only once

@app.get("/data")
async def get_data(
    key: APIKeyRecord = Depends(require_api_key(Scope.READ, manager=shield.api_key_manager)),
):
    return {"data": "protected", "owner": key.owner}
```

**JWT** — issue and rotate token pairs with `shield.jwt_manager`:

```python
from araxys import Scope

pair = await shield.jwt_manager.create_token_pair(
    subject="user-123", scopes=[Scope.READ, Scope.WRITE]
)
payload = shield.jwt_manager.decode_token(pair.access_token, expected_type="access")
new_pair = await shield.jwt_manager.rotate_tokens(pair.refresh_token)  # old refresh token is revoked
```

`require_jwt(Scope.READ, jwt_manager=shield.jwt_manager)` is directly injectable with FastAPI
in 0.14.1. Use `await shield.jwt_manager.validate_token(token)` (or the dependency) when you
need revocation enforced; `decode_token()` remains a synchronous signature/claims helper.

> **v0.14.1 security changes:** access tokens are revoked with their refresh family on
> logout/rotation/reuse detection; rotation preserves `bind`/`family` and can only narrow
> scopes; when `token_binding=True` a token without a valid `bind` claim is rejected
> (fail-closed).

---

## Architecture

<p align="center">
  <a href="docs/architecture.svg"><img src="docs/architecture.svg" alt="Araxys architecture: request pipeline through 15 middleware layers to the FastAPI app, plus the encrypted audit pipeline" width="100%"></a>
</p>

**Request order** (outermost → innermost, as registered by `AraxysShield`):

```
CORS → Headers Audit → Secure Headers → CSRF → Telemetry → Rate Limit → Brute Force
     → IP Access → Account Protection → Honeypot → Malware → GraphQL → Prompt Injection
     → XXE → Sanitize → FastAPI route (+ Depends: JWT, API keys, WebAuthn, MFA, RBAC)
```

Any layer can short-circuit before your handler runs: `429` rate limit/ban, `423` brute-force
lockout, `403` IP/CSRF, `400` sanitize/malware/GraphQL/prompt-injection/XXE, `413` oversized
body. The editable diagram is [`docs/architecture.svg`](docs/architecture.svg).

---

## Configuration

All settings are Pydantic Settings fields with the `ARAXYS_` environment prefix and `__` for
nested keys:

```bash
export ARAXYS_SECRET_KEY="$(openssl rand -hex 32)"
export ARAXYS_REDIS_URL="redis://localhost:6379"
export ARAXYS_CORS__ALLOW_ORIGINS='["https://myapp.com"]'
export ARAXYS_METRICS__ENABLED="true"
```

Or build the config in Python:

```python
from araxys import AraxysConfig, CORSConfig, HoneypotConfig, RateLimitConfig

config = AraxysConfig(
    secret_key="...",
    cors=CORSConfig(allow_origins=["https://app.example.com"]),
    ip_control={"enabled": True, "mode": "block", "blocklist": ["10.0.0.0/8"]},
    rate_limit=RateLimitConfig(
        max_requests=200, window_seconds=120,
        ban_threshold=10, ban_duration_seconds=600, escalation_multiplier=3.0,
    ),
    honeypot=HoneypotConfig(paths=["/admin", "/wp-login.php", "/.git/config"]),
    brute_force={"enabled": True, "max_attempts": 5},
    csrf={"enabled": True},
    secure_headers={"enabled": True},
    sanitize={"enabled": True},
    audit={"encrypt": True, "log_file": "logs/audit.log"},  # use a persistent path in production
)
```

- The IP access block is named **`ip_control`** (not `ip_access`); unknown nested keys raise a
  validation error.
- Defaults on: `cors`, `secure_headers`, `rate_limit`, `honeypot`, `sanitize`, `audit`.
- Defaults off: `ip_control`, `brute_force`, `csrf`, `session`, `webhooks`, `metrics`,
  `telemetry`, `mfa`, `webauthn`, `prompt_injection`, `malware`, `xxe`, `account_protection`,
  `oidc_discovery`, `graphql_security`, `headers_audit`, `db_security`, `threat_intel`,
  `aws_waf`, `waf_escalation`, `rotation`.
- Behind a reverse proxy set `trusted_proxies=["<proxy CIDR>"]`; `X-Forwarded-For` is ignored
  otherwise (there is also an explicit `trust_proxy_headers=True` opt-in). When trusted, the
  header is walked from the **right** (first untrusted hop), so a client-supplied leftmost
  entry cannot spoof the client IP.
- **Uvicorn note (important):** Uvicorn's default `ProxyHeadersMiddleware` trusts loopback and
  rewrites `scope["client"]` from `X-Forwarded-For` before the app runs. For direct exposure
  (no reverse proxy) run with `proxy_headers=False` (CLI: `--no-proxy-headers`) or
  `forwarded_allow_ips=""`; otherwise the real peer address is lost before Araxys runs.
  With forwarding headers untrusted (default), every XFF value—including loopback/private
  chains—is ignored and identity is strictly `request.client.host`.
- CORS wildcard origins must include the scheme and match exactly one subdomain label
  (`https://*.example.com` matches `https://app.example.com`, not `http://...`, multi-label
  hosts or scheme-less globs). `*` combined with `allow_credentials=True` raises
  `ConfigurationError`.

Every field, default and env var: [`docs/configuration.md`](docs/configuration.md).

---

## Security notes & limitations

**Audit cryptography (implemented in `src/araxys/audit/`)**

```
AuditEntry → PII masking (file + structlog) → HMAC-SHA256 hash chain (_prev, _chain)
           → HKDF-SHA256 audit key (derived once) → AES-256-GCM (fresh 12-byte nonce)
           → "v2:" + base64(nonce ‖ ciphertext ‖ tag), one entry per line
           + <log_file>.head sidecar (persisted signed chain head)
```

- Legacy per-entry PBKDF2 entries remain decryptable; encryption no longer runs PBKDF2
  per entry (HKDF key is derived once), removing the CPU-DoS amplifier.
- The keyed chain links every entry to the previous digest and the chain head is persisted
  in `<log_file>.head`; `verify_integrity()` detects truncation/deletion, rotation and
  restart continuity, reports undecryptable/tampered lines as violations instead of raising,
  and verifies rotated backups in order.
- Only the **file writer** is encrypted. The `structlog` event and optional HTTP log shipping
  emit the masked record in plaintext; `syslog` shipping is accepted in config but not
  implemented. PII fields are masked in both the file and structlog output.
- There is no key-rotation tool for existing files — back up `secret_key`; losing it makes
  old audit logs unreadable.

**Registration enumeration (accepted app-level policy):** Araxys has no auth/register
routes, so it cannot change `201` vs `409`. For enumeration resistance, create the account
asynchronously and always return the same `202 Accepted` response body (e.g.
`{"message": "If that account can be created, a verification email has been sent."}`) for
new, duplicate-username, duplicate-email and invalid-but-policy-passing inputs; see
[`docs/security.md`](docs/security.md).

**Known limitations in v0.14.3** (details in
[`docs/security.md`](docs/security.md)):

- In-memory backends are per worker; use Redis for rate limits, bans, API keys, JWT
  blacklists and sessions at scale. TOTP replay state is process-local (single worker).
- SQLi/XSS, prompt-injection, malware and XXE detection are heuristics — keep parameterized
  queries, output encoding and upload isolation as primary controls.
- The `websocket` config is a placeholder stub and is not wired into the shield.
- `hide_server` strips application-set `Server` headers; the ASGI server (uvicorn) may still
  append its own — also configure uvicorn with `server_header=False`.
- Redis rate-limit backend supports fixed windows only; `algorithm="sliding"` raises
  `ConfigurationError` with Redis instead of silently degrading.
- Brute-force lockout is keyed by normalized username + client IP by default
  (`lockout_scope="identifier_ip"`); set `lockout_scope="identifier"` for global lockouts.
- `araxys[all]` pulls Vault, AWS, OpenTelemetry, Prometheus and document parsers; install
  only the extras you need.

**Production checklist:** random ≥ 32-char secret from a secret manager · Redis/TLS backends
· explicit CORS origins · HTTPS at the edge with `trusted_proxies` set · `audit.log_file`
on persistent, backed-up storage · protect `/metrics` with `metrics.auth_token` and your
Admin API behind authentication · `await shield.shutdown()` on app shutdown.

---

## CLI

```bash
araxys keys create --owner "service-a" --scopes "read,write" --ttl 90
araxys keys list
araxys keys revoke <prefix>
araxys audit-headers check https://example.com
araxys threat-intel refresh | stats | purge | feeds
araxys waf generate | apply
araxys secrets rotate [--target NAME] | status
```

Storage is configured via `ARAXYS_REDIS_URL`. On legacy Windows consoles set
`PYTHONIOENCODING=utf-8` for Rich emoji output.

---

## Testing

```bash
uv sync --frozen --all-extras
uv run pytest -q
```

Last verified run against the locked dependencies: **2,024 passed** (v0.14.3; includes 66
security regression tests in `tests/test_security_regressions.py`). Coverage, lint and
types:

```bash
uv run pytest --cov=araxys --cov-report=term-missing
uv run ruff check src tests
uv run mypy src
```

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/modules.md`](docs/modules.md) | Every module: behaviour, defaults, snippets |
| [`docs/configuration.md`](docs/configuration.md) | Complete config & environment reference |
| [`docs/security.md`](docs/security.md) | Threat model, audit cryptography, known gaps, production checklist |
| [`docs/architecture.svg`](docs/architecture.svg) | Editable architecture diagram (pipeline + audit trail) |
| [`docs/media/araxys-overview.mp4`](docs/media/araxys-overview.mp4) | 14-second overview video in the Araxys-Web visual style (poster: [`docs/media/araxys-overview.png`](docs/media/araxys-overview.png), recipe: [`docs/media/src/overview/`](docs/media/src/overview/)) |
| [`AI.md`](AI.md) | High-density context for AI coding assistants working in this repo |
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes, including the v0.14.1 security fixes |
| [`docs/archive/README-v0.14.0-original.md`](docs/archive/README-v0.14.0-original.md) | Previous long-form README, kept verbatim for reference |
| [Araxys website](https://github.com/Samuel-Urrego/Araxys-Web) | Astro documentation site (`Araxys-Web` repository) |

---

## Tech stack

<p>
  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/Pydantic-E92063?style=for-the-badge&logo=pydantic&logoColor=white" alt="Pydantic">
  <img src="https://img.shields.io/badge/cryptography-AES--256--GCM-DC143C?style=for-the-badge" alt="cryptography">
  <img src="https://img.shields.io/badge/structlog-4B8BBE?style=for-the-badge" alt="structlog">
  <img src="https://img.shields.io/badge/Typer%20%2B%20Rich-CLI-black?style=for-the-badge" alt="Typer and Rich">
  <img src="https://img.shields.io/badge/Redis-DC382D?style=for-the-badge&logo=redis&logoColor=white" alt="Redis">
  <img src="https://img.shields.io/badge/OpenTelemetry-8B5CF6?style=for-the-badge&logo=opentelemetry&logoColor=white" alt="OpenTelemetry">
  <img src="https://img.shields.io/badge/Prometheus-E6522C?style=for-the-badge&logo=prometheus&logoColor=white" alt="Prometheus">
  <img src="https://img.shields.io/badge/pytest-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white" alt="pytest">
  <img src="https://img.shields.io/badge/mypy-strict-blue?style=for-the-badge" alt="mypy strict">
  <img src="https://img.shields.io/badge/uv-DE5FE9?style=for-the-badge&logo=uv&logoColor=white" alt="uv">
</p>

---

## License

MIT — see [LICENSE](LICENSE).

<p align="center">
  Built by <a href="https://github.com/Samuel-Urrego">Samuel Esteban Urrego Valencia</a><br>
  <em>Security shouldn't be an afterthought — it should be a single import.</em>
</p>
