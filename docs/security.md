# Security model, audit cryptography & limitations

This document describes what Araxys v0.14.0 actually defends against, how its audit log is
protected, and where the boundaries are. It is written from the source in `src/araxys/`, not
from marketing copy.

---

## 1. Threat model

Araxys sits between untrusted HTTP clients and a FastAPI application. It is designed for the
following adversaries and failure modes:

| Threat | Primary controls |
|---|---|
| Volumetric or credential-stuffing floods from a single IP | Sliding/fixed window rate limiting, escalating bans, brute-force lockout |
| Automated scanners probing for admin panels, `.env`, `.git` | Honeypot trap routes that silently ban the source IP |
| Known-bad IPs and botnets | IP allow/block/hybrid lists with CIDR support, optional threat-intelligence feeds (8 sources) |
| SQL injection, cross-site scripting, oversized bodies | Payload sanitization middleware (SQLi block, XSS strip, 10 MB default cap) |
| XXE / entity-expansion ("billion laughs") | Regex + heuristics over XML bodies (`XXE` middleware or `xxe_guard`) |
| Malicious uploads | Heuristic malware scan: magic bytes, MIME mismatch, archive bombs, Office macros, polyglot, double extension, path traversal |
| Prompt injection against LLM-backed endpoints | Heuristic detectors (direct injection, jailbreak, delimiter escape, zero-width, homoglyphs) plus file metadata / hidden-text scanning |
| GraphQL resource exhaustion | Depth, breadth, cost and introspection validation via the `graphql-core` AST |
| Credential/username enumeration | Uniform error messages, timing jitter, fake-hash pre-lookup (opt-in) |
| Cross-site request forgery | Double-submit cookie middleware (opt-in) or `csrf_protected()` per-route dependency |
| Stolen or replayed JWTs and API keys | Short-lived access tokens, rotating refresh tokens with JTI blacklist, hashed scoped API keys, optional token binding |
| Tampering with, or silent deletion of, security logs | Per-entry salt + nonce AES-256-GCM and a SHA-256 hash chain (see below) |

It is **not** a WAF replacement and does not attempt to be a general-purpose antivirus,
a sandbox, a secrets manager, or a substitute for parameterized SQL queries and output
encoding. See [Limitations](#4-limitations-and-known-gaps).

---

## 2. Request pipeline

`AraxysShield(app, config)` registers Starlette middleware. Starlette inserts each new
middleware at the front of the stack, so the last one registered runs first. The effective
request order (outermost → innermost) in v0.14.0 is:

```
CORS → Headers Audit → Secure Headers → CSRF → Telemetry → Rate Limit → Brute Force
     → IP Access → Account Protection → Honeypot → Malware Scan → GraphQL Security
     → Prompt Injection → XXE Protection → Sanitize → FastAPI route (+ Depends auth/policy)
```

Notes:

- **CORS is always registered.** With the default empty `allow_origins` list every
  cross-origin request is denied (fail-closed).
- **Opt-in layers** (`headers_audit`, `csrf`, `telemetry`, `ip_control`, `brute_force`,
  `account_protection`, `prompt_injection`, `malware`, `xxe`, `graphql_security`) are only
  added to the stack when their config block is supplied and enabled. Defaults:
  `ip_control`, `brute_force`, `csrf`, `sessions`, `webhooks`, `metrics`, `telemetry`,
  `mfa`, `webauthn`, `prompt_injection`, `malware`, `xxe`, `account_protection`,
  `graphql_security`, `headers_audit`, `rotation`, `threat_intel` are all off; `rate_limit`,
  `honeypot`, `secure_headers`, `sanitize`, `audit`, `cors` are on.
- **Short-circuit responses:** rate limit and bans return `429` with `retry_after`;
  brute-force lockout returns `423`; IP blocks return `403`; sanitize, malware, GraphQL,
  prompt-injection and XXE rejections return `400`; bodies above `max_body_bytes` return
  `413`; CSRF failures return `403`.
- **Honeypot trap routes** answer `200` with a fake body so a scanner does not learn it was
  detected, then ban the IP for `ban_duration_seconds` (default 3600 s) in the shared
  rate-limit backend. Subsequent requests from that IP get `429` until the ban expires.
- A blocked request never reaches the FastAPI route handler.

See [`architecture.svg`](architecture.svg) for the full picture including side channels.

---

## 3. Audit log cryptography

The audit logger (`src/araxys/audit/`) runs on every recorded security event. The file
pipeline is:

1. **Event** — modules emit an `AuditEntry` (event type, IP, user, API key prefix, resource,
   action, detail). `AuditConfig.enabled` is `true` by default.
2. **PII masking** — any field name listed in `audit.pii_fields` is masked before anything is
   logged or written.
3. **Hash chain** — when `chain_integrity` is on (default), each entry is extended with
   `_prev` (the previous chain digest, or 64 zeros for the first entry in the process) and
   `_chain = SHA-256(_prev + sorted-JSON entry without _chain/_prev)`. Entries are stored
   with their chain fields inside the encrypted payload.
4. **Key derivation** — for every entry a fresh 16-byte random salt is generated and a
   256-bit key is derived with **PBKDF2-HMAC-SHA256, 480,000 iterations** from the master
   `secret_key`.
5. **Authenticated encryption** — **AES-256-GCM** with a fresh 12-byte random nonce. The
   GCM authentication tag is appended to the ciphertext by `cryptography`'s `AESGCM`.
6. **Encoding & output** — the line written is `base64(salt ‖ nonce ‖ ciphertext ‖ tag)`.
   One entry per line. Optional size-based rotation (`log_rotation_bytes`,
   `log_backup_count`) and optional non-blocking writes (`async_write`, needs the `audit`
   extra / `aiofiles`) are handled by `LogWriter`.

Verification and reading:

- `AuditLogger.verify_integrity()` decrypts each line, walks the chain and recomputes every
  digest in constant-time comparison (`hmac.compare_digest`). It returns
  `{valid, entry_count, violations}`; deleting or editing a line breaks the next `_prev`
  link and/or the GCM tag.
- `AuditLogger.read_entries()` decrypts and returns entries without `_chain`/`_prev`.
- Decryption requires the same `secret_key`. There is no key rotation or re-encryption tool
  for existing audit files.

Why per-entry PBKDF2 with a fresh salt: two identical events never share key material or
ciphertext, so an observer cannot correlate equal entries; a stolen audit file does not
yield one key that unlocks everything. The cost is 480,000 PBKDF2 iterations per entry,
which is measurable on high event volumes — benchmark before enabling encryption on a busy
endpoint.

### What is *not* encrypted

Two copies of the masked event leave the logger **in plaintext** by design:

- the `structlog` record `audit.event` (written to whatever sinks structlog is configured
  with);
- optional `audit.log_shipping` (`http` POST; the config accepts `syslog` but the shipped
  shipper only implements `http` and logs a warning for other types).

Encryption applies to the audit **log file** written by `LogWriter`. If you need
confidentiality for shipped records, point shipping at a trusted TLS endpoint.

### Limits of the hash chain

- The chain head lives in process memory. A process restart starts again from the genesis
  hash (`64 × "0"`), and every worker in a multi-process deployment keeps its own chain.
  The chain therefore detects edits within one process's run; it is not a distributed
  ledger. Ship entries to append-only external storage if you need cross-restart evidence.
- `verify_integrity()` checks chain consistency, not that no suffix was truncated: removing
  the last N lines leaves a valid shorter chain.
- Default `log_file` is `None`, so without configuration events go to structlog only — no
  encrypted file is produced.

---

## 4. Limitations and known gaps (v0.14.0)

These were observed while verifying the README against the locked dependency set
(`uv.lock`: FastAPI 0.136.1, Starlette 1.0.0, Pydantic 2.13.4) on 2026-12-27. They are
recorded so users are not surprised; they are packaging/typing defects, not design goals.

1. **Core-only install does not import.** `pip install araxys` installs the declared core
   dependencies, but `import araxys` additionally requires `cbor2` (the `webauthn` extra) and
   `redis` (the `redis` extra), because the package `__init__` eagerly imports the WebAuthn
   and DB-security modules. Verified failure chain:
   `ModuleNotFoundError: No module named 'cbor2'` → then `No module named 'redis'`.
   Workaround until fixed: `pip install "araxys[webauthn,redis]"` (or `araxys[all]`).
   The minimal example in the README is tested with that install.
2. **`require_jwt()` fails route registration on FastAPI 0.136.1.** Its inner dependency
   annotates `request: Request | None = None`; FastAPI treats the union as a request-body /
   query field and raises `FastAPIError: Invalid args for response field`. Workaround:
   validate tokens with `shield.jwt_manager.decode_token(token, expected_type="access")`
   inside your own dependency:

   ```python
   from fastapi import Depends, Header, HTTPException
   from araxys import Scope, TokenPayload

   def current_user(authorization: str = Header(default="")) -> TokenPayload:
       scheme, _, token = authorization.partition(" ")
       if scheme.lower() != "bearer" or not token:
           raise HTTPException(401, "Missing bearer token")
       try:
           payload = shield.jwt_manager.decode_token(token, expected_type="access")
       except Exception as exc:  # TokenExpired / TokenInvalid / TokenRevoked
           raise HTTPException(401, "Invalid or expired token") from exc
       if Scope.READ not in payload.scopes:
           raise HTTPException(403, "Missing scope")
       return payload

   @app.get("/profile")
   async def profile(user: TokenPayload = Depends(current_user)):
       return {"user_id": user.sub, "scopes": list(user.scopes)}  # scopes are str values
   ```
3. **`password_policy_dependency()` is not injectable as documented.** It annotates
   `request: Request` while importing `Request` only under `TYPE_CHECKING`; with
   `from __future__ import annotations` FastAPI cannot resolve the annotation and reports
   `missing query parameter "request"` (422). Workaround: call
   `PasswordPolicy(PasswordPolicyConfig()).validate(password)` from your handler instead.
   (`csrf_protected()` imports `Request` at runtime and works — verified 403 on missing or
   mismatched tokens; the CSRF middleware mode also works.)
4. **`refresh_token` is passed as a query parameter** in the rotating-token example; prefer
   a request body in production so refresh tokens do not land in access logs.
5. **In-memory backends are per worker.** Without `redis_url` (or `db_security`), rate
   limits, bans, JWT blacklists, API keys and sessions live in process memory and reset on
   restart. Use Redis for any multi-worker deployment.
6. **`X-Forwarded-For` is ignored unless the direct peer is in `trusted_proxies`.** This is
   deliberate; configure it when running behind a reverse proxy or every client will appear
   to come from the proxy's IP.
7. **`ip_access=` is not a valid keyword.** The config field is `ip_control`; Pydantic
   rejects unknown nested keys with a `ValidationError` (the old README showed `ip_access`,
   which never worked).
8. **Heuristics are heuristics.** SQLi/XSS regexes, prompt-injection detectors, malware
   signatures and XXE scanning reduce noise but will have false positives and false
   negatives. Keep parameterized queries, output encoding and upload isolation.
9. **Webhooks are fire-and-forget** with HMAC-SHA256 signing, 1 s / 2 s / 4 s retries and an
   optional Redis-backed dead-letter queue. Failed deliveries are dropped if the DLQ is
   disabled.
10. **The `websocket` config is a placeholder stub** in v0.14.0 and is not wired into the
    shield; do not rely on it.
11. **`python-docx`/`openpyxl`/`pypdf`/`Pillow` are core dependencies** even though they are
    only used by prompt-injection file scanning; expect a heavier install than the feature
    list suggests.
12. **CLI on Windows consoles** uses Rich emoji output; run with a UTF-8 console
    (`PYTHONIOENCODING=utf-8` or Windows Terminal) if `--help` raises `UnicodeEncodeError`.
13. **`audit.log_shipping.type = "syslog"` is accepted by config but not implemented** by
    `LogShipper` (only HTTP POST).

---

## 5. Production checklist

| Concern | Recommendation |
|---|---|
| Secret key | At least 32 chars from a CSPRNG (`openssl rand -hex 32`); never commit it. It signs JWTs and derives audit keys. |
| Backends | Set `redis_url` (or `db_security` with Sentinel/Cluster + TLS) for shared state. |
| TLS | Terminate HTTPS in front; HSTS and secure cookies assume it. Configure `trusted_proxies` to match your edge. |
| CORS | List explicit origins; never `*` with credentials. |
| API keys | Store in your database via the `APIKeyStorage` protocol; keys are shown once and persisted as SHA-256 hashes. |
| Audit | Set `audit.log_file`, keep `encrypt` and `chain_integrity` on, configure `pii_fields`, and ship/backup the file off-host. |
| Rate limits | Tune `rate_limit.path_limits` for login and write endpoints; keep `ban_threshold` and the escalation cap sane. |
| Observability | Enable `metrics` (protect `/metrics` with `auth_token`) and `telemetry` if you run an OTLP collector. |
| Verification | Run `uv run pytest -q` after upgrades; 1,958 tests pass on the locked dependency set. |
