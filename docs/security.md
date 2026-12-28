# Security model, audit cryptography & limitations

This document describes what Araxys v0.14.3 actually defends against, how its audit log is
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
request order (outermost → innermost) in v0.14.3 is:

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
   `_prev` (the previous chain digest, or 64 zeros for the first entry) and `_chain`
   (HMAC-SHA256 keyed from the master secret; legacy unkeyed SHA-256 logs still verify).
   The chain head is persisted atomically in `<log_file>.head` (MAC-protected) after each
   successful write, and continues across rotation and restart.
4. **Key derivation** — one 256-bit audit key is derived **once** from the master
   `secret_key` with HKDF-SHA256 (domain-separated salt/info). Legacy PBKDF2 entries
   (`salt ‖ nonce ‖ ciphertext`) are still decryptable; PBKDF2 is not run on encrypt.
5. **Authenticated encryption** — **AES-256-GCM** with a fresh 12-byte random nonce. The
   GCM authentication tag is appended to the ciphertext by `cryptography`'s `AESGCM`.
6. **Encoding & output** — v2 lines are `v2:` + `base64(nonce ‖ ciphertext ‖ tag)`, one
   entry per line. Optional size-based rotation (`log_rotation_bytes`,
   `log_backup_count`) and optional non-blocking writes (`async_write`, needs the `audit`
   extra / `aiofiles`) are handled by `LogWriter`; blocking writes run in a worker thread.

Verification and reading:

- `AuditLogger.verify_integrity()` decrypts each available line (rotated backups oldest
  first, then the active file), walks the chain, recomputes digests in constant-time
  comparison and compares the final chain with the persisted head. It returns
  `{valid, entry_count, violations}`; truncation, file deletion, rotation gaps, tampered
  ciphertext and undecryptable lines report violations (never raise).
- `AuditLogger.read_entries()` decrypts and returns entries without `_chain`/`_prev`.
- Decryption requires the same `secret_key`. There is no key rotation or re-encryption tool
  for existing audit files.

v0.14.1 removed the per-entry PBKDF2-480k cost that made encrypted logging a CPU DoS
amplifier (~300 ms/entry). A single HKDF-derived key plus fresh random nonces per entry
keeps identical events indistinguishable without blocking the event loop.

### What is *not* encrypted

Two copies of the masked event leave the logger **in plaintext** by design:

- the `structlog` record `audit.event` (written to whatever sinks structlog is configured
  with);
- optional `audit.log_shipping` (`http` POST; the config accepts `syslog` but the shipped
  shipper only implements `http` and logs a warning for other types).

Encryption applies to the audit **log file** written by `LogWriter`. If you need
confidentiality for shipped records, point shipping at a trusted TLS endpoint.

### Limits of the hash chain

- The chain head is now persisted in `<log_file>.head`, so truncation/deletion and
  rotation/restart continuity are detected. Multiple worker processes writing the same log
  file are still not a distributed ledger — use one writer or external append-only storage.
- If an attacker deletes both the log file and its `.head` sidecar, the deletion cannot be
  proven from disk alone; ship the head/entries to external storage for stronger evidence.
- Default `log_file` is `None`, so without configuration events go to structlog only — no
  encrypted file is produced.

---

## 4. Limitations and known gaps (v0.14.3)

These were observed while verifying the README against the locked dependency set
(`uv.lock`: FastAPI 0.136.1, Starlette 1.0.0, Pydantic 2.13.4) on 2026-12-27. They are
recorded so users are not surprised; they are packaging/typing defects, not design goals.

1. **Core-only install now imports (fixed in v0.14.1).** Optional `redis`/`cbor2` modules
   are loaded lazily; installing those extras is only required when using Redis pools or
   WebAuthn.
2. **`require_jwt()` is injectable again (fixed in v0.14.1).** Use
   `Depends(require_jwt(Scope.READ, jwt_manager=shield.jwt_manager))`; it validates
   revocation, binding and scopes through the shared `resolve_jwt_user()` helper.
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
6. **`X-Forwarded-For` is ignored unless the direct peer is in `trusted_proxies` or
   `trust_proxy_headers=True` is explicitly set.** When trusted, the rightmost untrusted
   valid hop is used (client-supplied leftmost entries/malformed values cannot spoof
   identity). When forwarding headers are untrusted (default), XFF is ignored
   unconditionally—including loopback/private/site-local values and chains—and identity is
   strictly `request.client.host`. There is no implicit loopback trust; configure
   `trusted_proxies` only when genuinely behind a reverse proxy. If an ASGI proxy-headers
   layer (uvicorn's default `ProxyHeadersMiddleware` trusts loopback) is enabled, it
   rewrites `scope["client"]` from XFF before Araxys runs, so for direct exposure run
   uvicorn with `proxy_headers=False` / `--no-proxy-headers` or `forwarded_allow_ips=""`.
7. **`ip_access=` is not a valid keyword.** The config field is `ip_control`; Pydantic
   rejects unknown nested keys with a `ValidationError` (the old README showed `ip_access`,
   which never worked).
8. **Heuristics are heuristics.** SQLi/XSS regexes, prompt-injection detectors, malware
   signatures and XXE scanning reduce noise but will have false positives and false
   negatives. Keep parameterized queries, output encoding and upload isolation.
9. **Webhooks are fire-and-forget** with HMAC-SHA256 signing, 1 s / 2 s / 4 s retries and an
   optional Redis-backed dead-letter queue. Failed deliveries are dropped if the DLQ is
   disabled.
10. **The `websocket` config is a placeholder stub** (still unwired in v0.14.3) and is not
    wired into the shield; do not rely on it.
11. **`python-docx`/`openpyxl`/`pypdf`/`Pillow` are core dependencies** even though they are
    only used by prompt-injection file scanning; expect a heavier install than the feature
    list suggests.
12. **CLI on Windows consoles** uses Rich emoji output; run with a UTF-8 console
    (`PYTHONIOENCODING=utf-8` or Windows Terminal) if `--help` raises `UnicodeEncodeError`.
13. **`audit.log_shipping.type = "syslog"` is accepted by config but not implemented** by
    `LogShipper` (only HTTP POST).

---

### Registration enumeration (accepted app-level decision)

Araxys ships no registration/auth HTTP routes, so it cannot change an application's
`201` vs `409` status codes. To resist username/email enumeration (RT1 F6 / RT3 O-02),
the application should create the account/queue verification asynchronously and always
return the same `202 Accepted` body for new, duplicate and policy-compliant inputs:

```python
from fastapi import status
from fastapi.responses import JSONResponse

@app.post("/auth/register", status_code=status.HTTP_202_ACCEPTED)
async def register(payload: RegisterRequest):
    # Be careful to keep password-policy validation errors non-enumerating
    await queue_registration_if_available(payload)  # never reveal whether it existed
    return JSONResponse(
        status_code=202,
        content={"message": "If that account can be created, a verification email has been sent."},
    )
```

This is documented as a consumer-side policy decision; no library HTTP semantics were
changed.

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
| Verification | Run `uv run pytest -q` after upgrades; 2,024 tests pass on the locked dependency set (v0.14.3). |
