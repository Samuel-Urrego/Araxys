# Changelog

## 0.14.3 — 2026-12-28 (round-3 XFF loopback regression fix)

- **R2 / F3 remainder:** removed the v0.14.2 "rewritten client" heuristic that collapsed
  an XFF peer matching `request.client.host` (e.g. a client sending `X-Forwarded-For:
  127.0.0.1` while the real peer is loopback) to a separate `unknown` identity. That
  heuristic gave loopback-XFF requests a separate rate-limit bucket and let them bypass
  the real-peer ban. With `trust_proxy_headers=False` (default) and empty
  `trusted_proxies`, `X-Forwarded-For` is now ignored **unconditionally**—loopback,
  private, site-local or chained values included—and client identity is strictly
  `request.client.host`. Explicit `trusted_proxies` / `trust_proxy_headers=True` behavior
  is unchanged (right-to-left untrusted parsing, no implicit loopback trust).
- Regression tests: 3 added (2021 → 2024 total) covering loopback XFF ban bypass, separate
  bucket, chain variants, and explicit trusted-proxy parsing.

## 0.14.2 — 2026-12-28 (blind re-test security patch)

Follow-up to the 2026-12-27 patch after the blind re-test. All 2,021 tests pass (11 new
retest regression tests).

- **X-Forwarded-For / IP trust (R1 regression + F3):** added explicit
  `AraxysConfig.trust_proxy_headers` (default `False`). Forwarding headers are never used
  for rate limits, bans, lockouts, API-key IP ACLs, honeypot bans or audit IPs unless
  `trusted_proxies` or `trust_proxy_headers` is explicitly configured. The flag is threaded
  through every middleware, API-key/JWT managers and admin/DLQ routers. `get_client_ip()`
  tolerates `ip:port`/`[ipv6]:port`, ignores malformed entries and walks right-to-left
  skipping trusted hops. (The v0.14.2 rewritten-client `unknown` collapse was replaced in
  v0.14.3 by strictly peer-only identity when forwarding headers are untrusted.) **Lab
  action:** use `uvicorn` with `proxy_headers=False` /
  `--no-proxy-headers` (or `forwarded_allow_ips=""`) for direct loopback exposure; keep
  `trusted_proxies=[]`.
- **Deep JSON nesting 500 (RT3 F-04):** added non-recursive `json_depth_exceeds()` body guard
  (`max_json_depth=64`) used by both `SanitizeMiddleware` and `PromptInjectionMiddleware`
  before `json.loads`; deep payloads return controlled `400` instead of `RecursionError`/500.
- **Malformed `Origin` 500 (RT3 R-01):** CORS origin parsing now guards `urlsplit`,
  `hostname` and `.port` (`ValueError`/`UnicodeError`/`TypeError`) and returns `400 Origin
  not allowed` instead of 500 for invalid/extra/out-of-range ports and malformed hosts.
- **`magic_bytes` MZ false positive (RT2 new):** MZ/mz in plain text is no longer treated as
  PE; detection requires a real binary executable shape (ELF, PE signature at `0x3c`, or
  NUL/control/non-ASCII bytes after MZ/mz) and is case-consistent for binary payloads.
- **Query-param SQLi WAF gap (RT2 F3 partial):** `scan_query_params()` now applies
  `detect_sqli` when `block_sqli=True`, covering `q`/`tag` SQLi-looking payloads; benign
  punctuation `;`/`--` in prose/note content/passwords no longer trips shell/SQL-comment
  detectors while command/SQLi payloads remain blocked.
- **Registration enumeration (RT1 F6 / RT3 O-02):** documented the app-level uniform-`202`
  strategy (library has no auth routes and cannot change 201/409 semantics); accepted as an
  owner/consumer decision.

## 0.14.1 — 2026-12-27 (security patch release)

Fixes the High/Medium/Low findings from the 2026-12-27 Araxys security audit,
judgment-day review, red-team reports and live-lab integration notes. All existing
public APIs remain available unless explicitly noted under **Intentional behavior
changes** below. 52 regression tests were added in `tests/test_security_regressions.py`.

### High severity

- **Audit encryption CPU DoS (H-01 / JD-08):** `AuditEncryption` now derives one
  AES-256 key with HKDF-SHA256 at init; per-entry PBKDF2 is gone from the encrypt
  path. Legacy PBKDF2 (`salt || nonce || ciphertext`) files still decrypt. File
  writes move off the event loop via `asyncio.to_thread`.
- **API-key `allowed_ips` bypass (H-02):** `verify_key()` fails closed when
  `allowed_ips` is set and no matching client IP is supplied; `require_api_key()`,
  the admin router and DLQ router now extract the client IP and pass it through.
- **X-Forwarded-For spoofing (H-03 / RT1 F3 / RT3 F-01):** `get_client_ip()` walks
  `X-Forwarded-For` from the right, skipping trusted proxy hops and returning the
  first untrusted valid IP; invalid entries fall back to the direct peer. Account
  protection and sanitize middleware now respect `trusted_proxies` too.

### Authentication, sessions & lockout

- JWT rotation preserves `family` and `bind`, carries refresh-token scopes, and
  rejects scope escalation (`rotate_tokens(..., scopes=...)` may only narrow).
- Tokens are revoked by family: logout/rotation/reuse detection invalidates
  descendants and access tokens in the family. `JWTManager.validate_token()` and
  the shared `resolve_jwt_user()` helper enforce JTI/family revocation in
  `require_jwt()`, admin and DLQ guards. `decode_token()` remains synchronous.
- Token binding is fail-closed when `token_binding=True` (missing `bind` rejected).
- `require_jwt()` is injectable with FastAPI again (fixed `Request` annotation).
- Brute-force lockout normalizes usernames (case/whitespace), reserves attempts
  atomically before password verification (concurrency cannot exceed max attempts),
  restricts tracking to configured `protected_paths`, and scopes lockouts by
  normalized username + client IP by default (`lockout_scope`).
- TOTP codes are replay-protected in both `TOTP.verify()` and `MFAManager.verify()`;
  recovery-code comparison uses `hmac.compare_digest` and `save_codes` is invoked.

### Rate limiting, API keys & input sanitization

- In-memory rate-limit/brute-force maps are bounded (`max_entries`, expiry sweeps);
  API keys are hashed before entering rate-limit keys; Redis with
  `algorithm="sliding"` now raises `ConfigurationError` instead of silently using
  fixed windows.
- API keys support multiple records per 8-char prefix (collisions no longer
  overwrite); verifies against every hash under the prefix; revocation cannot be
  resurrected by `last_used_at` updates; admin rotation preserves TTL.
- SQLi detection supplements sqlparse with tautology patterns covering
  `admin' OR 'x'='x`, `') OR ('1'='1`, `" OR ""="`, etc., without re-introducing
  plain-text keyword false positives. Markdown headings (`#`) and the word `dash`
  are no longer false positives; shell metacharacters like `foo;id` are caught.
- XSS detection decodes HTML entities for URI schemes/handlers and strips
  markup-looking strings; JSON object keys are scanned/sanitized; multipart text
  fields are re-encoded into the request body so handlers receive sanitized values.
- Request bodies are read with streaming byte caps in Sanitize, PromptInjection,
  XXE, Malware and BruteForce middlewares (chunked/multipart included).
- Malware scanning detects the EICAR test string and executable magic bytes in
  non-executable extensions; `MalwareMiddleware` preserves multipart uploads for
  downstream handlers.

### Audit, webhooks, CORS, OAuth, headers

- Audit PII masking now applies to structlog output; integrity chain is keyed
  (HMAC-SHA256) and anchored in `<log_file>.head`; feedback covers truncation,
  file deletion, rotation, restart, and tampered ciphertext reports `valid=False`
  instead of raising. `verify_integrity()` verifies rotated backups in order.
- Account enumeration `SecurityEvent`s are converted to `AuditEntry` before audit
  logging (no 500 crash); `enumeration_detection_enabled=False` disables detection.
- AccountProtection preserves non-JSON 401/403 bodies and recomputes
  Content-Length instead of returning drained/truncated responses.
- Webhook signatures cover `timestamp + "." + body`, are refreshed per retry, and
  `verify_signature()` derives the same HKDF key from the master secret (with
  `key_is_derived=True` for callers holding the derived key). Missing timestamps
  are rejected when tolerance > 0. `SecurityEventBus.start()` is safe outside a
  running loop (module-level shield construction with webhooks/sessions works).
- CORS glob matching is scheme-qualified and single-label only; `*` with
  `allow_credentials=True` raises `ConfigurationError`; preflight validates
  requested method/headers.
- OAuth state store is bounded with O(1) amortized cleanup; state is bound to an
  HttpOnly SameSite=Lax cookie and error responses no longer leak exception text.
- `SecureHeadersMiddleware` adds `Cache-Control: no-store` / `Pragma: no-cache` on
  auth/token paths (`no_store_paths`), and `AraxysConfig` defaults include a safe
  CSP and Permissions-Policy. Metrics bearer auth uses constant-time comparison
  and no longer accepts `?token=`.
- JWKS output no longer exposes internal `_pem` fields.
- `import araxys` works without optional `redis` / `cbor2` extras.

### Hygiene

- Removed `.engram/`, `.atl/` and `.coverage` from the git index (history was not
  rewritten) and extended `.gitignore`; lockfile synced to 0.14.1.

### Intentional behavior changes

- `verify_signature()` now requires a timestamp when `tolerance_seconds > 0` and
  signs `timestamp + "." + body` (old body-only signatures do not verify).
- CORS entries like `*.example.com` (no scheme) no longer match; use
  `https://*.example.com`, which matches exactly one subdomain label.
- Redis rate limiting rejects `algorithm="sliding"` (use fixed or a
  sliding-capable custom backend).
- Brute-force lockout is keyed by username + IP by default; set
  `lockout_scope="identifier"` for global username lockout.
- `verify_key()` with `allowed_ips` fails closed if `client_ip` is omitted.
- `/metrics?token=` is no longer accepted; use `Authorization: Bearer`.
- `EnumerationDetector.from_config()` returns `None` when
  `enumeration_detection_enabled=False`.
