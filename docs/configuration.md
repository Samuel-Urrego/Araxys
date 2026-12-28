# Configuration reference (v0.14.2)

`AraxysConfig` is a Pydantic Settings model. Every field can be set in Python, via
environment variables, or both.

```python
from araxys import AraxysConfig, CORSConfig, RateLimitConfig, HoneypotConfig, AraxysShield

config = AraxysConfig(
    secret_key="...",  # required, >= 32 characters
    cors=CORSConfig(allow_origins=["https://app.example.com"]),
    rate_limit=RateLimitConfig(max_requests=200, window_seconds=120),
    honeypot=HoneypotConfig(paths=["/admin", "/.git/config"]),
)
shield = AraxysShield(app, config)
```

## Environment variables

- Prefix: `ARAXYS_`, case-insensitive (`araxys_secret_key` works).
- Nested keys use a double underscore: `ARAXYS_<SECTION>__<FIELD>`.
- Lists and dicts are parsed as JSON.

```bash
export ARAXYS_SECRET_KEY="$(openssl rand -hex 32)"
export ARAXYS_REDIS_URL="redis://localhost:6379"
export ARAXYS_CORS__ALLOW_ORIGINS='["https://myapp.com"]'
export ARAXYS_IP_CONTROL__ENABLED="true"
export ARAXYS_METRICS__ENABLED="true"
```

Unknown nested keys are rejected by Pydantic. In particular the IP access block is named
`ip_control` (not `ip_access`) and the audit block is `audit`.

## Top-level fields

| Field | Type | Default | Notes |
|---|---|---|---|
| `secret_key` | `str` (min 32) | **required** | Signs JWTs and derives audit encryption keys |
| `redis_url` | `str \| None` | `None` | Shared backend for rate limit, bans, JWT blacklist, API keys, sessions; in-memory if unset |
| `trusted_proxies` | `list[str]` | `[]` | Peers whose `X-Forwarded-For` is honoured (rightmost untrusted hop); empty = never trust the header. Also disable uvicorn proxy headers (`proxy_headers=False`) for direct exposure |
| `trust_proxy_headers` | `bool` | `False` | Explicit opt-in to parse `X-Forwarded-For` from any peer even without `trusted_proxies`; default ignores all forwarding headers for rate limits, bans, lockouts, API-key IP ACLs, honeypot and audit IP |

Each remaining field is a config object (or `None` = disabled). Enabled out of the box:
`rate_limit`, `honeypot`, `secure_headers`, `sanitize`, `audit`, plus CORS (always
registered). Everything else is opt-in.

---

## Always-on modules

### `cors` — `CORSConfig`

| Field | Default | Notes |
|---|---|---|
| `allow_origins` | `[]` | Empty = deny every cross-origin request (fail-closed). Wildcards must include scheme (`https://*.example.com`, one subdomain label); `*` with credentials raises `ConfigurationError` |
| `allow_methods` | `["GET"]` | |
| `allow_headers` | `["*"]` | |
| `allow_credentials` | `False` | |
| `expose_headers` | `[]` | |
| `max_age` | `600` | Preflight cache seconds |
| `deny_null_origin` | `True` | Rejects `Origin: null` |

### `secure_headers` — `SecureHeadersConfig`

| Field | Default |
|---|---|
| `enabled` | `True` |
| `hsts_max_age` | `31536000` |
| `hsts_include_subdomains` | `True` |
| `frame_options` | `"DENY"` |
| `content_type_nosniff` | `True` |
| `referrer_policy` | `"strict-origin-when-cross-origin"` |
| `content_security_policy` | `None` on `SecureHeadersConfig`; `AraxysConfig` shield default sets a safe CSP (`default-src 'self'`, object/base/frame restrictions) |
| `coop` | `"same-origin"` |
| `coep` | `None` |
| `corp` | `"same-origin"` |
| `hide_server` | `True` (strips app `Server` header; configure uvicorn `server_header=False` for the server header too) |
| `no_store_paths` | `["/auth/*", "/login", "/register", "/token", "/oauth/*", "/keys*"]` → `Cache-Control: no-store` + `Pragma: no-cache` |
| `csp_directives` | `None` (structured `CSPDirectiveConfig` builder) |
| `permissions_policy` / `permissions_policy_directives` | `None` on `SecureHeadersConfig`; shield default `"camera=(), microphone=(), geolocation=()"` |

`CSPDirectiveConfig` exposes `default_src`, `script_src`, `style_src`, `img_src`,
`connect_src`, `font_src`, `object_src`, `frame_src`, `base_uri`, `form_action`,
`report_uri`, `upgrade_insecure_requests`. `PermissionsPolicyConfig` exposes `camera`,
`microphone`, `geolocation`, `usb`, `bluetooth`, `payment`, `accelerometer`, `gyroscope`,
`magnetometer`, `midi`, `autoplay`, `fullscreen`, `picture_in_picture`, `interest_cohort`.

### `rate_limit` — `RateLimitConfig`

| Field | Default | Notes |
|---|---|---|
| `enabled` | `True` | |
| `algorithm` | `"fixed"` | `"fixed"` or `"sliding"` (weighted previous window; sliding requires a backend implementing `get_sliding_count`; RedisBackend raises `ConfigurationError`) |
| `window_seconds` | `60` | |
| `max_requests` | `100` | |
| `ban_threshold` | `5` | Violations before temporary ban |
| `ban_duration_seconds` | `300` | |
| `escalation_multiplier` | `2.0` | Applied to the ban duration on repeat violations |
| `max_ban_duration_seconds` | `3600` | Cap for escalation |
| `exclude_paths` | `["/docs", "/redoc", "/openapi.json", "/healthz"]` | |
| `per_user` | `False` | Uses `SecurityContext` |
| `per_api_key` | `False` | |
| `path_limits` | `{}` | Map of path pattern → nested `RateLimitConfig` |

Responses carry `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` and
`X-RateLimit-Window`. Exceeded limits return `429` with `{"detail": ..., "retry_after": ...}`.

### `honeypot` — `HoneypotConfig`

| Field | Default |
|---|---|
| `enabled` | `True` |
| `paths` | `["/admin/config", "/wp-admin", "/wp-login.php", "/.env", "/.git/config", "/phpmyadmin", "/server-status"]` |
| `ban_duration_seconds` | `3600` |
| `fake_response_code` | `200` |

Hitting a trap route registers the IP in the rate-limit backend; later requests from it get
`429` until the ban expires. Requires the rate-limit backend (Redis in multi-worker setups).

### `sanitize` — `SanitizeConfig`

| Field | Default | Notes |
|---|---|---|
| `enabled` | `True` | |
| `block_sqli` | `True` | sqlparse analyzer + regex tautology patterns → `400` |
| `strip_xss` | `True` | XSS patterns (entity-decoded URI checks) + tag/attribute cleaning with `bleach`; JSON keys, form and multipart text fields included |
| `max_depth` | `10` | Recursive scan depth for nested JSON |
| `max_json_depth` | `64` | Raw JSON container depth cap before `json.loads`; deeper bodies → `400` (also enforced by prompt-injection middleware) |
| `max_body_bytes` | `10_485_760` | Streaming body cap (incl. chunked/multipart); larger bodies → `413` |
| `exclude_paths` | `[]` | e.g. upload endpoints |
| `scan_query_params` | `True` | |
| `scan_headers` | `True` | |
| `check_nosql_injection` | `False` | `$where`, `$gt`, … |
| `check_command_injection` | `False` | |
| `check_path_traversal` | `False` | `../`, `%00`, … |

### `audit` — `AuditConfig`

| Field | Default | Notes |
|---|---|---|
| `enabled` | `True` | |
| `encrypt` | `True` | AES-256-GCM per entry with a once-derived HKDF key (see [security.md](security.md)) |
| `log_file` | `None` | `None` = structlog output only, no encrypted file; a `<log_file>.head` chain anchor sidecar is created when writes occur |
| `log_rotation_bytes` | `0` | 0 = disabled |
| `log_backup_count` | `5` | |
| `async_write` | `False` | Needs `aiofiles` (`araxys[audit]`); sync writes run in a worker thread |
| `pii_fields` | `[]` | Field names masked in BOTH file output and structlog |
| `chain_integrity` | `True` | Keyed HMAC-SHA256 hash chain (`_chain`, `_prev`) + persisted head |
| `log_shipping` | `None` | `LogShippingConfig(type="http", endpoint=..., headers=..., tls_enabled=True)` — HTTP only |

### `jwt_auth` helpers (`JWTConfig`)

The JWT manager is always constructed (`shield.jwt_manager`); `JWTConfig` tunes it:

| Field | Default |
|---|---|
| `algorithm` | `"HS256"` (also RS256, ES256) |
| `access_token_ttl_minutes` | `30` |
| `refresh_token_ttl_days` | `7` |
| `issuer` / `audience` | `None` |
| `private_key` / `public_key` | `None` (PEM string or file path) |
| `jwks_enabled` | `False` |
| `leeway_seconds` | `0` |
| `token_binding` | `False` (binds access tokens to client IP + User-Agent) |

API key management (`shield.api_key_manager`) and the JWT manager need no config block.

---

## Opt-in modules

### `ip_control` — `IPControlConfig` (default `None`)

`enabled=False`, `mode="block"` (`allow`, `block`, `hybrid`), `allowlist=[]`,
`blocklist=[]` (IPs or CIDRs, IPv4/IPv6), `redis_url=None`.

### `brute_force` — `BruteForceConfig` (default `None`)

`enabled=False`, `max_attempts=5`, `lockout_duration_seconds=900`,
`identifier_field="username"`, `check_hibp=False`, `hibp_fail_closed=False`,
`attempt_ttl_seconds=3600`, `progressive_delay=False`,
`protected_paths=["/login", "/auth/login", "/api/login", "/api/auth/login", "/register",
"/auth/register", "/token", "/oauth/token"]`, `lockout_scope="identifier_ip"`,
`max_body_bytes=65536`. Identifiers are normalized (casefold/trim), attempts are reserved
atomically before verification, and locked requests receive `423`.
Enabling this block also builds `shield.password_policy` (min 8, max 128, upper, lower,
digit, special; HIBP if `check_hibp`).

### `csrf` — `CSRFConfig` (default `None`)

`enabled=False`, `token_expiry_seconds=3600`, `cookie_name="csrf_token"`,
`header_name="X-CSRF-Token"`, `secure_cookie=True`, `cookie_samesite="strict"`,
`cookie_path="/"`, `cookie_http_only=False` (frontend JS must read the cookie),
`exclude_paths=["/webhooks/*"]`, `safe_methods=["GET", "HEAD", "OPTIONS", "TRACE"]`,
`auto_refresh_cookie=True`. When enabled, the ASGI middleware validates state-changing
requests and rejects missing/mismatched tokens with `403`.

### `sessions` — `SessionConfig` (default `None`)

`enabled=False`, `max_concurrent_per_user=5`, `session_ttl_seconds=3600`,
`idle_timeout_seconds=None`, `cleanup_interval_seconds=60`, `redis_url=None`.

### `telemetry` — `TelemetryConfig` (default `None`)

`enabled=False`, `service_name="araxys"`, `exporter_endpoint=None`, `sample_rate=1.0`.
Needs `araxys[opentelemetry]`; otherwise the tracer is a no-op.

### `metrics` — `MetricsConfig` (default `None`)

`enabled=False`, `path="/metrics"`, `auth_token=None` (Authorization: Bearer header only, constant-time; `?token=` removed in 0.14.1).
Needs `araxys[prometheus]`. Nine counters (`rate_limit_exceeded`, `honeypot_triggered`,
`sanitize_blocked`, `jwt_token_rotated`, `csrf_validation_failed`, `brute_force_lockout`,
`ip_blocked`, `session_revoked`, `security_events`) and one `middleware_duration` histogram.

### `webhooks` — `WebhookConfig` (default `None`)

`enabled=False`, `urls={event_type: [url, ...]}`, `retry_max=3`, `timeout_seconds=5`,
`queue_size=1000`; dead-letter queue: `dlq_enabled=False` (requires `redis_url`),
`dlq_retry_interval_seconds=60`, `dlq_max_age_seconds=86400`, `dlq_max_retries=5`.
Payloads are signed with HMAC-SHA256; retry delays are 1 s, 2 s, 4 s.

### `mfa` — `MFAConfig` (default `None`)

`enabled=False`, `issuer="Araxys"`, `digits=6` (6 or 8), `period_seconds=30`, `window=1`,
`recovery_code_count=8`, `recovery_code_bytes=16`.

### `webauthn` — `WebAuthnConfig` (default `None`)

`enabled=False`, `rp_id="localhost"`, `rp_name="Araxys"`, `origin="http://localhost:8000"`.
Needs `cbor2` (`araxys[webauthn]`).

### `prompt_injection` — `PromptInjectionConfig` (default `None`)

Detectors `detect_direct_injection`, `detect_jailbreak`, `detect_delimiter_escape`,
`detect_zero_width`, `detect_homoglyph` (all `True`); `threshold=0.0`;
`exclude_paths=["/docs", "/redoc", "/openapi.json", "/healthz"]`; `exclude_content_types=[]`;
`file_scanning` (`FileScanConfig`: `enabled_formats` JPEG/PNG/TIFF/WebP/PDF/DOCX/PPTX/XLSX,
`max_file_size=10 MB`, `scan_metadata=True`, `scan_hidden_text=True`).

### `malware` — `MalwareConfig` (default `None`)

`enabled=True` when the block is present; `max_file_size=10 MB`; detectors
`detect_magic_bytes`, `detect_mime_mismatch`, `detect_archive_bomb_zip`,
`detect_archive_bomb_tar`, `detect_office_macros`, `detect_double_extension`,
`detect_path_traversal`, `detect_size_mismatch` (all `True`); `detect_polyglot=False`
(off by default: high false-positive risk). Archive limits: `archive_max_ratio=100`,
`archive_max_depth=5`, `archive_max_files=1000`, `archive_max_size=100 MB`,
`archive_max_members=1000`. `dangerous_extensions`, `excluded_paths`,
`excluded_content_types`.

### `xxe` — `XXEConfig` (default `None`)

Enables `XXEMiddleware` for XML content types. Detection toggles and exclusions live in
`araxys.xxe.config.XXEConfig`. stdlib-only scanner; `araxys[xxe]` adds `defusedxml`.

### `account_protection` — `AccountProtectionConfig` (default `None`)

`enabled=False`, `fake_hash_work_factor=12`, `timing_jitter_ms=50`,
`minimum_response_time_ms=100`, `generic_unauthorized_message="Invalid credentials"`,
`generic_verification_message="Invalid verification code"`,
`enumeration_detection_enabled=True`, `enumeration_window_seconds=60`,
`enumeration_threshold=5`, `enumeration_paths=["/auth/*", "/login", "/register", "/api/login"]`.

### `oidc_discovery` — `OIDCDiscoveryConfig` (default `None`)

`enabled=True` when present, `cache_ttl_seconds=300`, `timeout_seconds=10`, `verify_ssl=True`.

### `graphql_security` — `GraphQLSecurityConfig` (default `None`)

`enabled=False` by default inside the block. Validates depth, breadth, cost and
introspection against the `graphql-core` AST on GraphQL requests and returns GraphQL-shaped
errors; emits `GRAPHQL_BLOCKED`. Needs `graphql-core` (core dependency).

### `headers_audit` — `AuditConfig` (`araxys.headers.config`, default `None`)

`enabled=False` by default inside the block. Sampling middleware that checks nine OWASP
response headers and emits `header_audit_warning` / `header_audit_fail` events.

### `db_security` — `DatabaseSecurityConfig` (default `None`)

`enabled=False`; `redis_pool` (`RedisPoolConfig`: `mode` standalone/sentinel/cluster,
`url`, `sentinels`, `master_name`, `startup_nodes`, `read_from_replicas`, `max_size=10`,
`idle_timeout_seconds=300`, `acquire_timeout_seconds=5.0`, `leak_threshold=10`,
`health_check_interval_seconds=30`, `reconnect_retries=3`); `pg_pool` (`PgPoolConfig`:
`dsn`, `min_size=2`, `max_size=10`, `acquire_timeout_seconds=5.0`,
`idle_timeout_seconds=300`, `health_check_seconds=30`); `tls` (`TLSConfig`: `enabled`,
`ca_cert_path`, `cert_pin_sha256`, `min_tls_version="TLSv1.2"`); `secrets`
(`SecretsConfig`: `enabled`, `fail_closed`, `vault_url`, `vault_token`,
`vault_mount_path="araxys"`, `aws_region`, `aws_secret_prefix="araxys/"`);
`query_audit` (`slow_query_threshold_ms=100`); `query_validation` (`mode="warn"|"block"`).

### `threat_intel` — `ThreatIntelConfig` (default `None`)

`enabled=False` by default inside the block. Feeds: `firehol_level1`, `firehol_level2`,
`firehol_level3`, `spamhaus_drop`, `spamhaus_edrop`, `blocklist_de`, `abuseipdb`,
`alienvault_otx` — each a `FeedConfig` (`enabled=True`,
`refresh_interval_seconds=3600`, `ttl_seconds=86400`, `api_key`, `url`). Global:
`refresh_interval_seconds=3600`, `exclude_ips=[]`.

### `aws_waf` and `waf_escalation` (default `None`)

`WafRuleConfig`: `enabled=False`, `openapi_file`, `output_file`,
`web_acl_name="AraxysWaf"`, `region="us-east-1"`.
`WafEscalationConfig`: `enabled=False`, `dry_run=False`, `multi_strike_count=3`,
`multi_strike_window_seconds=60`, `ttl_seconds=86400`, `allowed_event_types=["rate_limit_exceeded",
"sanitize_blocked", "brute_force_lockout", "honeypot_triggered"]`, `ip_set_id`,
`ip_set_name="AraxysBlockedIPs"`. Applying rules needs `boto3` (`araxys[aws_waf]`).

### `rotation` — `SecretsRotationConfig` (default `None`)

`enabled=False`, `interval_seconds=300`, `targets=["redis", "postgres"]`,
`fail_closed=False`, `emit_events=True`. Requires `db_security` with a resolver configured.

---

## Shutdown

`await shield.shutdown()` stops the rotation scheduler, closes DB pools, drains the event
bus, and stops session cleanup, DLQ consumer and threat-intel scheduler tasks. Call it from
your FastAPI lifespan / shutdown hook.
