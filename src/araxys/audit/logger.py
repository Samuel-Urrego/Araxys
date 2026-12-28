"""Structured audit logger with optional AES-256-GCM encryption.

Logs security events using ``structlog`` for structured output.
When encryption is enabled, log entries are encrypted before being
written, ensuring that sensitive data at rest is protected.

Integrity: each entry is linked to the previous with a HMAC-SHA256 chain
(domain-separated key derived from the master secret when available) and
the current chain head is persisted atomically in a sidecar file
(``<log_file>.head``) so truncation/deletion is detected even across
restarts and log rotation.
"""


from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import structlog
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from araxys.audit.encryption import AuditEncryption
from araxys.audit.masking import mask_pii

if TYPE_CHECKING:
    from araxys.core.config import AuditConfig
    from araxys.core.types import AuditEntry

logger = structlog.get_logger("araxys.audit")

_GENESIS = "0" * 64


class AuditLogger:
    """Structured audit logger with optional encryption.

    Parameters
    ----------
    config:
        Audit logging configuration.
    secret_key:
        Master secret key for encryption (required if config.encrypt is True)
        and for keying the integrity chain / sidecar anchor.
    """

    def __init__(self, config: AuditConfig, secret_key: str | None = None) -> None:
        self._config = config
        self._secret_key = secret_key
        self._encryption: AuditEncryption | None = None

        if config.encrypt:
            if not secret_key:
                raise ValueError(
                    "secret_key is required when audit encryption is enabled"
                )
            self._encryption = AuditEncryption(secret_key)

        self._chain_key: bytes | None = None
        if secret_key:
            self._chain_key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"araxys-audit-chain-v1",
                info=b"audit-chain-hmac",
            ).derive(secret_key.encode("utf-8"))

        self._log_file: Path | None = None
        self._writer = None
        if config.log_file:
            self._log_file = Path(config.log_file)
            self._log_file.parent.mkdir(parents=True, exist_ok=True)
            from araxys.audit.writer import LogWriter

            self._writer = LogWriter(
                log_file=config.log_file,
                log_rotation_bytes=config.log_rotation_bytes,
                log_backup_count=config.log_backup_count,
                async_write=config.async_write,
            )

        self._shipper = None
        if config.log_shipping:
            from araxys.audit.shipping import LogShipper

            self._shipper = LogShipper(config.log_shipping)

        # Integrity chain — each entry links to the previous one so
        # tampering (deletion or modification) is detectable.
        self._chain_hash: str | None = None
        self._chain_count: int = 0
        self._chain_enabled: bool = config.chain_integrity
        self._chain_lock = asyncio.Lock()
        self._head_tampered = False
        self._sidecar: Path | None = (
            self._log_file.with_name(self._log_file.name + ".head")
            if self._log_file is not None
            else None
        )
        if self._chain_enabled and self._sidecar is not None:
            self._load_head()

    # ── Chain head persistence ──────────────────────────────────────────

    def _head_mac(self, chain: str, count: int) -> str | None:
        if self._chain_key is None:
            return None
        return hmac.new(
            self._chain_key,
            f"{chain}:{count}".encode(),
            hashlib.sha256,
        ).hexdigest()

    def _load_head(self) -> None:
        if self._sidecar is None or not self._sidecar.exists():
            return
        try:
            raw = json.loads(self._sidecar.read_text(encoding="utf-8"))
            chain = raw.get("chain")
            count = int(raw.get("count", 0))
            mac = raw.get("mac")
            if not isinstance(chain, str):
                return
            if self._chain_key is not None:
                expected = self._head_mac(chain, count)
                if not mac or not isinstance(mac, str) or not hmac.compare_digest(
                    expected or "", mac
                ):
                    self._head_tampered = True
                    return
            self._chain_hash = chain
            self._chain_count = count
        except Exception:
            return

    def _persist_head_sync(self) -> None:
        if self._sidecar is None or self._chain_hash is None:
            return
        payload = {
            "chain": self._chain_hash,
            "count": self._chain_count,
            "mac": self._head_mac(self._chain_hash, self._chain_count),
        }
        tmp = self._sidecar.with_name(self._sidecar.name + ".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, self._sidecar)

    # ── Logging ─────────────────────────────────────────────────────────

    async def log(self, entry: AuditEntry) -> None:
        """Log an audit entry.

        The entry is:
        1. PII-masked if ``pii_fields`` is configured
        2. Logged via structlog (only masked data)
        3. Encrypted if configured
        4. Written to file if configured (with optional rotation / async I/O)
        5. Shipped to an external endpoint if configured
        """
        # Serialise entry to a plain dict
        data = asdict(entry)
        for key, value in data.items():
            if isinstance(value, datetime):
                data[key] = value.isoformat()

        # Apply PII masking BEFORE logging (never log plaintext PII)
        if self._config.pii_fields:
            data = mask_pii(data, self._config.pii_fields)

        # Log via structlog for observability — build ONLY from masked data.
        logger.info(
            "audit.event",
            event_type=str(data.get("event_type", entry.event_type.value)),
            ip=data.get("ip_address"),
            user_id=data.get("user_id"),
            api_key=data.get("api_key_prefix"),
            resource=data.get("resource"),
            action=data.get("action"),
            detail=data.get("detail"),
        )

        async with self._chain_lock:
            out_data = data
            new_chain: str | None = None
            if self._chain_enabled:
                prev = self._chain_hash or _GENESIS
                new_chain = self._chain_value(prev, data)
                out_data = {"_chain": new_chain, "_prev": prev, **data}

            # Write to file via LogWriter (sync in thread / async with rotation)
            if self._writer is not None:
                if self._encryption:
                    line = self._encryption.encrypt_data(out_data)
                else:
                    line = json.dumps(out_data, default=str)
                await self._writer.write(line + "\n")

            # Advance chain state only after a successful write
            if new_chain is not None:
                self._chain_hash = new_chain
                self._chain_count += 1
                if self._writer is not None and self._sidecar is not None:
                    await asyncio.to_thread(self._persist_head_sync)

        # Ship to external endpoint if configured
        if self._shipper is not None:
            await self._shipper.ship(out_data)

    def _chain_value(self, prev: str, data: dict[str, Any]) -> str:
        serialized = json.dumps(data, sort_keys=True, default=str).encode("utf-8")
        material = prev.encode() + serialized
        if self._chain_key is not None:
            return hmac.new(self._chain_key, material, hashlib.sha256).hexdigest()
        return hashlib.sha256(material).hexdigest()

    def _compute_chain(self, data: dict[str, Any]) -> dict[str, Any]:
        """Link the current entry to the previous one via a hash chain."""
        prev = self._chain_hash or _GENESIS
        chain = self._chain_value(prev, data)
        self._chain_hash = chain
        return {"_chain": chain, "_prev": prev, **data}

    # ── Verification ────────────────────────────────────────────────────

    def _backup_path(self, index: int) -> Path:
        assert self._log_file is not None
        return self._log_file.with_suffix(f".log.{index}")

    def _candidate_files(self) -> list[Path]:
        """Return rotated backups (oldest first) followed by the active file."""
        if self._log_file is None:
            return []
        files: list[Path] = []
        for i in range(self._config.log_backup_count, 0, -1):
            backup = self._backup_path(i)
            if backup.exists():
                files.append(backup)
        if self._log_file.exists():
            files.append(self._log_file)
        return files

    def _decode_line(self, line: str) -> dict[str, Any]:
        if self._encryption:
            return self._encryption.decrypt_entry(line)
        return json.loads(line)  # type: ignore[no-any-return]

    def verify_integrity(self) -> dict[str, Any]:
        """Verify the integrity chain of all available audit entries.

        Returns a dict with ``valid`` (bool), ``entry_count`` (int),
        and ``violations`` (list of line numbers).  Undecryptable or
        malformed lines are reported as violations instead of raising.
        """
        if not self._log_file:
            return {"valid": True, "entry_count": 0, "violations": []}

        files = self._candidate_files()
        if not files:
            # Missing file after entries were anchored is truncation.
            if self._chain_enabled and self._chain_hash is not None:
                return {
                    "valid": False,
                    "entry_count": 0,
                    "violations": [1],
                }
            return {"valid": True, "entry_count": 0, "violations": []}

        violations: list[int] = []
        if self._head_tampered:
            violations.append(0)
        entries_parsed = 0
        expected_prev = _GENESIS
        has_backups = len(files) > 1
        global_line = 0
        last_chain: str | None = None

        for path in files:
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except OSError:
                violations.append(global_line + 1)
                continue
            for raw_line in lines:
                line = raw_line.strip()
                if not line:
                    continue
                global_line += 1
                try:
                    entry = self._decode_line(line)
                    if not isinstance(entry, dict):
                        raise ValueError("entry is not an object")
                except Exception:
                    violations.append(global_line)
                    continue

                entries_parsed += 1
                chain = entry.get("_chain")
                prev = entry.get("_prev", "")
                chain_valid = True
                if not chain or not isinstance(chain, str):
                    violations.append(global_line)
                    chain_valid = False
                else:
                    bad_first = (
                        entries_parsed == 1
                        and not has_backups
                        and prev != _GENESIS
                    )
                    if bad_first or (
                        entries_parsed != 1 and prev != expected_prev
                    ):
                        violations.append(global_line)
                        chain_valid = False
                    entry_copy = {
                        k: v
                        for k, v in entry.items()
                        if k not in ("_chain", "_prev")
                    }
                    computed = self._chain_value(prev, entry_copy)
                    if not hmac.compare_digest(computed, chain):
                        violations.append(global_line)
                        chain_valid = False
                    expected_prev = chain
                    if chain_valid:
                        last_chain = chain

        # Anchor check: the last entry must match the persisted head.
        if self._chain_enabled and self._chain_hash is not None:
            if entries_parsed == 0:
                violations.append(1)
            elif last_chain != self._chain_hash:
                violations.append(global_line or 1)

        return {
            "valid": len(violations) == 0,
            "entry_count": entries_parsed,
            "violations": violations,
        }

    def read_entries(self) -> list[dict[str, Any]]:
        """Read and decrypt all entries from the audit log file.

        Returns a list of dicts (chain metadata stripped), one per entry.
        """
        return [
            {k: v for k, v in entry.items() if k not in ("_chain", "_prev")}
            for entry in self._read_raw_entries()
        ]

    def _read_raw_entries(self) -> list[dict[str, Any]]:
        """Read all entries from the audit log, including chain metadata."""
        if not self._log_file or not self._log_file.exists():
            return []

        entries: list[dict[str, Any]] = []
        with self._log_file.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                entries.append(self._decode_line(line))
        return entries
