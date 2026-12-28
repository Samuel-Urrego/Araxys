"""AES-256-GCM encryption for audit log entries.

Key derivation:
- New entries (``v2:`` prefix) use a single AES-256 key derived once from
  the master secret with HKDF-SHA256 (domain-separated salt/info). Each
  entry still gets a fresh random 96-bit nonce, so encryption is fast
  (no per-entry PBKDF2) and safe against nonce reuse.
- Legacy entries (no prefix: ``salt || nonce || ciphertext+tag``) remain
  decryptable; their per-entry PBKDF2-HMAC-SHA256 key is derived lazily
  and cached by salt.
"""


from __future__ import annotations

import base64
import json
import os
from dataclasses import asdict
from datetime import datetime
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from araxys.core.exceptions import EncryptionError

if TYPE_CHECKING:
    from araxys.core.types import AuditEntry

# Constants
SALT_LENGTH = 16  # bytes (legacy format only)
NONCE_LENGTH = 12  # bytes — GCM standard
KEY_LENGTH = 32  # bytes — AES-256
KDF_ITERATIONS = 480_000  # legacy OWASP 2023 PBKDF2 for old entries
V2_PREFIX = "v2:"


class AuditEncryption:
    """Encrypts and decrypts audit log entries using AES-256-GCM.

    Parameters
    ----------
    master_key:
        The master secret key from AraxysConfig.  A single domain-separated
        AES-256 key is derived once via HKDF-SHA256.
    """

    def __init__(self, master_key: str) -> None:
        self._master_key = master_key.encode()
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_LENGTH,
            salt=b"araxys-audit-encryption-v2",
            info=b"audit-log-key",
        )
        self._key = hkdf.derive(self._master_key)
        self._aesgcm = AESGCM(self._key)
        self._legacy_key_cache: dict[bytes, bytes] = {}

    def _derive_legacy_key(self, salt: bytes) -> bytes:
        """Derive a legacy per-entry PBKDF2 key (cached by salt)."""
        cached = self._legacy_key_cache.get(salt)
        if cached is not None:
            return cached
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=KEY_LENGTH,
            salt=salt,
            iterations=KDF_ITERATIONS,
        )
        key = kdf.derive(self._master_key)
        if len(self._legacy_key_cache) > 256:
            self._legacy_key_cache.clear()
        self._legacy_key_cache[salt] = key
        return key

    def _derive_key(self, salt: bytes) -> bytes:
        """Backward-compatible helper for legacy PBKDF2 derivation."""
        return self._derive_legacy_key(salt)

    @staticmethod
    def _serialize_entry(entry: AuditEntry) -> bytes:
        """Convert an AuditEntry to JSON bytes for encryption."""
        data = asdict(entry)
        for key, value in data.items():
            if isinstance(value, datetime):
                data[key] = value.isoformat()
        return json.dumps(data, default=str).encode()

    @staticmethod
    def _serialize_dict(data: dict[str, Any]) -> bytes:
        """Convert a dict to JSON bytes for encryption."""
        data = dict(data)
        for key, value in data.items():
            if isinstance(value, datetime):
                data[key] = value.isoformat()
        return json.dumps(data, default=str).encode()

    def encrypt_data(self, data: dict[str, Any]) -> str:
        """Encrypt a pre-serialised dict with the cached HKDF key.

        Returns ``v2:<base64(nonce || ciphertext+tag)>``.
        """
        try:
            plaintext = self._serialize_dict(data)
            nonce = os.urandom(NONCE_LENGTH)
            ciphertext = self._aesgcm.encrypt(nonce, plaintext, None)
            packed = nonce + ciphertext
            return V2_PREFIX + base64.b64encode(packed).decode()
        except Exception as exc:
            raise EncryptionError("encryption") from exc

    def encrypt_entry(self, entry: AuditEntry) -> str:
        """Encrypt an audit entry.

        Returns a ``v2:`` prefixed base64 string containing
        ``nonce || ciphertext+tag`` (HKDF-derived key).
        """
        try:
            plaintext = self._serialize_entry(entry)
            nonce = os.urandom(NONCE_LENGTH)
            ciphertext = self._aesgcm.encrypt(nonce, plaintext, None)
            packed = nonce + ciphertext
            return V2_PREFIX + base64.b64encode(packed).decode()
        except Exception as exc:
            raise EncryptionError("encryption") from exc

    def decrypt_entry(self, encrypted: str) -> dict[str, Any]:
        """Decrypt an audit entry (v2 HKDF or legacy PBKDF2 format)."""
        try:
            if encrypted.startswith(V2_PREFIX):
                raw = base64.b64decode(encrypted[len(V2_PREFIX):])
                nonce = raw[:NONCE_LENGTH]
                ciphertext = raw[NONCE_LENGTH:]
                plaintext = self._aesgcm.decrypt(nonce, ciphertext, None)
            else:
                packed = base64.b64decode(encrypted)
                salt = packed[:SALT_LENGTH]
                nonce = packed[SALT_LENGTH : SALT_LENGTH + NONCE_LENGTH]
                ciphertext = packed[SALT_LENGTH + NONCE_LENGTH :]
                key = self._derive_legacy_key(salt)
                plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
            return json.loads(plaintext)  # type: ignore[no-any-return]
        except Exception as exc:
            raise EncryptionError("decryption") from exc
