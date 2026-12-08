"""Encrypted SQLite token vault.

- Values are encrypted with Fernet (AES-128-CBC + HMAC-SHA256). The plaintext bound inside each
  ciphertext includes the correlation ID and token, so a row copied to another document (or
  token) fails decryption: cross-document access is impossible even with direct DB access.
- Every lookup is keyed by (correlation_id, token).
- The key comes only from settings (`MINIFORGE_VAULT_KEY`). A missing or malformed key raises
  `VaultKeyError`; no fallback key is ever generated.
- DB directory 0700, DB file 0600, `secure_delete` on so revoked values are overwritten.
- Errors and reprs never include values.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

from pydantic import SecretStr

from ..correlation import is_valid_id
from ..errors import TokenCollisionError, TokenNotFoundError, VaultDecryptionError, VaultKeyError
from .types import TOKEN_PATTERN, PHIType

_TOKEN = re.compile(rf"^{TOKEN_PATTERN}$")
_ANY_TOKEN = re.compile(TOKEN_PATTERN)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tokens (
    correlation_id TEXT NOT NULL,
    token          TEXT NOT NULL,
    phi_type       TEXT NOT NULL,
    ciphertext     BLOB NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (correlation_id, token)
)
"""


def _fernet(key: SecretStr | None):
    from cryptography.fernet import Fernet

    if key is None or not key.get_secret_value().strip():
        raise VaultKeyError("vault key is not configured (MINIFORGE_VAULT_KEY)")
    try:
        return Fernet(key.get_secret_value().strip().encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        raise VaultKeyError("vault key is malformed (expected a Fernet key)") from None


class TokenVault:
    def __init__(self, path: Path, key: SecretStr | None):
        self._fernet = _fernet(key)  # validate the key before touching the filesystem
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.path.parent, 0o700)
        if not self.path.exists():
            fd = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)
        os.chmod(self.path, 0o600)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.execute("PRAGMA secure_delete = ON")
        self._conn.execute("PRAGMA journal_mode = DELETE")
        self._conn.execute(_SCHEMA)

    def __repr__(self) -> str:
        return f"TokenVault(path={self.path.name!r})"

    def close(self) -> None:
        self._conn.close()

    # -- helpers -------------------------------------------------------------------
    @staticmethod
    def _check(correlation_id: str, token: str) -> None:
        if not is_valid_id(correlation_id):
            raise ValueError("correlation_id must be a uuid4 string")
        if not isinstance(token, str) or not _TOKEN.match(token):
            raise ValueError("malformed token")

    def _encrypt(self, correlation_id: str, token: str, value: str) -> bytes:
        payload = json.dumps({"c": correlation_id, "t": token, "v": value}, ensure_ascii=False)
        return self._fernet.encrypt(payload.encode("utf-8"))

    def _decrypt(self, correlation_id: str, token: str, ciphertext: bytes) -> str:
        from cryptography.fernet import InvalidToken

        try:
            payload = json.loads(self._fernet.decrypt(ciphertext).decode("utf-8"))
        except (InvalidToken, ValueError):
            raise VaultDecryptionError("vault entry could not be decrypted") from None
        if payload.get("c") != correlation_id or payload.get("t") != token:
            raise VaultDecryptionError("vault entry binding mismatch")
        return payload["v"]

    # -- API -------------------------------------------------------------------------
    def store(self, correlation_id: str, token: str, phi_type: PHIType, value: str) -> None:
        self._check(correlation_id, token)
        if not isinstance(value, str) or not value.strip() or _ANY_TOKEN.search(value) or "[[" in value or "]]" in value:
            # Token syntax inside a value would let a stored value impersonate or collide with tokens.
            raise ValueError("vault values must be non-empty and contain no token syntax")
        with self._lock:
            row = self._conn.execute(
                "SELECT ciphertext FROM tokens WHERE correlation_id=? AND token=?", (correlation_id, token)
            ).fetchone()
            if row is not None:
                if self._decrypt(correlation_id, token, row[0]) != value:
                    raise TokenCollisionError("token already bound to a different value")
                return
            self._conn.execute(
                "INSERT INTO tokens VALUES (?,?,?,?,?)",
                (correlation_id, token, phi_type.value, self._encrypt(correlation_id, token, value),
                 datetime.now(timezone.utc).isoformat()),
            )

    def resolve(self, correlation_id: str, token: str) -> tuple[PHIType, str]:
        self._check(correlation_id, token)
        with self._lock:
            row = self._conn.execute(
                "SELECT phi_type, ciphertext FROM tokens WHERE correlation_id=? AND token=?",
                (correlation_id, token),
            ).fetchone()
        if row is None:
            raise TokenNotFoundError("token not found for this correlation id")
        return PHIType(row[0]), self._decrypt(correlation_id, token, row[1])

    def entries(self, correlation_id: str) -> list[tuple[str, PHIType, str]]:
        """All (token, type, value) for one document. Values are PHI: callers must not log them."""
        if not is_valid_id(correlation_id):
            raise ValueError("correlation_id must be a uuid4 string")
        with self._lock:
            rows = self._conn.execute(
                "SELECT token, phi_type, ciphertext FROM tokens WHERE correlation_id=? ORDER BY token",
                (correlation_id,),
            ).fetchall()
        return [(t, PHIType(p), self._decrypt(correlation_id, t, c)) for t, p, c in rows]

    def iter_all_values(self) -> Iterator[str]:
        """Every value in the vault (for global leak guards). Never log the output."""
        with self._lock:
            rows = self._conn.execute("SELECT correlation_id, token, ciphertext FROM tokens").fetchall()
        for corr, token, ct in rows:
            yield self._decrypt(corr, token, ct)

    def revoke(self, correlation_id: str) -> int:
        if not is_valid_id(correlation_id):
            raise ValueError("correlation_id must be a uuid4 string")
        with self._lock:
            cur = self._conn.execute("DELETE FROM tokens WHERE correlation_id=?", (correlation_id,))
            return cur.rowcount
