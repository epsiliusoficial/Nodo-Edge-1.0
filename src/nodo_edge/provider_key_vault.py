"""Owner-scoped encrypted BYOK storage for hosted AI provider credentials."""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import ai_providers
from .config import secure_private_directory, secure_private_file
from .sqlite_utils import connect_sqlite


class ProviderKeyVaultError(ValueError):
    """Invalid provider credential or unavailable encrypted storage."""


_PROVIDERS = ai_providers.KEYED_PROVIDERS
_OWNER_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,160}$")


class ProviderKeyVaultService:
    """Store API keys encrypted at rest; secrets are only returned to internal callers."""

    def __init__(self, database: Path | str, key_file: Path | str) -> None:
        self.database = Path(database).expanduser()
        self.key_file = Path(key_file).expanduser()
        secure_private_directory(self.database.parent)
        secure_private_directory(self.key_file.parent)
        if self.database.is_symlink() or self.key_file.is_symlink():
            raise RuntimeError("Provider key vault files cannot be symbolic links.")
        self._aes = AESGCM(self._load_key())
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS provider_api_keys (
                owner_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                ciphertext BLOB NOT NULL,
                fingerprint TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY(owner_id, provider)
            )""")
        secure_private_file(self.database)

    def _load_key(self) -> bytes:
        try:
            descriptor = os.open(self.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raw = self.key_file.read_bytes()
        else:
            raw = secrets.token_bytes(32)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        if len(raw) != 32:
            raise RuntimeError("Provider key vault master key must contain exactly 32 bytes.")
        secure_private_file(self.key_file)
        return raw

    @contextmanager
    def _connect(self):
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        try:
            yield conn
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _owner(value: Any) -> str:
        if not isinstance(value, str) or not _OWNER_RE.fullmatch(value.strip()):
            raise ProviderKeyVaultError("Identidad de cuenta inválida.")
        return value.strip()

    @staticmethod
    def _provider(value: Any) -> str:
        if not isinstance(value, str) or value not in _PROVIDERS:
            raise ProviderKeyVaultError("Proveedor BYOK no admitido. Ollama local no necesita una clave API.")
        return value

    def _encrypt(self, owner: str, provider: str, secret: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        aad = f"nodo-provider-key-v1|{owner}|{provider}".encode("utf-8")
        return nonce + self._aes.encrypt(nonce, secret, aad)

    def _decrypt(self, owner: str, provider: str, ciphertext: bytes) -> str:
        if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) < 29:
            raise ProviderKeyVaultError("La clave cifrada no está disponible; volvé a configurarla.")
        nonce, body = bytes(ciphertext[:12]), bytes(ciphertext[12:])
        aad = f"nodo-provider-key-v1|{owner}|{provider}".encode("utf-8")
        try:
            return self._aes.decrypt(nonce, body, aad).decode("utf-8")
        except Exception as exc:
            raise ProviderKeyVaultError("No se pudo autenticar la clave almacenada; verificá la clave privada del vault.") from exc

    def put(self, owner: str, provider: str, api_key: str) -> dict[str, Any]:
        principal = self._owner(owner)
        provider_name = self._provider(provider)
        if not isinstance(api_key, str) or not 8 <= len(api_key.strip()) <= 512 or any(ord(ch) < 32 or ord(ch) == 127 for ch in api_key):
            raise ProviderKeyVaultError("La clave API debe contener entre 8 y 512 caracteres imprimibles.")
        clean = api_key.strip()
        if not clean or len(clean) < 8:
            raise ProviderKeyVaultError("La clave API está vacía o es demasiado corta.")
        cipher = self._encrypt(principal, provider_name, clean.encode("utf-8"))
        fingerprint = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:12]
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO provider_api_keys(owner_id,provider,ciphertext,fingerprint,created_at,updated_at) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(owner_id,provider) DO UPDATE SET ciphertext=excluded.ciphertext,fingerprint=excluded.fingerprint,updated_at=excluded.updated_at",
                (principal, provider_name, cipher, fingerprint, now, now),
            )
            conn.commit()
        return {"provider": provider_name, "configured": True, "fingerprint": fingerprint, "updated_at": now,
                "credential_source": "owner_encrypted_vault", "secret_returned": False}

    def get(self, owner: str, provider: str) -> str | None:
        principal = self._owner(owner)
        provider_name = self._provider(provider)
        with self._connect() as conn:
            row = conn.execute("SELECT ciphertext FROM provider_api_keys WHERE owner_id=? AND provider=?",
                               (principal, provider_name)).fetchone()
        return self._decrypt(principal, provider_name, row["ciphertext"]) if row else None

    def get_all(self, owner: str) -> dict[str, str]:
        """Return credentials to trusted in-process dispatch only; callers must never serialize them."""
        principal = self._owner(owner)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT provider,ciphertext FROM provider_api_keys WHERE owner_id=?", (principal,)
            ).fetchall()
        return {str(row["provider"]): self._decrypt(principal, str(row["provider"]), row["ciphertext"])
                for row in rows}

    def status(self, owner: str) -> list[dict[str, Any]]:
        principal = self._owner(owner)
        with self._connect() as conn:
            rows = conn.execute("SELECT provider,fingerprint,created_at,updated_at FROM provider_api_keys WHERE owner_id=? ORDER BY provider",
                                (principal,)).fetchall()
        configured = {str(row["provider"]): row for row in rows}
        return [{"provider": provider, "configured": provider in configured,
                 "fingerprint": configured[provider]["fingerprint"] if provider in configured else None,
                 "created_at": configured[provider]["created_at"] if provider in configured else None,
                 "updated_at": configured[provider]["updated_at"] if provider in configured else None,
                 "credential_source": "owner_encrypted_vault" if provider in configured else None,
                 "secret_returned": False} for provider in sorted(_PROVIDERS)]

    def delete(self, owner: str, provider: str) -> bool:
        principal = self._owner(owner)
        provider_name = self._provider(provider)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute("DELETE FROM provider_api_keys WHERE owner_id=? AND provider=?", (principal, provider_name))
            conn.commit()
        return cur.rowcount == 1


__all__ = ["ProviderKeyVaultService", "ProviderKeyVaultError"]
