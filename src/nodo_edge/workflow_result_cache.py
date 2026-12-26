"""Encrypted, owner/project-scoped SQLite cache shared by NODO worker processes.

Only accepted workflow results are written. Prompt material never enters this store;
values are authenticated-encrypted with a private key outside the SQLite database.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import secure_private_directory, secure_private_file
from .sqlite_utils import connect_sqlite


class EncryptedWorkflowResultCache:
    """Bounded multi-process cache with AES-256-GCM authenticated encryption."""

    def __init__(self, database: Path | str, key_file: Path | str, *,
                 ttl_seconds: int = 600, max_entries_per_owner: int = 128,
                 max_entries_total: int = 20_000, max_payload_bytes: int = 256 * 1024) -> None:
        self.database = Path(database).expanduser()
        self.key_file = Path(key_file).expanduser()
        if type(ttl_seconds) is not int or not 30 <= ttl_seconds <= 86_400:
            raise ValueError("ttl_seconds must be from 30 to 86400.")
        if type(max_entries_per_owner) is not int or not 1 <= max_entries_per_owner <= 2048:
            raise ValueError("max_entries_per_owner must be from 1 to 2048.")
        if type(max_entries_total) is not int or not max_entries_per_owner <= max_entries_total <= 250_000:
            raise ValueError("max_entries_total must be between max_entries_per_owner and 250000.")
        self.ttl_seconds = ttl_seconds
        self.max_entries_per_owner = max_entries_per_owner
        self.max_entries_total = max_entries_total
        self.max_payload_bytes = max_payload_bytes
        secure_private_directory(self.database.parent)
        secure_private_directory(self.key_file.parent)
        if self.database.is_symlink() or self.key_file.is_symlink():
            raise RuntimeError("Workflow result cache files cannot be symbolic links.")
        self._key = self._load_or_create_key(self.key_file)
        self._aead = AESGCM(self._key)
        self._init_db()
        secure_private_file(self.database)
        secure_private_file(self.key_file)

    @staticmethod
    def _load_or_create_key(path: Path) -> bytes:
        """Create the key once using O_EXCL so all workers converge on one key."""
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            fd = -1
        else:
            try:
                with os.fdopen(fd, "wb", closefd=True) as stream:
                    stream.write(secrets.token_bytes(32))
                    stream.flush()
                    os.fsync(stream.fileno())
            except Exception:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise

        # Another worker may have won O_EXCL and still be writing the 32-byte key.
        deadline = time.monotonic() + 3.0
        while True:
            if path.is_symlink():
                raise RuntimeError("Workflow result cache key cannot be a symbolic link.")
            try:
                key = path.read_bytes()
            except FileNotFoundError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Workflow result cache key could not be created.")
                time.sleep(0.025)
                continue
            if len(key) == 32:
                return key
            if time.monotonic() >= deadline:
                raise RuntimeError("Workflow result cache key is invalid; refusing to start with an unsafe key.")
            time.sleep(0.025)

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=15000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS ai_workflow_project_result_cache(
                cache_key TEXT PRIMARY KEY,
                owner_digest TEXT NOT NULL,
                nonce BLOB NOT NULL,
                encrypted_payload BLOB NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                last_accessed_at REAL NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_workflow_result_cache_owner_lru ON ai_workflow_project_result_cache(owner_digest,last_accessed_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_workflow_result_cache_expiry ON ai_workflow_project_result_cache(expires_at)")
            conn.execute("DELETE FROM ai_workflow_project_result_cache WHERE expires_at<=?", (time.time(),))

    def _owner_digest(self, owner: str) -> str:
        return hmac.new(self._key, b"owner\0" + owner.encode("utf-8"), hashlib.sha256).hexdigest()

    def _entry_key(self, owner: str, project_id: str, signature: str) -> tuple[str, str]:
        material = b"entry\0" + owner.encode("utf-8") + b"\0" + project_id.encode("utf-8") + b"\0" + signature.encode("ascii")
        return hmac.new(self._key, material, hashlib.sha256).hexdigest(), self._owner_digest(owner)

    def get(self, owner: str, project_id: str, signature: str) -> dict[str, Any] | None:
        cache_key, _owner_digest = self._entry_key(owner, project_id, signature)
        now = time.time()
        with self._connect() as conn:
            row = conn.execute("SELECT nonce,encrypted_payload,expires_at FROM ai_workflow_project_result_cache WHERE cache_key=?",
                               (cache_key,)).fetchone()
            if row is None:
                return None
            if float(row["expires_at"]) <= now:
                conn.execute("DELETE FROM ai_workflow_project_result_cache WHERE cache_key=?", (cache_key,))
                return None
            try:
                plaintext = self._aead.decrypt(bytes(row["nonce"]), bytes(row["encrypted_payload"]), cache_key.encode("ascii"))
                value = json.loads(plaintext.decode("utf-8"))
            except (InvalidTag, UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
                # Corrupt or tampered cache entries are discarded as misses, never returned.
                conn.execute("DELETE FROM ai_workflow_project_result_cache WHERE cache_key=?", (cache_key,))
                return None
            if not isinstance(value, dict) or not isinstance(value.get("completion"), str) or not value.get("completion", "").strip():
                conn.execute("DELETE FROM ai_workflow_project_result_cache WHERE cache_key=?", (cache_key,))
                return None
            conn.execute("UPDATE ai_workflow_project_result_cache SET last_accessed_at=? WHERE cache_key=?",
                         (now, cache_key))
            return value

    def put(self, owner: str, project_id: str, signature: str, value: dict[str, Any]) -> bool:
        if not isinstance(value, dict):
            return False
        try:
            plaintext = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError):
            return False
        if not plaintext or len(plaintext) > self.max_payload_bytes:
            return False
        cache_key, owner_digest = self._entry_key(owner, project_id, signature)
        nonce = secrets.token_bytes(12)
        encrypted = self._aead.encrypt(nonce, plaintext, cache_key.encode("ascii"))
        now = time.time()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM ai_workflow_project_result_cache WHERE expires_at<=?", (now,))
            conn.execute("""INSERT INTO ai_workflow_project_result_cache
                (cache_key,owner_digest,nonce,encrypted_payload,created_at,expires_at,last_accessed_at)
                VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(cache_key) DO UPDATE SET owner_digest=excluded.owner_digest,
                    nonce=excluded.nonce,encrypted_payload=excluded.encrypted_payload,
                    created_at=excluded.created_at,expires_at=excluded.expires_at,
                    last_accessed_at=excluded.last_accessed_at""",
                (cache_key, owner_digest, nonce, encrypted, now, now + self.ttl_seconds, now))
            conn.execute("""DELETE FROM ai_workflow_project_result_cache
                WHERE cache_key IN (
                    SELECT cache_key FROM ai_workflow_project_result_cache
                    WHERE owner_digest=? ORDER BY last_accessed_at DESC
                    LIMIT -1 OFFSET ?
                )""", (owner_digest, self.max_entries_per_owner))
            conn.execute("""DELETE FROM ai_workflow_project_result_cache
                WHERE cache_key IN (
                    SELECT cache_key FROM ai_workflow_project_result_cache
                    ORDER BY last_accessed_at DESC LIMIT -1 OFFSET ?
                )""", (self.max_entries_total,))
            conn.commit()
        return True

    def stats(self, owner: str | None = None) -> dict[str, Any]:
        now = time.time()
        with self._connect() as conn:
            conn.execute("DELETE FROM ai_workflow_project_result_cache WHERE expires_at<=?", (now,))
            if owner is None:
                row = conn.execute("SELECT COUNT(*) AS count,MIN(expires_at) AS next_expiry FROM ai_workflow_project_result_cache").fetchone()
            else:
                row = conn.execute("SELECT COUNT(*) AS count,MIN(expires_at) AS next_expiry FROM ai_workflow_project_result_cache WHERE owner_digest=?",
                                   (self._owner_digest(owner),)).fetchone()
        return {"entries": int(row["count"] or 0), "next_expiry_epoch": row["next_expiry"],
                "ttl_seconds": self.ttl_seconds, "encryption": "AES-256-GCM",
                "storage": "shared_sqlite_encrypted_payloads", "prompts_persisted": False}


__all__ = ["EncryptedWorkflowResultCache"]
