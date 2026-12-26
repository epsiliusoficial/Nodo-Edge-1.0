from __future__ import annotations

import json
import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from .sqlite_utils import connect_sqlite


_NAMESPACE_RE = re.compile(r"^[a-z][a-z0-9._-]{0,47}$")
_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$")
_SECRET_MARKERS = {"token", "password", "passwd", "secret", "credential", "authorization", "cookie"}
_SECRET_COMPOUNDS = {"apikey", "privatekey", "secretkey", "accesskey", "clientkey", "signingkey"}
_MAX_VALUE_BYTES = 16 * 1024
_MAX_TTL_SECONDS = 7 * 24 * 60 * 60


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _json(value: Any) -> str:
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ValueError("Context value must be finite JSON-compatible data.") from exc
    if len(encoded.encode("utf-8")) > _MAX_VALUE_BYTES:
        raise ValueError(f"Context value exceeds {_MAX_VALUE_BYTES} bytes.")
    _reject_secret_keys(value)
    return encoded


def _reject_secret_keys(value: Any, depth: int = 0) -> None:
    if depth > 12:
        raise ValueError("Context nesting exceeds 12 levels.")
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str) or len(key) > 96:
                raise ValueError("Context object keys must be strings of at most 96 characters.")
            # Split snake/kebab/camel case before checking. Compact adjacent
            # tokens catch api_key/privateKey without treating ordinary words
            # such as "secretary" as credentials.
            expanded = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", key)
            expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", expanded)
            tokens = [part.casefold() for part in re.split(r"[^A-Za-z0-9]+", expanded) if part]
            compounds = {tokens[i] + tokens[i + 1] for i in range(len(tokens) - 1)}
            if any(token in _SECRET_MARKERS or token in _SECRET_COMPOUNDS for token in tokens) or compounds.intersection(_SECRET_COMPOUNDS):
                raise ValueError(f"Context cannot store credential-like field '{key}'. Use a secret manager instead.")
            _reject_secret_keys(child, depth + 1)
    elif isinstance(value, list):
        if len(value) > 500:
            raise ValueError("Context arrays may contain at most 500 items.")
        for child in value:
            _reject_secret_keys(child, depth + 1)


class SharedContextStore:
    """Versioned, expiring, owner/audience-scoped JSON context; no implicit public sharing."""

    def __init__(self, database: Path) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS shared_context (
                    context_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    context_key TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    audience_json TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    UNIQUE(namespace, context_key, owner)
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_context_expiry ON shared_context(expires_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_context_owner ON shared_context(owner, updated_at DESC)")
            conn.execute("""CREATE TABLE IF NOT EXISTS shared_context_audience (
                context_id TEXT NOT NULL REFERENCES shared_context(context_id) ON DELETE CASCADE,
                principal TEXT NOT NULL,
                PRIMARY KEY(context_id, principal)
            )""")
            # One-time migration from the early JSON-only audience representation.
            rows = conn.execute("SELECT context_id,audience_json FROM shared_context").fetchall()
            for row in rows:
                try:
                    recipients = json.loads(row["audience_json"])
                except (json.JSONDecodeError, TypeError):
                    recipients = []
                if isinstance(recipients, list):
                    for recipient in recipients:
                        if isinstance(recipient, str) and recipient:
                            conn.execute("INSERT OR IGNORE INTO shared_context_audience(context_id,principal) VALUES(?,?)", (row["context_id"], recipient))
            conn.execute("CREATE INDEX IF NOT EXISTS idx_context_audience_principal ON shared_context_audience(principal,context_id)")

    @staticmethod
    def _validate_namespace_key(namespace: str, key: str) -> None:
        if not isinstance(namespace, str) or not _NAMESPACE_RE.fullmatch(namespace):
            raise ValueError("namespace must match ^[a-z][a-z0-9._-]{0,47}$.")
        if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
            raise ValueError("key must contain 1 to 96 safe characters.")

    @staticmethod
    def _validate_audience(audience: list[str]) -> list[str]:
        if not isinstance(audience, list) or len(audience) > 20 or any(not isinstance(x, str) or not x or len(x) > 120 for x in audience):
            raise ValueError("audience must contain at most 20 principal names.")
        if len(audience) != len(set(audience)):
            raise ValueError("audience contains duplicate principals.")
        if "local-admin" in audience or "*" in audience:
            raise ValueError("Shared context cannot be published globally; name each recipient explicitly.")
        return sorted(audience)

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "context_id": row["context_id"], "namespace": row["namespace"], "key": row["context_key"],
            "owner": row["owner"], "audience": json.loads(row["audience_json"]),
            "value": json.loads(row["value_json"]), "version": int(row["version"]),
            "created_at": row["created_at"], "updated_at": row["updated_at"], "expires_at": row["expires_at"],
        }

    def _can_read(self, row: sqlite3.Row, principal: str, is_admin: bool) -> bool:
        if is_admin or row["owner"] == principal:
            return True
        try:
            audience = json.loads(row["audience_json"])
        except (json.JSONDecodeError, TypeError):
            return False
        return principal in audience

    def create(self, namespace: str, key: str, value: Any, owner: str, audience: list[str] | None = None, ttl_seconds: int = 3600) -> dict[str, Any]:
        self._validate_namespace_key(namespace, key)
        if not isinstance(owner, str) or not owner or len(owner) > 120:
            raise ValueError("owner is invalid.")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 60 <= ttl_seconds <= _MAX_TTL_SECONDS:
            raise ValueError("ttl_seconds must be between 60 and 604800.")
        audience_value = self._validate_audience(audience or [])
        encoded = _json(value)
        now = _now()
        context_id = "ctx_" + uuid.uuid4().hex[:20]
        with self._connect() as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO shared_context VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (context_id, namespace, key, owner, json.dumps(audience_value), encoded, 1, _iso(now), _iso(now), _iso(now + timedelta(seconds=ttl_seconds))),
                )
                conn.executemany("INSERT INTO shared_context_audience(context_id,principal) VALUES(?,?)", [(context_id, recipient) for recipient in audience_value])
                conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise ValueError("A context item with this namespace/key already exists for this owner.") from exc
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        return self.get(context_id, owner, is_admin=False)

    def get(self, context_id: str, principal: str, is_admin: bool = False) -> dict[str, Any] | None:
        if not isinstance(context_id, str) or len(context_id) > 64:
            return None
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM shared_context WHERE context_id=?", (context_id,)).fetchone()
            if row is None:
                return None
            if row["expires_at"] <= _iso(_now()):
                conn.execute("DELETE FROM shared_context WHERE context_id=?", (context_id,))
                return None
            if not self._can_read(row, principal, is_admin):
                return None
        return self._row(row)

    def list_for(self, principal: str, is_admin: bool = False, namespace: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("limit must be an integer.")
        limit = max(1, min(limit, 200))
        now = _iso(_now())
        with self._connect() as conn:
            conn.execute("DELETE FROM shared_context WHERE expires_at<=?", (now,))
            if is_admin:
                rows = conn.execute("SELECT * FROM shared_context WHERE (? IS NULL OR namespace=?) ORDER BY updated_at DESC LIMIT ?", (namespace, namespace, limit)).fetchall()
            else:
                rows = conn.execute(
                    "SELECT DISTINCT c.* FROM shared_context c LEFT JOIN shared_context_audience a ON a.context_id=c.context_id WHERE (c.owner=? OR a.principal=?) AND (? IS NULL OR c.namespace=?) ORDER BY c.updated_at DESC LIMIT ?",
                    (principal, principal, namespace, namespace, limit),
                ).fetchall()
        return [self._row(row) for row in rows if self._can_read(row, principal, is_admin)]

    def update(self, context_id: str, principal: str, expected_version: int, value: Any,
               is_admin: bool = False, ttl_seconds: int | None = None,
               audience: list[str] | None = None) -> dict[str, Any]:
        """Atomically update a context value, optional expiry and optional audience.

        Keeping the ACL update in the same SQLite transaction prevents a window in
        which newly written team knowledge is visible to a stale audience snapshot.
        Existing callers retain the previous behavior when ``audience`` is omitted.
        """
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            raise ValueError("expected_version must be a positive integer.")
        if ttl_seconds is not None and (isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 60 <= ttl_seconds <= _MAX_TTL_SECONDS):
            raise ValueError(f"ttl_seconds must be between 60 and {_MAX_TTL_SECONDS}.")
        audience_value = self._validate_audience(audience) if audience is not None else None
        encoded = _json(value)
        moment = _now()
        now = _iso(moment)
        expiry = _iso(moment + timedelta(seconds=ttl_seconds)) if ttl_seconds is not None else None
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM shared_context WHERE context_id=?", (context_id,)).fetchone()
            if row is None or row["expires_at"] <= now:
                conn.execute("ROLLBACK")
                raise KeyError("Context item not found or expired.")
            if not is_admin and row["owner"] != principal:
                conn.execute("ROLLBACK")
                raise PermissionError("Only the owner may update shared context.")
            if int(row["version"]) != expected_version:
                conn.execute("ROLLBACK")
                raise RuntimeError("Context version conflict; fetch the latest version before retrying.")
            if expiry is None:
                conn.execute("UPDATE shared_context SET value_json=?, version=version+1, updated_at=? WHERE context_id=? AND version=?", (encoded, now, context_id, expected_version))
            else:
                conn.execute("UPDATE shared_context SET value_json=?, version=version+1, updated_at=?, expires_at=? WHERE context_id=? AND version=?", (encoded, now, expiry, context_id, expected_version))
            if audience_value is not None:
                conn.execute("UPDATE shared_context SET audience_json=? WHERE context_id=?", (json.dumps(audience_value), context_id))
                conn.execute("DELETE FROM shared_context_audience WHERE context_id=?", (context_id,))
                conn.executemany("INSERT INTO shared_context_audience(context_id,principal) VALUES(?,?)", [(context_id, recipient) for recipient in audience_value])
            conn.execute("COMMIT")
        return self.get(context_id, principal, is_admin)  # type: ignore[return-value]

    def share(self, context_id: str, principal: str, audience: list[str], is_admin: bool = False) -> dict[str, Any]:
        audience_value = self._validate_audience(audience)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM shared_context WHERE context_id=? AND expires_at>?", (context_id, _iso(_now()))).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise KeyError("Context item not found or expired.")
            if not is_admin and row["owner"] != principal:
                conn.execute("ROLLBACK")
                raise PermissionError("Only the owner may change the audience.")
            conn.execute("UPDATE shared_context SET audience_json=?, updated_at=? WHERE context_id=?", (json.dumps(audience_value), _iso(_now()), context_id))
            conn.execute("DELETE FROM shared_context_audience WHERE context_id=?", (context_id,))
            conn.executemany("INSERT INTO shared_context_audience(context_id,principal) VALUES(?,?)", [(context_id, recipient) for recipient in audience_value])
            conn.execute("COMMIT")
        return self.get(context_id, principal, is_admin)  # type: ignore[return-value]


    def delete(self, context_id: str, principal: str, is_admin: bool = False) -> bool:
        with self._connect() as conn:
            if is_admin:
                cur = conn.execute("DELETE FROM shared_context WHERE context_id=?", (context_id,))
            else:
                cur = conn.execute("DELETE FROM shared_context WHERE context_id=? AND owner=?", (context_id, principal))
            return cur.rowcount == 1
