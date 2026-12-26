from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption

from .config import secure_private_directory, secure_private_file
from .shared_context import _reject_secret_keys
from .sqlite_utils import connect_sqlite


_SCHEMA = "nodo.agent-federation.v1"
_SCHEMA_V2 = "nodo.agent-federation.v2"
_DOMAIN = "nodo.agent-federation.envelope.v1"
_DOMAIN_V2 = "nodo.agent-federation.envelope.v2"
_AGENT_RE = re.compile(r"^agent_[a-z0-9][a-z0-9_-]{2,39}$")
_OWNER_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,160}$")
_MESSAGE_TYPES = frozenset({"agent.hello", "workflow.proposal", "context.proposal"})
_MAX_PAYLOAD = 16 * 1024


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _canonical(data: dict[str, Any]) -> bytes:
    try:
        return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("Federation envelope must contain finite JSON data.") from exc


class FederationError(ValueError):
    pass


class AgentFederation:
    """Trust registry and signed, replay-protected inbox for remote agent proposals."""

    def __init__(self, database: Path, key_file: Path | None = None) -> None:
        self.database = Path(database).expanduser()
        self.key_file = Path(key_file).expanduser() if key_file else self.database.with_suffix(".identity.key")
        secure_private_directory(self.database.parent)
        secure_private_directory(self.key_file.parent)
        if self.database.is_symlink() or self.key_file.is_symlink():
            raise RuntimeError("Federation identity files cannot be symbolic links.")
        self._aes = AESGCM(self._load_master_key())
        self._init_db()
        secure_private_file(self.database)

    def _load_master_key(self) -> bytes:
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
            raise RuntimeError("Federation identity master key must contain exactly 32 bytes.")
        secure_private_file(self.key_file)
        return raw

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS federated_agents (
                agent_id TEXT PRIMARY KEY, public_key_b64 TEXT NOT NULL, key_id TEXT NOT NULL,
                label TEXT NOT NULL, allowed_types_json TEXT NOT NULL, status TEXT NOT NULL,
                created_at TEXT NOT NULL, revoked_at TEXT, owner_id TEXT NOT NULL DEFAULT 'local-admin'
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS federation_inbox (
                message_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, message_type TEXT NOT NULL,
                issued_at INTEGER NOT NULL, received_at TEXT NOT NULL, payload_json TEXT NOT NULL,
                signature_verified INTEGER NOT NULL, review_status TEXT NOT NULL DEFAULT 'unreviewed',
                owner_id TEXT NOT NULL DEFAULT 'local-admin'
            )""")
            # Additive migration: v1 rows stay in the local-admin namespace. The
            # identifiers remain globally unique (agents should have stable unique IDs),
            # while all reads, writes and trust decisions are owner-filtered.
            for table in ("federated_agents", "federation_inbox"):
                columns = {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
                if "owner_id" not in columns:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'local-admin'")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_federated_agents_owner ON federated_agents(owner_id,status)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_federation_inbox_owner_received ON federation_inbox(owner_id,received_at DESC)")
            # Keep anti-replay IDs independently from the user-visible inbox. The
            # inbox is bounded to 10k rows; trimming it must not reopen a valid
            # five-minute envelope for replay.
            conn.execute("""CREATE TABLE IF NOT EXISTS federation_replay (
                message_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL,
                owner_id TEXT NOT NULL DEFAULT 'local-admin'
            )""")
            replay_columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(federation_replay)").fetchall()}
            if "owner_id" not in replay_columns:
                conn.execute("ALTER TABLE federation_replay ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'local-admin'")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_federation_replay_expiry ON federation_replay(expires_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_federation_replay_owner ON federation_replay(owner_id,expires_at)")
            conn.execute(
                "INSERT OR IGNORE INTO federation_replay(message_id,expires_at,owner_id) "
                "SELECT message_id, issued_at + 300, owner_id FROM federation_inbox"
            )
            conn.execute("""CREATE TABLE IF NOT EXISTS federation_local_identities (
                owner_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL UNIQUE,
                label TEXT NOT NULL,
                allowed_types_json TEXT NOT NULL,
                public_key_b64 TEXT NOT NULL,
                private_ciphertext BLOB NOT NULL,
                key_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""")

    @staticmethod
    def _owner(value: Any) -> str:
        if not isinstance(value, str) or not _OWNER_RE.fullmatch(value.strip()):
            raise FederationError("Federation recipient/workspace identity is invalid.")
        return value.strip()

    def register_agent(self, agent_id: str, public_key_b64: str, label: str,
                       allowed_types: list[str] | None = None, *, owner_id: str = "local-admin") -> dict[str, Any]:
        owner = self._owner(owner_id)
        if not isinstance(agent_id, str) or not _AGENT_RE.fullmatch(agent_id):
            raise FederationError("agent_id must use agent_ followed by 3-40 lowercase letters, digits, '_' or '-'.")
        if not isinstance(label, str) or not label.strip() or len(label.strip()) > 80:
            raise FederationError("label must contain 1 to 80 characters.")
        if not isinstance(public_key_b64, str) or len(public_key_b64) > 128:
            raise FederationError("public key must be bounded base64 Ed25519.")
        try:
            raw = base64.b64decode(public_key_b64, validate=True)
            if len(raw) != 32:
                raise ValueError("wrong key length")
            Ed25519PublicKey.from_public_bytes(raw)
        except (ValueError, TypeError) as exc:
            raise FederationError("public_key_b64 must encode a 32-byte Ed25519 public key.") from exc
        types = allowed_types if allowed_types is not None else ["agent.hello", "workflow.proposal"]
        if not isinstance(types, list) or not 1 <= len(types) <= 3 or any(not isinstance(x, str) or x not in _MESSAGE_TYPES for x in types) or len(types) != len(set(types)):
            raise FederationError("allowed_types must be a unique non-empty subset of supported proposal message types.")
        key_id = hashlib.sha256(raw).hexdigest()
        with self._connect() as conn:
            existing = conn.execute("SELECT public_key_b64,owner_id FROM federated_agents WHERE agent_id=?", (agent_id,)).fetchone()
            if existing and existing["owner_id"] != owner:
                raise FederationError("Agent ID is already allocated to another workspace; use a globally unique agent ID.")
            if existing and existing["public_key_b64"] != public_key_b64:
                raise FederationError("Agent ID is already registered to a different key; revoke it and enroll a new identity.")
            conn.execute(
                "INSERT INTO federated_agents(agent_id,public_key_b64,key_id,label,allowed_types_json,status,created_at,revoked_at,owner_id) VALUES(?,?,?,?,?,'trusted',?,NULL,?) ON CONFLICT(agent_id) DO UPDATE SET label=excluded.label,allowed_types_json=excluded.allowed_types_json,status='trusted',revoked_at=NULL",
                (agent_id, public_key_b64, key_id, label.strip(), json.dumps(types), _now_iso(), owner),
            )
        return self.get_agent(agent_id, owner_id=owner)  # type: ignore[return-value]

    def get_agent(self, agent_id: str, *, owner_id: str = "local-admin") -> dict[str, Any] | None:
        owner = self._owner(owner_id)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM federated_agents WHERE agent_id=? AND owner_id=?", (agent_id, owner)).fetchone()
        if not row:
            return None
        return {"agent_id": row["agent_id"], "key_id": row["key_id"], "label": row["label"],
                "allowed_types": json.loads(row["allowed_types_json"]), "status": row["status"],
                "created_at": row["created_at"], "revoked_at": row["revoked_at"]}

    def list_agents(self, *, owner_id: str = "local-admin") -> list[dict[str, Any]]:
        owner = self._owner(owner_id)
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM federated_agents WHERE owner_id=? ORDER BY created_at DESC", (owner,)).fetchall()
        return [{"agent_id": row["agent_id"], "key_id": row["key_id"], "label": row["label"],
                 "allowed_types": json.loads(row["allowed_types_json"]), "status": row["status"],
                 "created_at": row["created_at"], "revoked_at": row["revoked_at"]} for row in rows]

    def revoke_agent(self, agent_id: str, *, owner_id: str = "local-admin") -> bool:
        owner = self._owner(owner_id)
        with self._connect() as conn:
            cur = conn.execute("UPDATE federated_agents SET status='revoked',revoked_at=? WHERE agent_id=? AND owner_id=? AND status='trusted'",
                               (_now_iso(), agent_id, owner))
            return cur.rowcount == 1

    def _encrypt_private(self, owner: str, agent_id: str, private_key: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        aad = f"nodo-federation-identity-v1|{owner}|{agent_id}".encode("utf-8")
        return nonce + self._aes.encrypt(nonce, private_key, aad)

    def _decrypt_private(self, owner: str, agent_id: str, ciphertext: bytes) -> bytes:
        if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) < 29:
            raise FederationError("La identidad privada local no está disponible; volvé a inscribirla.")
        nonce, body = bytes(ciphertext[:12]), bytes(ciphertext[12:])
        aad = f"nodo-federation-identity-v1|{owner}|{agent_id}".encode("utf-8")
        try:
            raw = self._aes.decrypt(nonce, body, aad)
            if len(raw) != 32:
                raise ValueError("invalid private key length")
            return raw
        except Exception as exc:
            raise FederationError("No se pudo autenticar la identidad cifrada; verificá el archivo clave de Federation.") from exc

    def create_local_identity(self, owner_id: str, label: str = "NODO local agent",
                              allowed_types: list[str] | None = None) -> dict[str, Any]:
        owner = self._owner(owner_id)
        if not isinstance(label, str) or not label.strip() or len(label.strip()) > 80:
            raise FederationError("label must contain 1 to 80 characters.")
        types = allowed_types if allowed_types is not None else ["agent.hello", "workflow.proposal"]
        if not isinstance(types, list) or not 1 <= len(types) <= 3 or any(not isinstance(x, str) or x not in _MESSAGE_TYPES for x in types) or len(types) != len(set(types)):
            raise FederationError("allowed_types must be a unique non-empty subset of supported proposal message types.")
        with self._connect() as conn:
            current = conn.execute("SELECT * FROM federation_local_identities WHERE owner_id=?", (owner,)).fetchone()
            if current:
                return self._identity_public(dict(current), created=False)
        private = Ed25519PrivateKey.generate()
        private_raw = private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        public_raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        agent_id = "agent_" + secrets.token_hex(8)
        public_b64 = base64.b64encode(public_raw).decode("ascii")
        key_id = hashlib.sha256(public_raw).hexdigest()
        now = _now_iso()
        encrypted = self._encrypt_private(owner, agent_id, private_raw)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT * FROM federation_local_identities WHERE owner_id=?", (owner,)).fetchone()
            if existing:
                conn.execute("COMMIT")
                return self._identity_public(dict(existing), created=False)
            conn.execute(
                "INSERT INTO federation_local_identities(owner_id,agent_id,label,allowed_types_json,public_key_b64,private_ciphertext,key_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (owner, agent_id, label.strip(), json.dumps(types), public_b64, encrypted, key_id, now, now),
            )
            conn.execute("COMMIT")
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM federation_local_identities WHERE owner_id=?", (owner,)).fetchone()
        return self._identity_public(dict(row), created=True)

    @staticmethod
    def _identity_public(row: dict[str, Any], *, created: bool) -> dict[str, Any]:
        return {"agent_id": str(row["agent_id"]), "label": str(row["label"]),
                "allowed_types": json.loads(row["allowed_types_json"]),
                "public_key_b64": str(row["public_key_b64"]), "key_id": str(row["key_id"]),
                "created_at": str(row["created_at"]), "created_now": created,
                "private_key_returned": False, "private_key_encrypted_at_rest": True}

    def get_local_identity(self, owner_id: str) -> dict[str, Any] | None:
        owner = self._owner(owner_id)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM federation_local_identities WHERE owner_id=?", (owner,)).fetchone()
        return self._identity_public(dict(row), created=False) if row else None

    def sign_envelope(self, owner_id: str, recipient_owner: str, message_type: str,
                      payload: dict[str, Any], ttl_seconds: int = 300) -> dict[str, Any]:
        owner = self._owner(owner_id)
        recipient = self._owner(recipient_owner)
        if message_type not in _MESSAGE_TYPES:
            raise FederationError("Unsupported federation message type.")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 30 <= ttl_seconds <= 300:
            raise FederationError("ttl_seconds must be between 30 and 300.")
        if not isinstance(payload, dict):
            raise FederationError("Federation payload must be a JSON object.")
        try:
            _reject_secret_keys(payload)
            payload_bytes = _canonical(payload)
        except (ValueError, TypeError) as exc:
            raise FederationError(f"Payload contains invalid or credential-like data: {exc}") from exc
        if len(payload_bytes) > _MAX_PAYLOAD:
            raise FederationError("Federation payload exceeds 16 KiB.")
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM federation_local_identities WHERE owner_id=?", (owner,)).fetchone()
        if row is None:
            raise FederationError("No existe identidad Federation local; creala antes de firmar mensajes.")
        identity = dict(row)
        if message_type not in json.loads(identity["allowed_types_json"]):
            raise FederationError("Message type is not allowed for this local identity.")
        private_raw = self._decrypt_private(owner, str(identity["agent_id"]), identity["private_ciphertext"])
        private = Ed25519PrivateKey.from_private_bytes(private_raw)
        issued_at = int(time.time())
        envelope = {"schema": _SCHEMA_V2, "recipient_owner": recipient,
                    "agent_id": str(identity["agent_id"]), "message_id": "msg_" + secrets.token_urlsafe(18),
                    "message_type": message_type, "issued_at": issued_at,
                    "expires_at": issued_at + ttl_seconds, "payload": payload}
        signature = private.sign(self.signing_payload(envelope))
        envelope["signature"] = base64.b64encode(signature).decode("ascii")
        return envelope

    @staticmethod
    def signing_payload(envelope: dict[str, Any]) -> bytes:
        schema = envelope.get("schema")
        if schema == _SCHEMA:
            fields = ("schema", "agent_id", "message_id", "message_type", "issued_at", "expires_at", "payload")
            domain = _DOMAIN
        elif schema == _SCHEMA_V2:
            fields = ("schema", "recipient_owner", "agent_id", "message_id", "message_type", "issued_at", "expires_at", "payload")
            domain = _DOMAIN_V2
        else:
            raise FederationError("Unsupported federation schema.")
        return _canonical({"domain": domain, **{field: envelope[field] for field in fields}})

    def accept_envelope(self, envelope: Any, now: int | None = None) -> dict[str, Any]:
        now_value = int(time.time()) if now is None else now
        if not isinstance(envelope, dict):
            raise FederationError("Envelope must be a JSON object.")
        schema = envelope.get("schema")
        if schema == _SCHEMA:
            expected_fields = {"schema", "agent_id", "message_id", "message_type", "issued_at", "expires_at", "payload", "signature"}
            owner = "local-admin"  # v1 remains local-installation-only.
        elif schema == _SCHEMA_V2:
            expected_fields = {"schema", "recipient_owner", "agent_id", "message_id", "message_type", "issued_at", "expires_at", "payload", "signature"}
            owner = self._owner(envelope.get("recipient_owner"))
        else:
            raise FederationError("Unsupported federation schema.")
        if set(envelope) != expected_fields:
            raise FederationError("Envelope must contain exactly the signed federation fields.")
        agent_id = envelope.get("agent_id")
        message_id = envelope.get("message_id")
        message_type = envelope.get("message_type")
        issued_at, expires_at = envelope.get("issued_at"), envelope.get("expires_at")
        if not isinstance(agent_id, str) or not _AGENT_RE.fullmatch(agent_id):
            raise FederationError("Invalid agent_id.")
        if not isinstance(message_id, str) or not 8 <= len(message_id) <= 80:
            raise FederationError("message_id must contain 8 to 80 characters.")
        if not isinstance(message_type, str) or message_type not in _MESSAGE_TYPES:
            raise FederationError("Unsupported federation message type.")
        if isinstance(issued_at, bool) or not isinstance(issued_at, int) or isinstance(expires_at, bool) or not isinstance(expires_at, int):
            raise FederationError("issued_at and expires_at must be integer Unix timestamps.")
        if issued_at > now_value + 60 or expires_at <= now_value or expires_at <= issued_at or expires_at - issued_at > 300 or now_value - issued_at > 300:
            raise FederationError("Envelope is expired, not yet valid, or outside the 5-minute validity window.")
        payload = envelope.get("payload")
        if not isinstance(payload, dict):
            raise FederationError("Federation payload must be a JSON object.")
        try:
            _reject_secret_keys(payload)
            payload_bytes = _canonical(payload)
        except (ValueError, TypeError) as exc:
            raise FederationError(f"Payload contains invalid or credential-like data: {exc}") from exc
        if len(payload_bytes) > _MAX_PAYLOAD:
            raise FederationError("Federation payload exceeds 16 KiB.")
        signature_b64 = envelope.get("signature")
        if not isinstance(signature_b64, str) or len(signature_b64) > 128:
            raise FederationError("Signature is missing or too large.")
        with self._connect() as conn:
            agent = conn.execute("SELECT * FROM federated_agents WHERE agent_id=? AND owner_id=? AND status='trusted'", (agent_id, owner)).fetchone()
            if not agent:
                raise FederationError("Agent is unknown or revoked for this recipient workspace.")
            if message_type not in json.loads(agent["allowed_types_json"]):
                raise FederationError("Message type is not allowed for this federated agent.")
            existing = conn.execute("SELECT 1 FROM federation_replay WHERE message_id=? AND expires_at>?", (message_id, now_value)).fetchone()
            if existing:
                raise FederationError("Federation replay detected: message_id already accepted.")
            try:
                signature = base64.b64decode(signature_b64, validate=True)
                if len(signature) != 64:
                    raise ValueError("wrong signature length")
                public = Ed25519PublicKey.from_public_bytes(base64.b64decode(agent["public_key_b64"], validate=True))
                public.verify(signature, self.signing_payload(envelope))
            except (ValueError, TypeError, InvalidSignature, KeyError) as exc:
                raise FederationError("Federation signature verification failed.") from exc
            conn.execute("BEGIN IMMEDIATE")
            try:
                current_agent = conn.execute("SELECT public_key_b64,status,allowed_types_json FROM federated_agents WHERE agent_id=? AND owner_id=?", (agent_id, owner)).fetchone()
                if not current_agent or current_agent["status"] != "trusted" or current_agent["public_key_b64"] != agent["public_key_b64"]:
                    raise FederationError("Federated agent was revoked or its identity changed during verification.")
                if message_type not in json.loads(current_agent["allowed_types_json"]):
                    raise FederationError("Message type is no longer permitted for this federated agent.")
                now_locked = int(time.time())
                conn.execute("DELETE FROM federation_replay WHERE expires_at<=?", (now_locked,))
                if conn.execute("SELECT 1 FROM federation_replay WHERE message_id=? AND expires_at>?", (message_id, now_locked)).fetchone():
                    raise FederationError("Federation replay detected: message_id already accepted.")
                if expires_at <= now_locked or issued_at > now_locked + 60:
                    raise FederationError("Envelope expired while being verified.")
                conn.execute("INSERT INTO federation_replay(message_id,expires_at,owner_id) VALUES(?,?,?)", (message_id, expires_at, owner))
                conn.execute(
                    "INSERT INTO federation_inbox(message_id,agent_id,message_type,issued_at,received_at,payload_json,signature_verified,review_status,owner_id) VALUES(?,?,?,?,?,?,1,'unreviewed',?)",
                    (message_id, agent_id, message_type, issued_at, _now_iso(), json.dumps(payload, ensure_ascii=False, allow_nan=False), owner),
                )
                conn.execute("DELETE FROM federation_inbox WHERE rowid IN (SELECT rowid FROM federation_inbox WHERE owner_id=? ORDER BY received_at DESC LIMIT -1 OFFSET 10000)", (owner,))
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return {"accepted": True, "message_id": message_id, "agent_id": agent_id, "recipient_owner": owner,
                "message_type": message_type, "signature_verified": True, "review_status": "unreviewed", "auto_execution": False}

    def list_inbox(self, limit: int = 100, *, owner_id: str = "local-admin") -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("limit must be an integer.")
        owner = self._owner(owner_id)
        limit = max(1, min(limit, 200))
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM federation_inbox WHERE owner_id=? ORDER BY received_at DESC LIMIT ?", (owner, limit)).fetchall()
        return [{"message_id": r["message_id"], "agent_id": r["agent_id"], "message_type": r["message_type"],
                 "issued_at": r["issued_at"], "received_at": r["received_at"], "payload": json.loads(r["payload_json"]),
                 "signature_verified": bool(r["signature_verified"]), "review_status": r["review_status"]} for r in rows]

    def mark_reviewed(self, message_id: str, decision: str, *, owner_id: str = "local-admin") -> bool:
        if decision not in {"accepted_for_review", "rejected"}:
            raise FederationError("decision must be accepted_for_review or rejected.")
        owner = self._owner(owner_id)
        with self._connect() as conn:
            cur = conn.execute("UPDATE federation_inbox SET review_status=? WHERE message_id=? AND owner_id=? AND review_status='unreviewed'",
                               (decision, message_id, owner))
            return cur.rowcount == 1
