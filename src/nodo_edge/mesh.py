from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import sqlite3
import threading
import uuid
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import net_policy
from .signing import _atomic_write, _key_id, _load_private_key
from .sqlite_utils import connect_sqlite


MESH_SCHEMA = "nodo.mesh.v1"
MESH_DOMAIN = "nodo.mesh.message.v1"
SUPPORTED_MESSAGE_TYPES = frozenset({"telemetry.snapshot"})
_NODE_ID_RE = re.compile(r"^node_[a-f0-9]{16}$")
_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_METRIC_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,47}$")
MAX_PEER_MESSAGES_PER_DAY = 1000
MAX_TOTAL_MESSAGES_PER_DAY = 10000
MAX_REMOTE_DEVICES_PER_PEER = 1000
MAX_REMOTE_SNAPSHOT_HEADS = 10000
MAX_MESSAGE_HISTORY = 10000
MAX_OUTBOX_ITEMS = 5000
MAX_OUTBOX_ITEMS_PER_PEER = 1000
MAX_OUTBOX_RECORDS = 10000


class MeshError(ValueError):
    pass


def _canonical(data: dict[str, Any]) -> bytes:
    body = {"domain": MESH_DOMAIN, "message": data}
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise MeshError("Datetime values must include a timezone.")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_time(value: Any) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise MeshError("issued_at/observed_at must be a bounded ISO-8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise MeshError("Timestamp is not valid ISO-8601.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise MeshError("Timestamp must include a timezone.")
    return parsed.astimezone(timezone.utc)


def mesh_https_transport(endpoint_url: str, envelope: dict[str, Any]) -> dict[str, Any]:
    """Deliver one signed Mesh envelope over pinned HTTPS without redirects."""
    endpoint = MeshService._validate_endpoint(endpoint_url)
    body = json.dumps(envelope, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(body) > 20 * 1024:
        raise MeshError("Mesh envelope exceeds 20 KiB.")
    try:
        response = net_policy.https_request(
            endpoint, method="POST", body=body, timeout=12, max_bytes=24 * 1024,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
    except net_policy.EgressBlocked as exc:
        raise MeshError(f"Mesh egress blocked: {exc}") from exc
    if not 200 <= response.status < 300:
        raise MeshError(f"Mesh inbox returned HTTP {response.status}.")
    try:
        result = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MeshError("Mesh inbox response is not valid UTF-8 JSON.") from exc
    if not isinstance(result, dict):
        raise MeshError("Mesh inbox response must be a JSON object.")
    return result


class MeshService:
    """Signed, allow-listed, replay-protected node-to-node message foundation.

    It deliberately accepts only telemetry snapshots in the current protocol. Messages are
    stored separately and never merged into local trusted telemetry tables.
    """

    def __init__(self, data_dir: Path, local_node_id: str | None = None) -> None:
        self.root = data_dir.resolve() / "mesh"
        if self.root.is_symlink():
            raise MeshError("Mesh data directory cannot be a symbolic link.")
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.root.is_symlink() or not self.root.is_dir():
            raise MeshError("Mesh data path must be a regular directory.")
        try:
            self.root.chmod(0o700)
        except OSError:
            pass
        self.private_path = self.root / "node-private.pem"
        self.public_path = self.root / "node-public.pem"
        self.peers_path = self.root / "peers.json"
        self.database_path = self.root / "mesh.sqlite3"
        for protected_path in (self.private_path, self.public_path, self.peers_path, self.database_path):
            if protected_path.is_symlink():
                raise MeshError(f"Mesh protected path cannot be a symbolic link: {protected_path.name}.")
        self.local_node_id_override = local_node_id
        self._lock = threading.RLock()
        self._init_db()

    def _init_db(self) -> None:
        if self.database_path.is_symlink():
            raise MeshError("Mesh database cannot be a symbolic link.")
        with connect_sqlite(self.database_path, timeout=5) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("CREATE TABLE IF NOT EXISTS mesh_messages (message_id TEXT PRIMARY KEY, sender_id TEXT NOT NULL, message_type TEXT NOT NULL, received_at TEXT NOT NULL, payload_json TEXT NOT NULL, snapshot_state TEXT NOT NULL DEFAULT 'legacy')")
            message_columns = {row[1] for row in db.execute("PRAGMA table_info(mesh_messages)").fetchall()}
            if "snapshot_state" not in message_columns:
                db.execute("ALTER TABLE mesh_messages ADD COLUMN snapshot_state TEXT NOT NULL DEFAULT 'legacy'")
            db.execute("CREATE INDEX IF NOT EXISTS idx_mesh_messages_received ON mesh_messages(received_at)")
            db.execute("""CREATE TABLE IF NOT EXISTS mesh_replay_ids (
                message_id TEXT PRIMARY KEY, sender_id TEXT NOT NULL, message_type TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL, envelope_sha256 TEXT NOT NULL DEFAULT '', received_at TEXT NOT NULL
            )""")
            replay_columns = {row[1] for row in db.execute("PRAGMA table_info(mesh_replay_ids)").fetchall()}
            if "envelope_sha256" not in replay_columns:
                # Previous ledger revisions stored only the payload hash; the first exact retry
                # safely upgrades its fingerprint to include all signed envelope fields.
                db.execute("ALTER TABLE mesh_replay_ids ADD COLUMN envelope_sha256 TEXT NOT NULL DEFAULT ''")
            db.execute("CREATE INDEX IF NOT EXISTS idx_mesh_replay_sender_received ON mesh_replay_ids(sender_id,received_at)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_mesh_replay_received ON mesh_replay_ids(received_at)")
            # Backfill replay fingerprints from v0.9 message history so upgrades retain anti-replay.
            legacy_rows = db.execute("SELECT message_id,sender_id,message_type,payload_json,received_at FROM mesh_messages").fetchall()
            for legacy in legacy_rows:
                payload_hash = hashlib.sha256(legacy[3].encode("utf-8")).hexdigest()
                db.execute("INSERT OR IGNORE INTO mesh_replay_ids(message_id,sender_id,message_type,payload_sha256,received_at) VALUES(?,?,?,?,?)", (legacy[0],legacy[1],legacy[2],payload_hash,legacy[4]))
            db.execute("""CREATE TABLE IF NOT EXISTS mesh_snapshot_heads (
                sender_id TEXT NOT NULL, device_id TEXT NOT NULL, snapshot_id TEXT NOT NULL,
                observed_at TEXT NOT NULL, message_id TEXT NOT NULL, payload_json TEXT NOT NULL,
                received_at TEXT NOT NULL, PRIMARY KEY(sender_id, device_id)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS mesh_outbox (
                message_id TEXT PRIMARY KEY, recipient_id TEXT NOT NULL, endpoint_url TEXT NOT NULL,
                envelope_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TEXT NOT NULL,
                lease_until TEXT, lease_token TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                last_attempt_at TEXT, delivered_at TEXT, last_error TEXT
            )""")
            outbox_columns = {row[1] for row in db.execute("PRAGMA table_info(mesh_outbox)").fetchall()}
            if "expires_at" not in outbox_columns:
                # Databases created during early 0.10 development migrate conservatively.
                db.execute("ALTER TABLE mesh_outbox ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''")
                db.execute("UPDATE mesh_outbox SET expires_at=created_at WHERE expires_at='' ")
            if "lease_token" not in outbox_columns:
                db.execute("ALTER TABLE mesh_outbox ADD COLUMN lease_token TEXT")
                # Old in-flight leases cannot be fenced; release them after upgrade.
                db.execute("UPDATE mesh_outbox SET status='pending',lease_until=NULL WHERE status='sending'")
            db.execute("CREATE INDEX IF NOT EXISTS idx_mesh_outbox_due ON mesh_outbox(status,next_attempt_at)")
        try:
            self.database_path.chmod(0o600)
        except OSError:
            pass

    def init_identity(self, password: bytes) -> dict[str, str]:
        if not isinstance(password, bytes) or len(password) < 12:
            raise MeshError("Mesh identity password must contain at least 12 bytes.")
        if any(path.exists() or path.is_symlink() for path in (self.private_path, self.public_path)):
            raise MeshError("Node identity already exists; do not overwrite it.")
        private = Ed25519PrivateKey.generate()
        public = private.public_key()
        private_pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password))
        public_pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        _atomic_write(self.private_path, private_pem, 0o600)
        try:
            _atomic_write(self.public_path, public_pem, 0o644)
        except Exception:
            self.private_path.unlink(missing_ok=True)
            raise
        return self.public_identity()

    def public_identity(self) -> dict[str, str]:
        if not self.public_path.is_file() or self.public_path.is_symlink():
            raise MeshError("Node identity is not initialized. Run `nodo-edge mesh init`.")
        try:
            key = serialization.load_pem_public_key(self.public_path.read_bytes())
        except (OSError, ValueError, TypeError) as exc:
            raise MeshError("Node public identity is invalid.") from exc
        if not isinstance(key, Ed25519PublicKey):
            raise MeshError("Node identity must be Ed25519.")
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        key_id = _key_id(key)
        derived_node_id = f"node_{key_id[:16]}"
        node_id = self.local_node_id_override or derived_node_id
        if not isinstance(node_id, str) or not _NODE_ID_RE.fullmatch(node_id) or node_id != derived_node_id:
            raise MeshError("Local node_id must match its Ed25519 public-key fingerprint.")
        return {"node_id": node_id, "key_id": key_id, "algorithm": "Ed25519", "public_key": base64.b64encode(raw).decode("ascii")}

    def register_peer(self, node_id: str, public_key_b64: str, allowed_message_types: list[str] | None = None) -> dict[str, Any]:
        if not isinstance(node_id, str) or not _NODE_ID_RE.fullmatch(node_id):
            raise MeshError("Peer node_id must use node_ plus 16 lowercase hexadecimal characters.")
        local = self.public_identity()
        if node_id == local["node_id"]:
            raise MeshError("A node cannot trust itself as a peer.")
        if not isinstance(public_key_b64, str) or len(public_key_b64) > 128:
            raise MeshError("Peer public key must be bounded base64 Ed25519.")
        try:
            raw = base64.b64decode(public_key_b64, validate=True)
            if len(raw) != 32:
                raise ValueError("wrong length")
            public_key = Ed25519PublicKey.from_public_bytes(raw)
        except (ValueError, TypeError) as exc:
            raise MeshError("Peer public key is not valid Ed25519 base64.") from exc
        key_id = _key_id(public_key)
        if node_id != f"node_{key_id[:16]}":
            raise MeshError("Peer node_id does not match the supplied public key fingerprint.")
        selected = allowed_message_types if allowed_message_types is not None else ["telemetry.snapshot"]
        if not isinstance(selected, list) or not selected or len(selected) > 1 or any(not isinstance(item, str) or item not in SUPPORTED_MESSAGE_TYPES for item in selected):
            raise MeshError("Only the telemetry.snapshot message type can be trusted in the current protocol.")
        with self._lock:
            peers = self._read_peers()
            existing = peers.get(node_id)
            if existing and existing.get("key_id") != key_id:
                raise MeshError("Peer identity key changed. Revoke the old peer and explicitly enroll the new key.")
            peers[node_id] = {"node_id": node_id, "key_id": key_id, "public_key": public_key_b64, "allowed_message_types": sorted(set(selected)), "active": True}
            self._write_peers(peers)
        return {"node_id": node_id, "key_id": key_id, "allowed_message_types": sorted(set(selected)), "active": True}

    def revoke_peer(self, node_id: str) -> bool:
        if not isinstance(node_id, str) or not _NODE_ID_RE.fullmatch(node_id):
            raise MeshError("Invalid peer node_id.")
        with self._lock:
            peers = self._read_peers()
            peer = peers.get(node_id)
            if not peer:
                return False
            peer["active"] = False
            self._write_peers(peers)
            return True

    def list_peers(self) -> list[dict[str, Any]]:
        peers = self._read_peers()
        return [{key: item.get(key) for key in ("node_id", "key_id", "allowed_message_types", "active")} for item in sorted(peers.values(), key=lambda item: item["node_id"])]

    def create_envelope(self, recipient_id: str, message_type: str, payload: dict[str, Any], password: bytes, *, now: datetime | None = None) -> dict[str, Any]:
        identity = self.public_identity()
        if not isinstance(recipient_id, str) or not _NODE_ID_RE.fullmatch(recipient_id):
            raise MeshError("Invalid recipient node_id.")
        if not isinstance(message_type, str) or message_type not in SUPPORTED_MESSAGE_TYPES:
            raise MeshError("Unsupported Mesh message type.")
        self._validate_payload(message_type, payload)
        if not self.private_path.is_file() or self.private_path.is_symlink():
            raise MeshError("Node private identity is missing or unsafe.")
        try:
            private = _load_private_key(self.private_path.read_bytes(), password)
        except (OSError, ValueError, TypeError) as exc:
            raise MeshError("Unable to unlock node private identity.") from exc
        public_raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if base64.b64encode(public_raw).decode("ascii") != identity["public_key"]:
            raise MeshError("Node private and public identities do not match.")
        issued_at = now or datetime.now(timezone.utc)
        envelope = {
            "schema": MESH_SCHEMA,
            "message_id": str(uuid.uuid4()),
            "sender_id": identity["node_id"],
            "recipient_id": recipient_id,
            "issued_at": _iso_utc(issued_at),
            "message_type": message_type,
            "key_id": identity["key_id"],
            "payload": payload,
        }
        envelope["signature"] = base64.b64encode(private.sign(_canonical(envelope))).decode("ascii")
        return envelope

    def accept_envelope(self, envelope: Any, *, now: datetime | None = None) -> dict[str, Any]:
        if not isinstance(envelope, dict) or set(envelope) != {"schema", "message_id", "sender_id", "recipient_id", "issued_at", "message_type", "key_id", "payload", "signature"}:
            raise MeshError("Mesh envelope has an invalid shape.")
        try:
            encoded_envelope = json.dumps(envelope, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError, OverflowError) as exc:
            raise MeshError("Mesh envelope must contain only finite JSON values.") from exc
        if len(encoded_envelope) > 20 * 1024:
            raise MeshError("Mesh envelope exceeds 20 KiB.")
        if envelope.get("schema") != MESH_SCHEMA:
            raise MeshError("Unsupported Mesh schema.")
        message_id = envelope.get("message_id")
        try:
            uuid.UUID(message_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise MeshError("message_id must be a UUID.") from exc
        identity = self.public_identity()
        if envelope.get("recipient_id") != identity["node_id"]:
            raise MeshError("Mesh message is addressed to another node.")
        sender_id = envelope.get("sender_id")
        if not isinstance(sender_id, str) or not _NODE_ID_RE.fullmatch(sender_id):
            raise MeshError("Invalid sender_id.")
        message_type = envelope.get("message_type")
        if not isinstance(message_type, str) or message_type not in SUPPORTED_MESSAGE_TYPES:
            raise MeshError("Unsupported Mesh message type.")
        issued_at = _parse_time(envelope.get("issued_at"))
        reference = now or datetime.now(timezone.utc)
        if reference.tzinfo is None or reference.utcoffset() is None:
            raise MeshError("Internal verifier time must be timezone-aware.")
        age_seconds = (reference.astimezone(timezone.utc) - issued_at).total_seconds()
        # Store-and-forward allows delayed delivery for up to seven days. Future-dated
        # messages still receive only five minutes of clock-skew tolerance.
        if age_seconds < -300:
            raise MeshError("Mesh message timestamp is more than 5 minutes in the future.")
        if age_seconds > 7 * 24 * 60 * 60:
            raise MeshError("Mesh message expired: store-and-forward accepts messages for at most 7 days.")
        self._validate_payload(message_type, envelope.get("payload"))
        peers = self._read_peers()
        peer = peers.get(sender_id)
        if not peer or not peer.get("active"):
            raise MeshError("Sender is not an active trusted Mesh peer.")
        if message_type not in peer.get("allowed_message_types", []):
            raise MeshError("Peer is not authorized to send this message type.")
        if envelope.get("key_id") != peer.get("key_id"):
            raise MeshError("Sender key identifier does not match the enrolled peer.")
        try:
            raw_public = base64.b64decode(peer["public_key"], validate=True)
            public = Ed25519PublicKey.from_public_bytes(raw_public)
            signature = base64.b64decode(envelope.get("signature", ""), validate=True)
            if len(signature) != 64:
                raise ValueError("Invalid signature size.")
            unsigned = {key: value for key, value in envelope.items() if key != "signature"}
            public.verify(signature, _canonical(unsigned))
        except (InvalidSignature, ValueError, TypeError, KeyError) as exc:
            raise MeshError("Mesh message signature is invalid.") from exc
        received_at = _iso_utc(datetime.now(timezone.utc))
        payload_json = json.dumps(envelope["payload"], ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        snapshot = envelope["payload"]
        observed_at = _iso_utc(_parse_time(snapshot["observed_at"]))
        snapshot_state = "stale"
        try:
            with connect_sqlite(self.database_path, timeout=5, isolation_level=None) as db:
                db.execute("PRAGMA busy_timeout=5000")
                db.execute("BEGIN IMMEDIATE")
                payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
                unsigned_envelope = {key: value for key, value in envelope.items() if key != "signature"}
                envelope_hash = hashlib.sha256(_canonical(unsigned_envelope)).hexdigest()
                existing = db.execute("SELECT sender_id,message_type,received_at,payload_sha256,envelope_sha256 FROM mesh_replay_ids WHERE message_id=?", (message_id,)).fetchone()
                if existing:
                    same_legacy_payload = existing[0] == sender_id and existing[1] == message_type and existing[3] == payload_hash and not existing[4]
                    same_signed_envelope = existing[0] == sender_id and existing[1] == message_type and existing[4] == envelope_hash
                    if same_legacy_payload:
                        db.execute("UPDATE mesh_replay_ids SET envelope_sha256=? WHERE message_id=?", (envelope_hash, message_id))
                        db.commit()
                    else:
                        db.rollback()
                        if not same_signed_envelope:
                            raise MeshError("Mesh replay rejected: message_id was previously used with different signed content.")
                    return {"accepted": True, "duplicate": True, "message_id": message_id, "sender_id": sender_id, "message_type": message_type, "received_at": existing[2], "snapshot_state": "duplicate", "trust_domain": "external_untrusted_telemetry", "node_id": identity["node_id"]}
                day_cutoff = _iso_utc(datetime.now(timezone.utc) - timedelta(days=1))
                peer_rate = int(db.execute("SELECT COUNT(*) FROM mesh_replay_ids WHERE sender_id=? AND received_at>=?", (sender_id, day_cutoff)).fetchone()[0])
                total_rate = int(db.execute("SELECT COUNT(*) FROM mesh_replay_ids WHERE received_at>=?", (day_cutoff,)).fetchone()[0])
                if peer_rate >= MAX_PEER_MESSAGES_PER_DAY:
                    raise MeshError("Mesh peer message rate limit exceeded for this 24-hour window.")
                if total_rate >= MAX_TOTAL_MESSAGES_PER_DAY:
                    raise MeshError("Mesh global message rate limit exceeded for this 24-hour window.")
                db.execute(
                    "INSERT INTO mesh_replay_ids(message_id,sender_id,message_type,payload_sha256,envelope_sha256,received_at) VALUES(?,?,?,?,?,?)",
                    (message_id, sender_id, message_type, payload_hash, envelope_hash, received_at),
                )
                total_history = int(db.execute("SELECT COUNT(*) FROM mesh_messages").fetchone()[0])
                if total_history >= MAX_MESSAGE_HISTORY:
                    db.execute("DELETE FROM mesh_messages WHERE message_id IN (SELECT message_id FROM mesh_messages ORDER BY received_at ASC LIMIT ?)", (max(1, total_history - MAX_MESSAGE_HISTORY + 1),))
                current = db.execute(
                    "SELECT observed_at,snapshot_id,payload_json FROM mesh_snapshot_heads WHERE sender_id=? AND device_id=?",
                    (sender_id, snapshot["device_id"]),
                ).fetchone()
                incoming_order = (observed_at, snapshot["snapshot_id"])
                current_order = (current[0], current[1]) if current else None
                if current_order is None:
                    remote_devices = int(db.execute("SELECT COUNT(*) FROM mesh_snapshot_heads WHERE sender_id=?", (sender_id,)).fetchone()[0])
                    total_heads = int(db.execute("SELECT COUNT(*) FROM mesh_snapshot_heads").fetchone()[0])
                    if remote_devices >= MAX_REMOTE_DEVICES_PER_PEER:
                        raise MeshError("Mesh peer exceeded the 1000 remote-device limit.")
                    if total_heads >= MAX_REMOTE_SNAPSHOT_HEADS:
                        raise MeshError("Mesh external snapshot-head capacity reached.")
                if current_order is None or incoming_order > current_order:
                    db.execute(
                        """INSERT INTO mesh_snapshot_heads(sender_id,device_id,snapshot_id,observed_at,message_id,payload_json,received_at)
                           VALUES(?,?,?,?,?,?,?)
                           ON CONFLICT(sender_id,device_id) DO UPDATE SET snapshot_id=excluded.snapshot_id,
                           observed_at=excluded.observed_at,message_id=excluded.message_id,
                           payload_json=excluded.payload_json,received_at=excluded.received_at""",
                        (sender_id, snapshot["device_id"], snapshot["snapshot_id"], observed_at, message_id, payload_json, received_at),
                    )
                    snapshot_state = "advanced" if current_order else "created"
                elif incoming_order == current_order:
                    snapshot_state = "duplicate_version" if current[2] == payload_json else "conflict_same_version"
                else:
                    snapshot_state = "stale"
                db.execute(
                    "INSERT INTO mesh_messages(message_id,sender_id,message_type,received_at,payload_json,snapshot_state) VALUES(?,?,?,?,?,?)",
                    (message_id, sender_id, message_type, received_at, payload_json, snapshot_state),
                )
                # Retain replay IDs longer than the maximum accepted message age.
                retention_cutoff = _iso_utc(datetime.now(timezone.utc) - timedelta(days=15))
                db.execute("DELETE FROM mesh_messages WHERE received_at < ?", (retention_cutoff,))
                db.execute("DELETE FROM mesh_replay_ids WHERE received_at < ?", (retention_cutoff,))
                db.commit()
        except sqlite3.IntegrityError as exc:
            raise MeshError("Mesh replay rejected: message_id was already accepted.") from exc
        return {"accepted": True, "message_id": message_id, "sender_id": sender_id, "message_type": message_type, "received_at": received_at, "snapshot_state": snapshot_state, "trust_domain": "external_untrusted_telemetry", "node_id": identity["node_id"]}

    @staticmethod
    def _validate_endpoint(endpoint_url: Any) -> str:
        if not isinstance(endpoint_url, str) or len(endpoint_url) > 2048:
            raise MeshError("Mesh endpoint URL must be a bounded HTTPS URL.")
        try:
            parsed = urllib.parse.urlsplit(endpoint_url)
            _ = parsed.port  # Forces validation of malformed ports.
        except ValueError as exc:
            raise MeshError("Mesh endpoint URL is malformed.") from exc
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise MeshError("Mesh Sync requires HTTPS without embedded credentials or fragments.")
        if parsed.query or not parsed.path.rstrip("/").endswith("/api/mesh/inbox"):
            raise MeshError("Mesh endpoint must target the /api/mesh/inbox path without a query string.")
        try:
            net_policy.check_literal_host(parsed.hostname, parsed.port or 443)
        except net_policy.EgressBlocked as exc:
            raise MeshError(f"Mesh endpoint blocked by egress policy: {exc}") from exc
        return endpoint_url

    def enqueue_message(self, envelope: Any, endpoint_url: str) -> dict[str, Any]:
        """Persist a locally signed envelope for retryable HTTPS delivery."""
        endpoint = self._validate_endpoint(endpoint_url)
        if not isinstance(envelope, dict) or set(envelope) != {"schema", "message_id", "sender_id", "recipient_id", "issued_at", "message_type", "key_id", "payload", "signature"}:
            raise MeshError("Mesh outbox envelope has an invalid shape.")
        try:
            encoded = json.dumps(envelope, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, OverflowError) as exc:
            raise MeshError("Mesh outbox envelope must be finite JSON.") from exc
        if len(encoded) > 20 * 1024:
            raise MeshError("Mesh outbox envelope exceeds 20 KiB.")
        identity = self.public_identity()
        if envelope.get("schema") != MESH_SCHEMA or envelope.get("sender_id") != identity["node_id"]:
            raise MeshError("Only envelopes created by this local node can enter its outbox.")
        message_id = envelope.get("message_id")
        try:
            uuid.UUID(message_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise MeshError("Mesh outbox message_id must be a UUID.") from exc
        recipient_id = envelope.get("recipient_id")
        if not isinstance(recipient_id, str) or not _NODE_ID_RE.fullmatch(recipient_id):
            raise MeshError("Mesh outbox recipient_id is invalid.")
        recipient_peer = self._read_peers().get(recipient_id)
        if not recipient_peer or not recipient_peer.get("active"):
            raise MeshError("Mesh Sync recipient must be an explicitly enrolled active peer.")
        message_type = envelope.get("message_type")
        if not isinstance(message_type, str) or message_type not in SUPPORTED_MESSAGE_TYPES:
            raise MeshError("Mesh outbox message type is unsupported.")
        self._validate_payload(message_type, envelope["payload"])
        issued_at = _parse_time(envelope.get("issued_at"))
        now = datetime.now(timezone.utc)
        age = (now - issued_at).total_seconds()
        if age < -300 or age > 7 * 24 * 60 * 60:
            raise MeshError("Only signed messages inside the seven-day delivery window can be queued.")
        if envelope.get("key_id") != identity["key_id"]:
            raise MeshError("Mesh outbox envelope key_id does not match this node.")
        try:
            signature = base64.b64decode(envelope.get("signature", ""), validate=True)
            public = Ed25519PublicKey.from_public_bytes(base64.b64decode(identity["public_key"], validate=True))
            unsigned = {key: value for key, value in envelope.items() if key != "signature"}
            public.verify(signature, _canonical(unsigned))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise MeshError("Mesh outbox envelope is not signed by this node.") from exc
        now_text = _iso_utc(now)
        with connect_sqlite(self.database_path, timeout=5) as db:
            retention_cutoff = _iso_utc(now - timedelta(days=30))
            db.execute("DELETE FROM mesh_outbox WHERE status IN ('delivered','failed','expired') AND COALESCE(delivered_at,created_at) < ?", (retention_cutoff,))
            existing = db.execute("SELECT recipient_id,endpoint_url,envelope_json,status FROM mesh_outbox WHERE message_id=?", (message_id,)).fetchone()
            if existing:
                if existing[0] == recipient_id and existing[1] == endpoint and existing[2] == encoded.decode("utf-8"):
                    return {"queued": True, "duplicate": True, "message_id": envelope["message_id"], "status": existing[3]}
                raise MeshError("A different outbox item already uses this message_id.")
            total_records = int(db.execute("SELECT COUNT(*) FROM mesh_outbox").fetchone()[0])
            total_queued = int(db.execute("SELECT COUNT(*) FROM mesh_outbox WHERE status IN ('pending','sending')").fetchone()[0])
            peer_queued = int(db.execute("SELECT COUNT(*) FROM mesh_outbox WHERE recipient_id=? AND status IN ('pending','sending')", (recipient_id,)).fetchone()[0])
            if total_records >= MAX_OUTBOX_RECORDS or total_queued >= MAX_OUTBOX_ITEMS or peer_queued >= MAX_OUTBOX_ITEMS_PER_PEER:
                raise MeshError("Mesh outbox capacity reached; deliver or prune queued messages before adding more.")
            expires_at = _iso_utc(issued_at + timedelta(days=7))
            db.execute(
                "INSERT INTO mesh_outbox(message_id,recipient_id,endpoint_url,envelope_json,status,attempts,next_attempt_at,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (envelope["message_id"], recipient_id, endpoint, encoded.decode("utf-8"), "pending", 0, now_text, now_text, expires_at),
            )
        return {"queued": True, "duplicate": False, "message_id": envelope["message_id"], "recipient_id": recipient_id, "status": "pending"}

    def claim_outbox(self, limit: int = 10, *, now: datetime | None = None) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
            raise MeshError("Mesh Sync batch limit must be an integer between 1 and 50.")
        reference = now or datetime.now(timezone.utc)
        now_text = _iso_utc(reference)
        lease_text = _iso_utc(reference + timedelta(seconds=60))
        claimed: list[dict[str, Any]] = []
        # Revocation takes effect for queued-but-not-yet-claimed deliveries too.
        active_peers = self._read_peers()
        with connect_sqlite(self.database_path, timeout=5, isolation_level=None) as db:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE mesh_outbox SET status='expired',last_error='Signed message expired after seven days.',lease_until=NULL,lease_token=NULL WHERE status IN ('pending','sending') AND expires_at < ?", (now_text,))
            rows = db.execute(
                """SELECT message_id,recipient_id,endpoint_url,envelope_json,attempts FROM mesh_outbox
                   WHERE ((status='pending' AND next_attempt_at<=?) OR (status='sending' AND (lease_until IS NULL OR lease_until<=?)))
                   AND expires_at>=? ORDER BY created_at,message_id LIMIT ?""",
                (now_text, now_text, now_text, limit),
            ).fetchall()
            for message_id, recipient_id, endpoint_url, envelope_json, attempts in rows:
                peer = active_peers.get(recipient_id)
                if not peer or not peer.get("active"):
                    db.execute(
                        "UPDATE mesh_outbox SET status='failed',lease_until=NULL,lease_token=NULL,last_error='Recipient peer is no longer trusted; administrator review required.' WHERE message_id=?",
                        (message_id,),
                    )
                    continue
                lease_token = uuid.uuid4().hex
                db.execute(
                    "UPDATE mesh_outbox SET status='sending',attempts=attempts+1,last_attempt_at=?,lease_until=?,lease_token=? WHERE message_id=?",
                    (now_text, lease_text, lease_token, message_id),
                )
                claimed.append({"message_id": message_id, "recipient_id": recipient_id, "endpoint_url": endpoint_url, "envelope": json.loads(envelope_json), "attempts": attempts + 1, "lease_token": lease_token})
            db.commit()
        return claimed

    def record_outbox_result(self, message_id: str, *, lease_token: str, success: bool, remote_node_id: str | None = None, error: str | None = None, now: datetime | None = None) -> dict[str, Any]:
        """Commit a delivery result only if it owns the current lease (fencing token)."""
        if not isinstance(message_id, str) or not isinstance(lease_token, str) or not re.fullmatch(r"[a-f0-9]{32}", lease_token):
            raise MeshError("Outbox result requires a valid delivery lease token.")
        if not isinstance(success, bool):
            raise MeshError("Outbox delivery success flag must be boolean.")
        reference = now or datetime.now(timezone.utc)
        now_text = _iso_utc(reference)
        with connect_sqlite(self.database_path, timeout=5, isolation_level=None) as db:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT recipient_id,status,attempts,expires_at,lease_token,lease_until FROM mesh_outbox WHERE message_id=?", (message_id,)).fetchone()
            if not row:
                db.rollback()
                raise MeshError("Outbox message was not found.")
            recipient_id, status, attempts, expires_at, current_lease, lease_until = row
            if status == "delivered":
                db.commit()
                return {"message_id": message_id, "status": "delivered", "duplicate": True}
            if status != "sending" or current_lease != lease_token or not lease_until or reference.astimezone(timezone.utc) >= _parse_time(lease_until):
                db.rollback()
                raise MeshError("Outbox delivery lease was superseded or expired; stale workers cannot update this message.")
            expires = _parse_time(expires_at)
            if reference.astimezone(timezone.utc) >= expires:
                next_status = "expired"
                next_attempt = now_text
                error = "Signed message expired after seven days."
            elif success and remote_node_id == recipient_id:
                db.execute("UPDATE mesh_outbox SET status='delivered',delivered_at=?,lease_until=NULL,lease_token=NULL,last_error=NULL WHERE message_id=?", (now_text, message_id))
                db.commit()
                return {"message_id": message_id, "status": "delivered", "duplicate": False}
            elif success:
                error = "Remote NODO node_id did not match the queued recipient."
                if attempts >= 12:
                    next_status = "failed"
                    next_attempt = now_text
                else:
                    next_status = "pending"
                    delay = min(6 * 60 * 60, 15 * (2 ** min(max(attempts - 1, 0), 10)))
                    next_attempt = _iso_utc(reference + timedelta(seconds=delay))
            elif attempts >= 12:
                next_status = "failed"
                next_attempt = now_text
            else:
                next_status = "pending"
                delay = min(6 * 60 * 60, 15 * (2 ** min(max(attempts - 1, 0), 10)))
                next_attempt = _iso_utc(reference + timedelta(seconds=delay))
            safe_error = (str(error or "Remote delivery was not confirmed.").replace("\n", " ").replace("\r", " "))[:500]
            db.execute("UPDATE mesh_outbox SET status=?,next_attempt_at=?,lease_until=NULL,lease_token=NULL,last_error=? WHERE message_id=?", (next_status, next_attempt, safe_error, message_id))
            db.commit()
            return {"message_id": message_id, "status": next_status, "next_attempt_at": next_attempt, "attempts": attempts, "last_error": safe_error}

    def send_outbox(self, transport=None, limit: int = 10) -> dict[str, Any]:
        """Deliver due messages over HTTPS with at-least-once semantics and lease fencing."""
        transport = transport or mesh_https_transport
        claimed = self.claim_outbox(limit)
        delivered = 0
        retried = 0
        failed: list[dict[str, str]] = []
        for item in claimed:
            transport_error: str | None = None
            response: Any = None
            try:
                response = transport(item["endpoint_url"], item["envelope"])
            except Exception as exc:  # Network failures are expected in store-and-forward mode.
                transport_error = f"{type(exc).__name__}: {exc}"
            try:
                if transport_error is None and isinstance(response, dict) and response.get("accepted") is True and response.get("message_id") == item["message_id"] and response.get("node_id") == item["recipient_id"]:
                    result = self.record_outbox_result(item["message_id"], lease_token=item["lease_token"], success=True, remote_node_id=response["node_id"])
                else:
                    error_text = transport_error or "Remote response did not confirm the expected message and recipient."
                    result = self.record_outbox_result(item["message_id"], lease_token=item["lease_token"], success=False, error=error_text)
            except MeshError as exc:
                # A slower prior worker must not overwrite a newer lease's result.
                retried += 1
                failed.append({"message_id": item["message_id"], "status": "lease_superseded", "error": str(exc)[:200]})
                continue
            if result["status"] == "delivered":
                delivered += 1
            else:
                retried += 1
                failed.append({"message_id": item["message_id"], "status": result["status"], "error": result.get("last_error", "Delivery not confirmed.")})
        return {"claimed": len(claimed), "delivered": delivered, "retrying_or_failed": retried, "items": failed}

    def retry_outbox(self, message_id: str) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        expired = False
        with connect_sqlite(self.database_path, timeout=5) as db:
            row = db.execute("SELECT status,expires_at FROM mesh_outbox WHERE message_id=?", (message_id,)).fetchone()
            if not row:
                raise MeshError("Outbox message was not found.")
            status, expires_at = row
            if status not in {"failed", "pending"}:
                raise MeshError("Only failed or pending outbox messages can be retried manually.")
            if now >= _parse_time(expires_at):
                db.execute("UPDATE mesh_outbox SET status='expired',last_error='Signed message expired after seven days.' WHERE message_id=?", (message_id,))
                expired = True
            else:
                # An explicit administrator retry starts a fresh bounded retry budget.
                db.execute("UPDATE mesh_outbox SET status='pending',attempts=0,next_attempt_at=?,lease_until=NULL,lease_token=NULL,last_error=NULL WHERE message_id=?", (_iso_utc(now), message_id))
        if expired:
            raise MeshError("Expired message cannot be retried; create a new signed envelope.")
        return {"message_id": message_id, "status": "pending", "retried": True}

    def list_outbox(self, limit: int = 50) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise MeshError("outbox limit must be an integer between 1 and 100.")
        with connect_sqlite(self.database_path, timeout=5) as db:
            rows = db.execute(
                "SELECT message_id,recipient_id,status,attempts,next_attempt_at,created_at,expires_at,last_attempt_at,delivered_at,last_error FROM mesh_outbox ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        fields = ("message_id", "recipient_id", "status", "attempts", "next_attempt_at", "created_at", "expires_at", "last_attempt_at", "delivered_at", "last_error")
        return [dict(zip(fields, row)) for row in rows]

    def list_snapshots(self, limit: int = 100) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise MeshError("snapshot limit must be an integer between 1 and 500.")
        with connect_sqlite(self.database_path, timeout=5) as db:
            rows = db.execute(
                "SELECT sender_id,device_id,snapshot_id,observed_at,message_id,payload_json,received_at FROM mesh_snapshot_heads ORDER BY observed_at DESC LIMIT ?", (limit,)
            ).fetchall()
        output = []
        for sender_id, device_id, snapshot_id, observed_at, message_id, payload_json, received_at in rows:
            output.append({"sender_id": sender_id, "device_id": device_id, "snapshot_id": snapshot_id, "observed_at": observed_at, "message_id": message_id, "payload": json.loads(payload_json), "received_at": received_at, "trust_domain": "external_untrusted_telemetry"})
        return output

    @staticmethod
    def _validate_payload(message_type: str, payload: Any) -> None:
        if message_type != "telemetry.snapshot" or not isinstance(payload, dict) or set(payload) - {"snapshot_id", "device_id", "observed_at", "metrics", "units"}:
            raise MeshError("telemetry.snapshot payload shape is invalid.")
        snapshot_id = payload.get("snapshot_id")
        device_id = payload.get("device_id")
        if not isinstance(snapshot_id, str) or not 1 <= len(snapshot_id) <= 80:
            raise MeshError("snapshot_id must be a bounded non-empty string.")
        if not isinstance(device_id, str) or not _DEVICE_ID_RE.fullmatch(device_id):
            raise MeshError("device_id is invalid.")
        _parse_time(payload.get("observed_at"))
        metrics = payload.get("metrics")
        if not isinstance(metrics, dict) or not metrics or len(metrics) > 32:
            raise MeshError("metrics must contain 1 to 32 measurements.")
        for key, value in metrics.items():
            if not isinstance(key, str) or not _METRIC_RE.fullmatch(key) or isinstance(value, bool) or not isinstance(value, (int, float)):
                raise MeshError("Metric names and values must be valid finite scalar measurements.")
            try:
                numeric = float(value)
            except (OverflowError, ValueError, TypeError) as exc:
                raise MeshError("Metric values must fit in a finite numeric range.") from exc
            if not math.isfinite(numeric) or abs(numeric) > 1e15:
                raise MeshError("Metric values must be finite and within the supported magnitude (±1e15).")
        units = payload.get("units", {})
        if not isinstance(units, dict) or len(units) > 32 or any(key not in metrics or not isinstance(unit, str) or len(unit) > 16 for key, unit in units.items()):
            raise MeshError("units must map existing metrics to bounded unit strings.")

    def list_messages(self, limit: int = 50) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise MeshError("limit must be an integer between 1 and 100.")
        with connect_sqlite(self.database_path, timeout=5) as db:
            rows = db.execute(
                "SELECT message_id, sender_id, message_type, received_at, payload_json, snapshot_state FROM mesh_messages ORDER BY received_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        output: list[dict[str, Any]] = []
        for message_id, sender_id, message_type, received_at, payload_json, snapshot_state in rows:
            output.append({
                "message_id": message_id, "sender_id": sender_id,
                "message_type": message_type, "received_at": received_at,
                "snapshot_state": snapshot_state,
                "payload": json.loads(payload_json),
                "trust_domain": "external_untrusted_telemetry",
            })
        return output

    def status(self) -> dict[str, Any]:
        try:
            identity = self.public_identity()
            node_id = identity["node_id"]
            identity_status = "configured"
        except MeshError:
            node_id = None
            identity_status = "not_configured"
        peers = self._read_peers()
        with connect_sqlite(self.database_path, timeout=5) as db:
            since = _iso_utc(datetime.now(timezone.utc) - timedelta(days=7))
            accepted = int(db.execute("SELECT COUNT(*) FROM mesh_messages WHERE received_at >= ?", (since,)).fetchone()[0])
            outbox = {row[0]: int(row[1]) for row in db.execute("SELECT status,COUNT(*) FROM mesh_outbox GROUP BY status").fetchall()}
            snapshots = int(db.execute("SELECT COUNT(*) FROM mesh_snapshot_heads").fetchone()[0])
            conflicts = int(db.execute("SELECT COUNT(*) FROM mesh_messages WHERE snapshot_state='conflict_same_version'").fetchone()[0])
        return {
            "status": "ready" if identity_status == "configured" else "not_configured",
            "node_id": node_id,
            "identity": identity_status,
            "trusted_peers": sum(1 for peer in peers.values() if peer.get("active")),
            "revoked_peers": sum(1 for peer in peers.values() if not peer.get("active")),
            "accepted_messages_7d": accepted,
            "external_snapshot_heads": snapshots,
            "snapshot_conflicts_visible": conflicts,
            "outbox_pending": outbox.get("pending", 0) + outbox.get("sending", 0),
            "outbox_delivered": outbox.get("delivered", 0),
            "outbox_failed_or_expired": outbox.get("failed", 0) + outbox.get("expired", 0),
            "outbox_by_status": outbox,
            "store_and_forward_max_age_days": 7,
            "supported_message_types": sorted(SUPPORTED_MESSAGE_TYPES),
            "automatic_execution": False,
            "external_telemetry_is_trusted_local_data": False,
        }

    def _read_peers(self) -> dict[str, Any]:
        if not self.peers_path.exists() and not self.peers_path.is_symlink():
            return {}
        if self.peers_path.is_symlink() or not self.peers_path.is_file():
            raise MeshError("Mesh peer registry must be a regular non-symlink file.")
        try:
            raw = self.peers_path.read_bytes()
            if len(raw) > 1024 * 1024:
                raise MeshError("Mesh peer registry exceeds 1 MiB.")
            def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                result: dict[str, Any] = {}
                for key, value in pairs:
                    if key in result:
                        raise MeshError("Mesh peer registry contains duplicate JSON keys.")
                    result[key] = value
                return result
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        except MeshError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MeshError("Mesh peer registry is unreadable; repair it before continuing.") from exc
        if not isinstance(data, dict) or len(data) > 1000:
            raise MeshError("Mesh peer registry must be an object containing at most 1000 peers.")
        # The local peer store is security-critical. Do not silently accept hand-edited,
        # malformed, or key-swapped entries; require re-enrollment instead.
        for node_id, peer in data.items():
            if not isinstance(node_id, str) or not _NODE_ID_RE.fullmatch(node_id) or not isinstance(peer, dict):
                raise MeshError("Mesh peer registry contains a malformed node entry.")
            if set(peer) != {"node_id", "key_id", "public_key", "allowed_message_types", "active"}:
                raise MeshError("Mesh peer registry contains unexpected or missing fields.")
            if peer.get("node_id") != node_id or not isinstance(peer.get("active"), bool):
                raise MeshError("Mesh peer identity or active flag is invalid.")
            key_id = peer.get("key_id")
            public_key_b64 = peer.get("public_key")
            try:
                if not isinstance(public_key_b64, str) or len(public_key_b64) > 128:
                    raise ValueError("public key size")
                raw_key = base64.b64decode(public_key_b64, validate=True)
                if len(raw_key) != 32:
                    raise ValueError("public key length")
                public_key = Ed25519PublicKey.from_public_bytes(raw_key)
            except (ValueError, TypeError) as exc:
                raise MeshError("Mesh peer registry contains an invalid Ed25519 public key.") from exc
            expected_key_id = _key_id(public_key)
            if key_id != expected_key_id or node_id != f"node_{expected_key_id[:16]}":
                raise MeshError("Mesh peer registry fingerprint mismatch; re-enroll the peer.")
            allowed = peer.get("allowed_message_types")
            if not isinstance(allowed, list) or not allowed or len(allowed) > 1 or any(not isinstance(item, str) or item not in SUPPORTED_MESSAGE_TYPES for item in allowed):
                raise MeshError("Mesh peer registry contains an unsupported message permission.")
        return data

    def _write_peers(self, peers: dict[str, Any]) -> None:
        encoded = json.dumps(peers, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
        if len(encoded) > 1024 * 1024:
            raise MeshError("Mesh peer registry exceeds 1 MiB.")
        temp = self.peers_path.with_suffix(".json.tmp")
        _atomic_write(temp, encoded, 0o600)
        temp.replace(self.peers_path)
