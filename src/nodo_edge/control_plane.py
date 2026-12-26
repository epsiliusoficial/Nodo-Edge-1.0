from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .shared_context import _reject_secret_keys
from .sqlite_utils import connect_sqlite


_SCHEMA = "nodo.control-plane.heartbeat.v1"
_DOMAIN = "nodo.control-plane.heartbeat.signature.v1"
_ORG_RE = re.compile(r"^org_[a-f0-9]{16}$")
_SITE_RE = re.compile(r"^site_[a-f0-9]{16}$")
_NODE_RE = re.compile(r"^node_[a-f0-9]{16}$")
_CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_.:-]{1,63}$")
_VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}(?:[-+][0-9A-Za-z.-]{1,32})?$")
_LABEL_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,47}$")
_MAX_HEARTBEAT_BYTES = 16 * 1024
_MAX_CONFIG_BYTES = 16 * 1024


def _now_iso(epoch: int | None = None) -> str:
    value = datetime.fromtimestamp(epoch, timezone.utc) if epoch is not None else datetime.now(timezone.utc)
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _canonical(value: dict[str, Any]) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("Control Plane data must be finite JSON.") from exc


def generate_node_identity() -> dict[str, str]:
    """Generate an in-memory Ed25519 node identity for tests and secure provisioning."""
    private = Ed25519PrivateKey.generate()
    private_raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    public_raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {
        "node_id": "node_" + secrets.token_hex(8),
        "private_key_b64": base64.b64encode(private_raw).decode("ascii"),
        "public_key_b64": base64.b64encode(public_raw).decode("ascii"),
        "warning": "Keep private_key_b64 only in node memory. Never send it to the Control Plane or commit it to source control.",
    }


def _validate_identity_passphrase(passphrase: str) -> bytes:
    if not isinstance(passphrase, str) or len(passphrase) < 12 or len(passphrase) > 1024:
        raise ValueError("Identity passphrase must contain 12 to 1024 characters.")
    encoded = passphrase.encode("utf-8")
    if len(encoded) > 4096 or any(ord(char) < 32 for char in passphrase):
        raise ValueError("Identity passphrase contains unsupported characters or is too long.")
    return encoded


def generate_encrypted_node_identity(passphrase: str) -> dict[str, str]:
    """Create a node identity whose private key is encrypted with PKCS#8."""
    password = _validate_identity_passphrase(passphrase)
    identity = generate_node_identity()
    private_raw = base64.b64decode(identity["private_key_b64"], validate=True)
    private = Ed25519PrivateKey.from_private_bytes(private_raw)
    encrypted_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password),
    )
    return {
        "schema": "nodo.control-plane.node-identity.v1",
        "node_id": identity["node_id"],
        "public_key_b64": identity["public_key_b64"],
        "encrypted_private_key_pem_b64": base64.b64encode(encrypted_pem).decode("ascii"),
        "encryption": "PKCS8-BestAvailableEncryption",
        "warning": "The private key is encrypted at rest. Keep the passphrase separate from this file and never send it to the Control Plane.",
    }


def load_encrypted_node_identity(identity: Any, passphrase: str) -> str:
    """Decrypt and verify a local identity file; return the raw private key as base64."""
    password = _validate_identity_passphrase(passphrase)
    if not isinstance(identity, dict) or identity.get("schema") != "nodo.control-plane.node-identity.v1":
        raise ValueError("Node identity file has an unsupported schema.")
    node_id = identity.get("node_id")
    if not isinstance(node_id, str) or not _NODE_RE.fullmatch(node_id):
        raise ValueError("Node identity file contains an invalid node_id.")
    try:
        encrypted_pem = base64.b64decode(identity["encrypted_private_key_pem_b64"], validate=True)
        if len(encrypted_pem) > 4096:
            raise ValueError("Encrypted private key exceeds the allowed size.")
        private = serialization.load_pem_private_key(encrypted_pem, password=password)
        if not isinstance(private, Ed25519PrivateKey):
            raise ValueError("Identity private key is not Ed25519.")
        public_raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        public_b64 = base64.b64encode(public_raw).decode("ascii")
        if not secrets.compare_digest(public_b64, identity.get("public_key_b64", "")):
            raise ValueError("Identity public key does not match its encrypted private key.")
        private_raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        return base64.b64encode(private_raw).decode("ascii")
    except (KeyError, TypeError, ValueError, base64.binascii.Error) as exc:
        raise ValueError("Unable to decrypt or verify node identity; check the passphrase and file integrity.") from exc


def build_heartbeat(
    private_key_b64: str,
    node_id: str,
    seq: int,
    software_version: str,
    capabilities: list[str],
    *,
    status: str = "healthy",
    health: dict[str, Any] | None = None,
    config_version: int = 0,
    issued_at: int | None = None,
) -> dict[str, Any]:
    """Create a signed heartbeat envelope for a previously enrolled node."""
    if not isinstance(node_id, str) or not _NODE_RE.fullmatch(node_id):
        raise ValueError("node_id must be node_ followed by 16 lowercase hexadecimal characters.")
    if isinstance(seq, bool) or not isinstance(seq, int) or not 1 <= seq <= (2**63 - 1):
        raise ValueError("seq must be a positive integer within the signed 64-bit range.")
    if isinstance(config_version, bool) or not isinstance(config_version, int) or not 0 <= config_version <= (2**31 - 1):
        raise ValueError("config_version must be a non-negative 32-bit integer.")
    actual_issued_at = int(time.time()) if issued_at is None else issued_at
    if isinstance(actual_issued_at, bool) or not isinstance(actual_issued_at, int) or actual_issued_at <= 0:
        raise ValueError("issued_at must be a positive integer timestamp.")
    if not isinstance(status, str) or status not in {"healthy", "degraded"}:
        raise ValueError("status must be healthy or degraded.")
    software_version = ControlPlane._validate_version(software_version)
    capabilities = ControlPlane._validate_capabilities(capabilities)
    normalized_health = ControlPlane._validate_health(health if health is not None else {"status": status, "checks": []}, status)
    try:
        private_raw = base64.b64decode(private_key_b64, validate=True)
        if len(private_raw) != 32:
            raise ValueError("wrong private key length")
        private = Ed25519PrivateKey.from_private_bytes(private_raw)
    except (ValueError, TypeError) as exc:
        raise ValueError("private_key_b64 must encode a 32-byte Ed25519 private key.") from exc
    payload = {
        "schema": _SCHEMA,
        "node_id": node_id,
        "seq": seq,
        "issued_at": actual_issued_at,
        "status": status,
        "software_version": software_version,
        "capabilities": capabilities,
        "config_version": config_version,
        "health": normalized_health,
    }
    signature = private.sign(_canonical({"domain": _DOMAIN, **payload}))
    return {**payload, "signature": base64.b64encode(signature).decode("ascii")}


class ControlPlaneError(ValueError):
    pass


class ControlPlane:
    """Local-first organization/site/node registry with single-use enrollment and signed heartbeats.

    This is a local control-plane foundation, not a hosted SaaS control plane. It never
    executes commands on enrolled nodes. Configuration is versioned and assigned for
    audit/drift reporting only; nodes do not apply it automatically.
    """

    def __init__(self, database: Path) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cloud_organizations (
                    org_id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cloud_sites (
                    site_id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES cloud_organizations(org_id),
                    name TEXT NOT NULL, region TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cloud_sites_org ON cloud_sites(org_id, created_at);
                CREATE TABLE IF NOT EXISTS cloud_enrollment_invites (
                    invite_id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES cloud_organizations(org_id),
                    site_id TEXT NOT NULL REFERENCES cloud_sites(site_id), token_hash TEXT NOT NULL UNIQUE,
                    expires_at INTEGER NOT NULL, created_at TEXT NOT NULL, consumed_at TEXT, revoked_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_cloud_invites_expiry ON cloud_enrollment_invites(expires_at);
                CREATE TABLE IF NOT EXISTS cloud_nodes (
                    node_id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES cloud_organizations(org_id),
                    site_id TEXT NOT NULL REFERENCES cloud_sites(site_id), name TEXT NOT NULL,
                    public_key_b64 TEXT NOT NULL, key_id TEXT NOT NULL, status TEXT NOT NULL,
                    software_version TEXT NOT NULL, capabilities_json TEXT NOT NULL,
                    health_json TEXT NOT NULL, last_seq INTEGER NOT NULL DEFAULT 0,
                    reported_config_version INTEGER NOT NULL DEFAULT 0,
                    last_seen_epoch INTEGER, last_seen_at TEXT, created_at TEXT NOT NULL, revoked_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_cloud_nodes_org ON cloud_nodes(org_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_cloud_nodes_site ON cloud_nodes(site_id, created_at);
                CREATE TABLE IF NOT EXISTS cloud_configs (
                    config_id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES cloud_organizations(org_id),
                    version INTEGER NOT NULL, config_json TEXT NOT NULL, config_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL, created_by TEXT NOT NULL, UNIQUE(org_id, version)
                );
                CREATE TABLE IF NOT EXISTS cloud_node_config_assignments (
                    node_id TEXT PRIMARY KEY REFERENCES cloud_nodes(node_id),
                    config_id TEXT NOT NULL REFERENCES cloud_configs(config_id), assigned_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cloud_change_log (
                    change_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    org_id TEXT NOT NULL,
                    site_id TEXT,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    occurred_epoch INTEGER NOT NULL,
                    occurred_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cloud_changes_org_cursor ON cloud_change_log(org_id, change_id);
                CREATE INDEX IF NOT EXISTS idx_cloud_changes_site_cursor ON cloud_change_log(site_id, change_id);
                """
            )

    @staticmethod
    def _record_change(
        conn: sqlite3.Connection,
        org_id: str,
        site_id: str | None,
        entity_type: str,
        entity_id: str,
        action: str,
        payload: dict[str, Any],
        occurred_epoch: int | None = None,
    ) -> None:
        """Append a bounded, secret-free change event in the caller's transaction."""
        allowed_types = {"organization", "site", "enrollment", "node", "configuration"}
        allowed_actions = {"created", "enrolled", "heartbeat", "revoked", "assigned", "invited"}
        if entity_type not in allowed_types or action not in allowed_actions:
            raise ControlPlaneError("Unsupported Control Plane change event.")
        if not isinstance(org_id, str) or not _ORG_RE.fullmatch(org_id):
            raise ControlPlaneError("Change event organization ID is invalid.")
        if site_id is not None and (not isinstance(site_id, str) or not _SITE_RE.fullmatch(site_id)):
            raise ControlPlaneError("Change event site ID is invalid.")
        if not isinstance(entity_id, str) or not entity_id or len(entity_id) > 96:
            raise ControlPlaneError("Change event entity ID is invalid.")
        encoded = _canonical(payload)
        if len(encoded) > 8192:
            raise ControlPlaneError("Change event payload exceeds 8 KiB.")
        current = int(time.time()) if occurred_epoch is None else occurred_epoch
        conn.execute(
            "INSERT INTO cloud_change_log(org_id,site_id,entity_type,entity_id,action,occurred_epoch,occurred_at,payload_json) VALUES(?,?,?,?,?,?,?,?)",
            (org_id, site_id, entity_type, entity_id, action, current, _now_iso(current), encoded.decode("utf-8")),
        )
        # Keep the feed bounded. Old cursors are detected and must take a fresh snapshot.
        conn.execute(
            "DELETE FROM cloud_change_log WHERE change_id NOT IN "
            "(SELECT change_id FROM cloud_change_log ORDER BY change_id DESC LIMIT 20000)"
        )

    def export_snapshot(self, org_id: str | None = None, site_id: str | None = None, now: int | None = None) -> dict[str, Any]:
        """Export a bounded, sanitized, transactionally consistent fleet baseline."""
        if org_id is not None and (not isinstance(org_id, str) or not _ORG_RE.fullmatch(org_id)):
            raise ControlPlaneError("Organization ID is invalid.")
        if site_id is not None and (not isinstance(site_id, str) or not _SITE_RE.fullmatch(site_id)):
            raise ControlPlaneError("Site ID is invalid.")
        current = int(time.time()) if now is None else now
        if isinstance(current, bool) or not isinstance(current, int) or current < 0:
            raise ControlPlaneError("Snapshot timestamp is invalid.")
        with self._connect() as conn:
            conn.execute("BEGIN")
            if site_id:
                site_row = conn.execute("SELECT org_id FROM cloud_sites WHERE site_id=?", (site_id,)).fetchone()
                if site_row is None:
                    conn.rollback()
                    raise ControlPlaneError("Site was not found.")
                if org_id and site_row["org_id"] != org_id:
                    conn.rollback()
                    raise ControlPlaneError("Site does not belong to the requested organization.")
                org_id = str(site_row["org_id"])
            cursor_row = conn.execute("SELECT COALESCE(MAX(change_id),0) AS latest FROM cloud_change_log").fetchone()
            snapshot_cursor = int(cursor_row["latest"])
            if org_id:
                org_rows = conn.execute("SELECT org_id,name,status,created_at FROM cloud_organizations WHERE org_id=?", (org_id,)).fetchall()
                if not org_rows:
                    conn.rollback()
                    raise ControlPlaneError("Organization was not found.")
                site_rows = conn.execute("SELECT site_id,org_id,name,region,status,created_at FROM cloud_sites WHERE org_id=? AND (? IS NULL OR site_id=?) ORDER BY site_id", (org_id, site_id, site_id)).fetchall()
                node_where = "WHERE n.org_id=? AND (? IS NULL OR n.site_id=?)"
                node_params: tuple[Any, ...] = (org_id, site_id, site_id)
                config_rows = conn.execute("SELECT config_id,org_id,version,config_json,config_sha256,created_at,created_by FROM cloud_configs WHERE org_id=? ORDER BY version", (org_id,)).fetchall()
            else:
                org_rows = conn.execute("SELECT org_id,name,status,created_at FROM cloud_organizations ORDER BY org_id").fetchall()
                site_rows = conn.execute("SELECT site_id,org_id,name,region,status,created_at FROM cloud_sites ORDER BY site_id").fetchall()
                node_where = ""
                node_params = ()
                config_rows = conn.execute("SELECT config_id,org_id,version,config_json,config_sha256,created_at,created_by FROM cloud_configs ORDER BY org_id,version").fetchall()
            if len(org_rows) > 500 or len(site_rows) > 2000 or len(config_rows) > 5000:
                conn.rollback()
                raise ControlPlaneError("Snapshot exceeds entity count limits; use an organization or site filter.")
            node_rows = conn.execute(
                "SELECT n.node_id,n.org_id,n.site_id,n.name,n.key_id,n.status,n.software_version,n.capabilities_json,n.health_json,n.last_seq,n.reported_config_version,n.last_seen_epoch,n.last_seen_at,n.created_at,n.revoked_at,a.config_id,c.version AS assigned_config_version,c.config_sha256 AS assigned_config_sha256 "
                "FROM cloud_nodes n LEFT JOIN cloud_node_config_assignments a ON a.node_id=n.node_id LEFT JOIN cloud_configs c ON c.config_id=a.config_id "
                + node_where + " ORDER BY n.node_id LIMIT 5001", node_params,
            ).fetchall()
            if len(node_rows) > 5000:
                conn.rollback()
                raise ControlPlaneError("Snapshot exceeds 5000 nodes; use a site filter.")
            node_ids = [str(row["node_id"]) for row in node_rows]
            assignments: list[dict[str, Any]] = []
            if node_ids:
                placeholders = ",".join("?" for _ in node_ids)
                assignment_rows = conn.execute(
                    f"SELECT node_id,config_id,assigned_at FROM cloud_node_config_assignments WHERE node_id IN ({placeholders}) ORDER BY node_id", node_ids,
                ).fetchall()
                assignments = [dict(row) for row in assignment_rows]
            conn.commit()

        organizations = [dict(row) for row in org_rows]
        sites = [dict(row) for row in site_rows]
        nodes: list[dict[str, Any]] = []
        for row in node_rows:
            health = json.loads(row["health_json"])
            last_seen = row["last_seen_epoch"]
            presence = "revoked" if row["status"] != "active" else ("online" if last_seen is not None and current - int(last_seen) <= 120 else "stale")
            assigned_version = row["assigned_config_version"]
            nodes.append({
                "node_id": row["node_id"], "org_id": row["org_id"], "site_id": row["site_id"], "name": row["name"],
                "key_id": row["key_id"], "status": row["status"], "software_version": row["software_version"],
                "capabilities": json.loads(row["capabilities_json"]), "health": health,
                "last_seq": int(row["last_seq"]), "reported_config_version": int(row["reported_config_version"]),
                "last_seen_epoch": row["last_seen_epoch"], "last_seen_at": row["last_seen_at"], "created_at": row["created_at"],
                "revoked_at": row["revoked_at"], "presence": presence,
                "assigned_config_version": int(assigned_version) if assigned_version is not None else None,
                "assigned_config_sha256": row["assigned_config_sha256"],
                "config_drift": bool(assigned_version and int(row["reported_config_version"]) != int(assigned_version)),
            })
        configurations: list[dict[str, Any]] = []
        for row in config_rows:
            config = json.loads(row["config_json"])
            try:
                _reject_secret_keys(config)
            except ValueError as exc:
                raise ControlPlaneError("A stored configuration contains sensitive fields and cannot be exported.") from exc
            configurations.append({
                "config_id": row["config_id"], "org_id": row["org_id"], "version": int(row["version"]),
                "config": config, "config_sha256": row["config_sha256"], "created_at": row["created_at"], "created_by": row["created_by"],
            })
        body: dict[str, Any] = {
            "schema": "nodo.control-plane.snapshot.v1", "snapshot_cursor": snapshot_cursor,
            "generated_at": _now_iso(current), "filters": {"org_id": org_id, "site_id": site_id},
            "organizations": organizations, "sites": sites, "nodes": nodes,
            "configurations": configurations, "assignments": assignments,
            "remote_commands_enabled": False,
        }
        encoded = _canonical(body)
        if len(encoded) > 8 * 1024 * 1024:
            raise ControlPlaneError("Snapshot exceeds the 8 MiB response limit; use a narrower organization or site filter.")
        return {**body, "sha256": hashlib.sha256(encoded).hexdigest()}

    def get_sync_changes(
        self,
        cursor: int = 0,
        limit: int = 100,
        org_id: str | None = None,
        site_id: str | None = None,
    ) -> dict[str, Any]:
        """Read incremental state changes; consumers must snapshot when cursor retention expired."""
        if isinstance(cursor, bool) or not isinstance(cursor, int) or not 0 <= cursor <= 9_223_372_036_854_775_000:
            raise ControlPlaneError("cursor must be a non-negative signed 64-bit integer.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ControlPlaneError("limit must be an integer between 1 and 500.")
        if org_id is not None and not _ORG_RE.fullmatch(org_id):
            raise ControlPlaneError("Organization ID is invalid.")
        if site_id is not None and not _SITE_RE.fullmatch(site_id):
            raise ControlPlaneError("Site ID is invalid.")
        clauses = ["change_id > ?"]
        params: list[Any] = [cursor]
        if org_id:
            clauses.append("org_id = ?")
            params.append(org_id)
        if site_id:
            clauses.append("site_id = ?")
            params.append(site_id)
        where = " AND ".join(clauses)
        with self._connect() as conn:
            bounds = conn.execute("SELECT COALESCE(MIN(change_id),0) AS oldest, COALESCE(MAX(change_id),0) AS latest FROM cloud_change_log").fetchone()
            oldest, latest = int(bounds["oldest"]), int(bounds["latest"])
            if cursor > latest:
                raise ControlPlaneError("Sync cursor is ahead of the latest available change.")
            if oldest and cursor < oldest - 1:
                return {
                    "schema": "nodo.control-plane.sync.v1", "events": [], "next_cursor": cursor,
                    "latest_cursor": latest, "oldest_cursor": oldest - 1, "has_more": False,
                    "snapshot_required": True, "snapshot_endpoint": "/api/cloud/snapshot",
                }
            rows = conn.execute(
                f"SELECT change_id,org_id,site_id,entity_type,entity_id,action,occurred_at,payload_json FROM cloud_change_log WHERE {where} ORDER BY change_id ASC LIMIT ?",
                (*params, limit + 1),
            ).fetchall()
        has_more = len(rows) > limit
        selected = rows[:limit]
        events: list[dict[str, Any]] = []
        for row in selected:
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise ControlPlaneError("Stored sync event is corrupted; a database integrity check is required.") from exc
            events.append({
                "change_id": int(row["change_id"]), "org_id": row["org_id"], "site_id": row["site_id"],
                "entity_type": row["entity_type"], "entity_id": row["entity_id"], "action": row["action"],
                "occurred_at": row["occurred_at"], "payload": payload,
            })
        # A filtered consumer must still advance across unrelated global events.
        # If there are no more matching rows, the page is complete through the global high-watermark.
        next_cursor = int(selected[-1]["change_id"]) if has_more and selected else latest
        return {
            "schema": "nodo.control-plane.sync.v1", "events": events, "next_cursor": next_cursor,
            "latest_cursor": latest, "oldest_cursor": (oldest - 1 if oldest else 0),
            "has_more": has_more, "snapshot_required": False,
            "remote_commands_enabled": False,
        }

    def sync_status(self) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS retained, COALESCE(MIN(change_id),0) AS oldest, COALESCE(MAX(change_id),0) AS latest FROM cloud_change_log").fetchone()
        return {
            "schema": "nodo.control-plane.sync.v1", "retained_events": int(row["retained"]),
            "oldest_cursor": max(0, int(row["oldest"]) - 1), "latest_cursor": int(row["latest"]),
            "retention_limit": 20000, "mode": "incremental_read_only", "remote_commands_enabled": False,
        }

    @staticmethod
    def _validate_name(value: str, field: str) -> str:
        if not isinstance(value, str) or not value.strip() or len(value.strip()) > 100:
            raise ControlPlaneError(f"{field} must contain 1 to 100 characters.")
        if any(ord(char) < 32 for char in value):
            raise ControlPlaneError(f"{field} contains control characters.")
        return value.strip()

    def create_organization(self, name: str) -> dict[str, Any]:
        name = self._validate_name(name, "Organization name")
        org_id = "org_" + secrets.token_hex(8)
        now = _now_iso()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO cloud_organizations(org_id,name,status,created_at) VALUES(?,?,'active',?)", (org_id, name, now))
            self._record_change(conn, org_id, None, "organization", org_id, "created", {"name": name, "status": "active"})
            conn.commit()
        return self.get_organization(org_id)  # type: ignore[return-value]

    def get_organization(self, org_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM cloud_organizations WHERE org_id=?", (org_id,)).fetchone()
        return dict(row) if row else None

    def list_organizations(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM cloud_organizations ORDER BY created_at DESC LIMIT 500").fetchall()
        return [dict(row) for row in rows]

    def create_site(self, org_id: str, name: str, region: str = "") -> dict[str, Any]:
        if not _ORG_RE.fullmatch(org_id or "") or not self.get_organization(org_id):
            raise ControlPlaneError("Organization was not found.")
        name = self._validate_name(name, "Site name")
        if not isinstance(region, str) or len(region) > 80 or any(ord(c) < 32 for c in region):
            raise ControlPlaneError("Region must contain at most 80 safe characters.")
        site_id = "site_" + secrets.token_hex(8)
        now = _now_iso()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO cloud_sites(site_id,org_id,name,region,status,created_at) VALUES(?,?,?,?,'active',?)", (site_id, org_id, name, region.strip(), now))
            self._record_change(conn, org_id, site_id, "site", site_id, "created", {"name": name, "region": region.strip(), "status": "active"})
            conn.commit()
        return self.get_site(site_id)  # type: ignore[return-value]

    def get_site(self, site_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM cloud_sites WHERE site_id=?", (site_id,)).fetchone()
        return dict(row) if row else None

    def list_sites(self, org_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if org_id:
                rows = conn.execute("SELECT * FROM cloud_sites WHERE org_id=? ORDER BY created_at DESC LIMIT 500", (org_id,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM cloud_sites ORDER BY created_at DESC LIMIT 500").fetchall()
        return [dict(row) for row in rows]

    def create_enrollment_invite(self, org_id: str, site_id: str, ttl_seconds: int = 900, now: int | None = None) -> dict[str, Any]:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 300 <= ttl_seconds <= 86400:
            raise ControlPlaneError("Enrollment TTL must be between 300 and 86400 seconds.")
        site = self.get_site(site_id)
        organization = self.get_organization(org_id)
        if not site or site["org_id"] != org_id or site["status"] != "active" or not organization or organization["status"] != "active":
            raise ControlPlaneError("Site or organization is inactive or does not belong to the selected organization.")
        current = int(time.time()) if now is None else now
        invite_id = "inv_" + secrets.token_hex(8)
        token = "nodo_enroll_" + secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO cloud_enrollment_invites(invite_id,org_id,site_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?,?)",
                (invite_id, org_id, site_id, digest, current + ttl_seconds, _now_iso(current)),
            )
            self._record_change(conn, org_id, site_id, "enrollment", invite_id, "invited", {"expires_at": _now_iso(current + ttl_seconds), "single_use": True})
            conn.commit()
        return {"invite_id": invite_id, "org_id": org_id, "site_id": site_id, "token": token, "expires_at": _now_iso(current + ttl_seconds), "ttl_seconds": ttl_seconds, "warning": "Copy this single-use enrollment token now. It is stored only as a SHA-256 hash."}

    @staticmethod
    def _validate_public_key(public_key_b64: str) -> tuple[bytes, str]:
        if not isinstance(public_key_b64, str) or len(public_key_b64) > 128:
            raise ControlPlaneError("public_key_b64 must be a bounded Ed25519 public key.")
        try:
            raw = base64.b64decode(public_key_b64, validate=True)
            if len(raw) != 32:
                raise ValueError("wrong key length")
            Ed25519PublicKey.from_public_bytes(raw)
        except (ValueError, TypeError) as exc:
            raise ControlPlaneError("public_key_b64 must encode a 32-byte Ed25519 public key.") from exc
        return raw, hashlib.sha256(raw).hexdigest()

    @staticmethod
    def _validate_capabilities(capabilities: Any) -> list[str]:
        if not isinstance(capabilities, list) or len(capabilities) > 64:
            raise ControlPlaneError("capabilities must be a list with at most 64 entries.")
        if any(not isinstance(item, str) or not _CAPABILITY_RE.fullmatch(item) for item in capabilities):
            raise ControlPlaneError("Each capability must be a safe identifier.")
        if len(capabilities) != len(set(capabilities)):
            raise ControlPlaneError("capabilities must be unique.")
        return sorted(capabilities)

    @staticmethod
    def _validate_version(version: Any) -> str:
        if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
            raise ControlPlaneError("software_version must use a bounded numeric x.y.z version.")
        return version

    @staticmethod
    def _validate_health(health: Any, status: str) -> dict[str, Any]:
        if not isinstance(health, dict) or set(health) != {"status", "checks"}:
            raise ControlPlaneError("health must contain exactly status and checks.")
        if health["status"] != status:
            raise ControlPlaneError("health.status must match heartbeat status.")
        checks = health["checks"]
        if not isinstance(checks, list) or len(checks) > 16:
            raise ControlPlaneError("health.checks must be a list of at most 16 checks.")
        normalized: list[dict[str, str]] = []
        seen: set[str] = set()
        for item in checks:
            if not isinstance(item, dict) or set(item) != {"id", "status"}:
                raise ControlPlaneError("Each health check must contain exactly id and status.")
            check_id, check_status = item["id"], item["status"]
            if not isinstance(check_id, str) or not _LABEL_RE.fullmatch(check_id) or check_id in seen:
                raise ControlPlaneError("Health check IDs must be unique safe identifiers.")
            if not isinstance(check_status, str) or check_status not in {"ok", "warning", "error"}:
                raise ControlPlaneError("Health check status must be ok, warning or error.")
            seen.add(check_id)
            normalized.append({"id": check_id, "status": check_status})
        return {"status": status, "checks": normalized}

    def enroll_node(self, token: str, node_id: str, name: str, public_key_b64: str, software_version: str, capabilities: list[str], now: int | None = None) -> dict[str, Any]:
        if not isinstance(token, str) or not token.startswith("nodo_enroll_") or len(token) > 160:
            raise ControlPlaneError("Invalid enrollment token.")
        if not isinstance(node_id, str) or not _NODE_RE.fullmatch(node_id):
            raise ControlPlaneError("node_id must be node_ followed by 16 lowercase hexadecimal characters.")
        name = self._validate_name(name, "Node name")
        _raw_key, key_id = self._validate_public_key(public_key_b64)
        software_version = self._validate_version(software_version)
        capabilities = self._validate_capabilities(capabilities)
        current = int(time.time()) if now is None else now
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            invite = conn.execute("SELECT * FROM cloud_enrollment_invites WHERE token_hash=?", (digest,)).fetchone()
            if not invite or invite["revoked_at"] is not None or invite["consumed_at"] is not None or invite["expires_at"] <= current:
                conn.rollback()
                raise ControlPlaneError("Enrollment token is unknown, expired, revoked or already consumed.")
            if conn.execute("SELECT 1 FROM cloud_nodes WHERE node_id=?", (node_id,)).fetchone():
                conn.rollback()
                raise ControlPlaneError("Node ID is already enrolled. Generate a new node identity.")
            now_iso = _now_iso(current)
            conn.execute(
                "INSERT INTO cloud_nodes(node_id,org_id,site_id,name,public_key_b64,key_id,status,software_version,capabilities_json,health_json,last_seq,reported_config_version,last_seen_epoch,last_seen_at,created_at) VALUES(?,?,?,?,?,?,'active',?,?,?,0,0,NULL,NULL,?)",
                (node_id, invite["org_id"], invite["site_id"], name, public_key_b64, key_id, software_version, json.dumps(capabilities), json.dumps({"status": "unknown", "checks": []}), now_iso),
            )
            updated = conn.execute("UPDATE cloud_enrollment_invites SET consumed_at=? WHERE invite_id=? AND consumed_at IS NULL AND revoked_at IS NULL", (now_iso, invite["invite_id"]))
            if updated.rowcount != 1:
                conn.rollback()
                raise ControlPlaneError("Enrollment token was consumed concurrently.")
            self._record_change(
                conn, invite["org_id"], invite["site_id"], "node", node_id, "enrolled",
                {"name": name, "key_id": key_id, "software_version": software_version, "capabilities": capabilities, "status": "active"},
                current,
            )
            conn.commit()
        return self.get_node(node_id)  # type: ignore[return-value]

    @staticmethod
    def heartbeat_signing_bytes(envelope: dict[str, Any]) -> bytes:
        fields = ("schema", "node_id", "seq", "issued_at", "status", "software_version", "capabilities", "config_version", "health")
        if any(field not in envelope for field in fields):
            raise ControlPlaneError("Heartbeat is missing signed fields.")
        return _canonical({"domain": _DOMAIN, **{field: envelope[field] for field in fields}})

    def accept_heartbeat(self, envelope: Any, now: int | None = None) -> dict[str, Any]:
        current = int(time.time()) if now is None else now
        if not isinstance(envelope, dict) or set(envelope) != {"schema", "node_id", "seq", "issued_at", "status", "software_version", "capabilities", "config_version", "health", "signature"}:
            raise ControlPlaneError("Heartbeat must contain exactly the signed Control Plane fields.")
        if envelope["schema"] != _SCHEMA:
            raise ControlPlaneError("Unsupported Control Plane heartbeat schema.")
        node_id = envelope["node_id"]
        if not isinstance(node_id, str) or not _NODE_RE.fullmatch(node_id):
            raise ControlPlaneError("Invalid node_id.")
        seq, issued_at, config_version = envelope["seq"], envelope["issued_at"], envelope["config_version"]
        for field, value in (("seq", seq), ("issued_at", issued_at), ("config_version", config_version)):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ControlPlaneError(f"{field} must be an integer.")
        if seq < 1 or seq > 9_223_372_036_854_775_000 or config_version < 0 or config_version > 2_147_483_647:
            raise ControlPlaneError("seq or config_version is outside the supported range.")
        if issued_at > current + 60 or current - issued_at > 300:
            raise ControlPlaneError("Heartbeat timestamp is outside the five-minute acceptance window.")
        status = envelope["status"]
        if not isinstance(status, str) or status not in {"healthy", "degraded"}:
            raise ControlPlaneError("Heartbeat status must be healthy or degraded.")
        version = self._validate_version(envelope["software_version"])
        capabilities = self._validate_capabilities(envelope["capabilities"])
        health = self._validate_health(envelope["health"], status)
        try:
            signature_b64 = envelope["signature"]
            if not isinstance(signature_b64, str) or len(signature_b64) > 128:
                raise ValueError("invalid signature size")
            signature = base64.b64decode(signature_b64, validate=True)
            if len(signature) != 64:
                raise ValueError("invalid signature length")
        except (ValueError, TypeError) as exc:
            raise ControlPlaneError("signature must be a valid Ed25519 signature.") from exc
        try:
            signed = self.heartbeat_signing_bytes(envelope)
        except (ValueError, TypeError) as exc:
            raise ControlPlaneError("Heartbeat contains non-canonical JSON data.") from exc
        if len(signed) > _MAX_HEARTBEAT_BYTES:
            raise ControlPlaneError("Heartbeat exceeds 16 KiB.")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            node = conn.execute("SELECT * FROM cloud_nodes WHERE node_id=? AND status='active'", (node_id,)).fetchone()
            if not node:
                conn.rollback()
                raise ControlPlaneError("Node is unknown or revoked.")
            try:
                Ed25519PublicKey.from_public_bytes(base64.b64decode(node["public_key_b64"], validate=True)).verify(signature, signed)
            except (InvalidSignature, ValueError) as exc:
                conn.rollback()
                raise ControlPlaneError("Heartbeat signature verification failed.") from exc
            if seq <= int(node["last_seq"]):
                conn.rollback()
                raise ControlPlaneError("Heartbeat sequence is stale or already accepted.")
            now_iso = _now_iso(current)
            conn.execute(
                "UPDATE cloud_nodes SET software_version=?,capabilities_json=?,health_json=?,last_seq=?,reported_config_version=?,last_seen_epoch=?,last_seen_at=? WHERE node_id=?",
                (version, json.dumps(capabilities), json.dumps(health), seq, config_version, current, now_iso, node_id),
            )
            self._record_change(
                conn, node["org_id"], node["site_id"], "node", node_id, "heartbeat",
                {"seq": seq, "status": status, "health": health, "software_version": version,
                 "capabilities": capabilities, "reported_config_version": config_version}, current,
            )
            conn.commit()
        return self.get_node(node_id)  # type: ignore[return-value]

    def get_node(self, node_id: str, now: int | None = None) -> dict[str, Any] | None:
        current = int(time.time()) if now is None else now
        with self._connect() as conn:
            row = conn.execute(
                "SELECT n.*, a.config_id, c.version AS assigned_config_version, c.config_sha256 "
                "FROM cloud_nodes n LEFT JOIN cloud_node_config_assignments a ON a.node_id=n.node_id "
                "LEFT JOIN cloud_configs c ON c.config_id=a.config_id WHERE n.node_id=?", (node_id,),
            ).fetchone()
        if not row:
            return None
        item = {
            "node_id": row["node_id"], "org_id": row["org_id"], "site_id": row["site_id"], "name": row["name"],
            "key_id": row["key_id"], "status": row["status"], "health_status": json.loads(row["health_json"]).get("status", "unknown"), "software_version": row["software_version"],
            "capabilities": json.loads(row["capabilities_json"]), "health": json.loads(row["health_json"]),
            "last_seq": int(row["last_seq"]), "reported_config_version": int(row["reported_config_version"]),
            "last_seen_epoch": row["last_seen_epoch"], "last_seen_at": row["last_seen_at"], "created_at": row["created_at"],
            "revoked_at": row["revoked_at"], "assigned_config_version": row["assigned_config_version"],
            "assigned_config_sha256": row["config_sha256"],
        }
        if item["status"] == "active":
            item["presence"] = "online" if item["last_seen_epoch"] is not None and current - int(item["last_seen_epoch"]) <= 120 else "stale"
        else:
            item["presence"] = "revoked"
        assigned = item["assigned_config_version"] or 0
        item["config_drift"] = bool(assigned and item["reported_config_version"] != assigned)
        return item

    def list_nodes(self, org_id: str | None = None, site_id: str | None = None, limit: int = 200, now: int | None = None) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ControlPlaneError("limit must be an integer between 1 and 500.")
        clauses: list[str] = []
        params: list[Any] = []
        if org_id:
            clauses.append("org_id=?")
            params.append(org_id)
        if site_id:
            clauses.append("site_id=?")
            params.append(site_id)
        query = "SELECT node_id FROM cloud_nodes"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [node for row in rows if (node := self.get_node(row["node_id"], now)) is not None]

    def revoke_node(self, node_id: str) -> bool:
        if not isinstance(node_id, str) or not _NODE_RE.fullmatch(node_id):
            return False
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            node = conn.execute("SELECT org_id,site_id,name FROM cloud_nodes WHERE node_id=? AND status='active'", (node_id,)).fetchone()
            if node is None:
                conn.rollback()
                return False
            now = int(time.time())
            cur = conn.execute("UPDATE cloud_nodes SET status='revoked',revoked_at=? WHERE node_id=? AND status='active'", (_now_iso(now), node_id))
            if cur.rowcount == 1:
                self._record_change(conn, node["org_id"], node["site_id"], "node", node_id, "revoked", {"name": node["name"], "status": "revoked"}, now)
                conn.commit()
                return True
            conn.rollback()
            return False

    def create_config(self, org_id: str, config: Any, created_by: str) -> dict[str, Any]:
        if not _ORG_RE.fullmatch(org_id or "") or not self.get_organization(org_id):
            raise ControlPlaneError("Organization was not found.")
        if not isinstance(created_by, str) or not created_by or len(created_by) > 120:
            raise ControlPlaneError("created_by must be a bounded principal name.")
        if not isinstance(config, dict) or set(config) - {"telemetry_interval_seconds", "enabled_capabilities", "labels", "observability_retention_days"}:
            raise ControlPlaneError("Config may contain only telemetry_interval_seconds, enabled_capabilities, labels and observability_retention_days.")
        try:
            _reject_secret_keys(config)
            encoded = _canonical(config)
        except (ValueError, TypeError) as exc:
            raise ControlPlaneError(f"Config contains invalid or sensitive data: {exc}") from exc
        if len(encoded) > _MAX_CONFIG_BYTES:
            raise ControlPlaneError("Config exceeds 16 KiB.")
        if "telemetry_interval_seconds" in config:
            value = config["telemetry_interval_seconds"]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 1 <= value <= 3600:
                raise ControlPlaneError("telemetry_interval_seconds must be between 1 and 3600.")
        if "observability_retention_days" in config:
            value = config["observability_retention_days"]
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 90:
                raise ControlPlaneError("observability_retention_days must be an integer between 1 and 90.")
        if "enabled_capabilities" in config:
            self._validate_capabilities(config["enabled_capabilities"])
        if "labels" in config:
            labels = config["labels"]
            if not isinstance(labels, dict) or len(labels) > 32:
                raise ControlPlaneError("labels must be an object with at most 32 entries.")
            for key, value in labels.items():
                if not isinstance(key, str) or not _LABEL_RE.fullmatch(key) or not isinstance(value, str) or len(value) > 128:
                    raise ControlPlaneError("Each label must use a safe key and a string value of at most 128 characters.")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            version = int(conn.execute("SELECT COALESCE(MAX(version),0)+1 AS next_version FROM cloud_configs WHERE org_id=?", (org_id,)).fetchone()["next_version"])
            config_id = "cfg_" + secrets.token_hex(8)
            digest = hashlib.sha256(encoded).hexdigest()
            now = _now_iso()
            conn.execute("INSERT INTO cloud_configs(config_id,org_id,version,config_json,config_sha256,created_at,created_by) VALUES(?,?,?,?,?,?,?)", (config_id, org_id, version, encoded.decode("utf-8"), digest, now, created_by))
            self._record_change(conn, org_id, None, "configuration", config_id, "created", {"version": version, "config_sha256": digest, "created_by": created_by})
            conn.commit()
        return {"config_id": config_id, "org_id": org_id, "version": version, "config": config, "config_sha256": digest, "created_at": now, "created_by": created_by}

    def assign_config(self, config_id: str, node_ids: list[str]) -> dict[str, Any]:
        if not isinstance(node_ids, list) or not 1 <= len(node_ids) <= 200 or any(not isinstance(item, str) or not _NODE_RE.fullmatch(item) for item in node_ids) or len(node_ids) != len(set(node_ids)):
            raise ControlPlaneError("node_ids must contain 1 to 200 unique valid node IDs.")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            config = conn.execute("SELECT * FROM cloud_configs WHERE config_id=?", (config_id,)).fetchone()
            if not config:
                conn.rollback()
                raise ControlPlaneError("Config version not found.")
            nodes = conn.execute(f"SELECT node_id,org_id,site_id,status FROM cloud_nodes WHERE node_id IN ({','.join('?' for _ in node_ids)})", node_ids).fetchall()
            found = {row["node_id"]: row for row in nodes}
            if set(found) != set(node_ids):
                conn.rollback()
                raise ControlPlaneError("One or more nodes were not found.")
            if any(row["org_id"] != config["org_id"] or row["status"] != "active" for row in found.values()):
                conn.rollback()
                raise ControlPlaneError("All target nodes must be active and belong to the config organization.")
            now = _now_iso()
            now_epoch = int(time.time())
            conn.executemany("INSERT INTO cloud_node_config_assignments(node_id,config_id,assigned_at) VALUES(?,?,?) ON CONFLICT(node_id) DO UPDATE SET config_id=excluded.config_id,assigned_at=excluded.assigned_at", [(node_id, config_id, now) for node_id in node_ids])
            for node_id in sorted(node_ids):
                self._record_change(
                    conn, config["org_id"], found[node_id]["site_id"], "configuration", config_id, "assigned",
                    {"node_id": node_id, "version": int(config["version"]), "assignment_only": True}, now_epoch,
                )
            conn.commit()
        return {"config_id": config_id, "assigned_nodes": sorted(node_ids), "assigned_count": len(node_ids), "version": int(config["version"]), "delivery": "assignment_only_no_remote_command"}

    def list_configs(self, org_id: str) -> list[dict[str, Any]]:
        if not _ORG_RE.fullmatch(org_id or ""):
            raise ControlPlaneError("Organization ID is invalid.")
        with self._connect() as conn:
            rows = conn.execute("SELECT config_id,org_id,version,config_sha256,created_at,created_by FROM cloud_configs WHERE org_id=? ORDER BY version DESC LIMIT 100", (org_id,)).fetchall()
        return [dict(row) for row in rows]

    def get_assigned_config(self, node_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT c.*, a.assigned_at FROM cloud_node_config_assignments a JOIN cloud_configs c ON c.config_id=a.config_id JOIN cloud_nodes n ON n.node_id=a.node_id WHERE a.node_id=? AND n.status='active'", (node_id,)).fetchone()
        if not row:
            return None
        return {"config_id": row["config_id"], "org_id": row["org_id"], "version": int(row["version"]), "config": json.loads(row["config_json"]), "config_sha256": row["config_sha256"], "assigned_at": row["assigned_at"], "delivery": "administrator_pull_only_no_remote_command"}

    def overview(self, now: int | None = None) -> dict[str, Any]:
        organizations = self.list_organizations()
        nodes = self.list_nodes(limit=500, now=now)
        sites = self.list_sites()
        return {
            "organizations": len(organizations), "sites": len(sites), "nodes": len(nodes),
            "online_nodes": sum(item["presence"] == "online" for item in nodes),
            "stale_nodes": sum(item["presence"] == "stale" for item in nodes),
            "revoked_nodes": sum(item["presence"] == "revoked" for item in nodes),
            "config_drift_nodes": sum(bool(item["config_drift"]) for item in nodes),
            "control_plane_mode": "local_control_plane", "remote_commands_enabled": False,
        }
