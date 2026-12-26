from __future__ import annotations

import ipaddress
import http.client
import json
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .integration_hub import IntegrationHubError, _PinnedHTTPSConnection, _resolve_public_ip
from .shared_context import _reject_secret_keys
from .sqlite_utils import connect_sqlite


_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
_SNAPSHOT_SCHEMA = "nodo.control-plane.snapshot.v1"
_EVENT_SCHEMA = "nodo.control-plane.sync.v1"
_ORG_RE = re.compile(r"^org_[a-f0-9]{16}$")
_SITE_RE = re.compile(r"^site_[a-f0-9]{16}$")
_ENTITY_PATTERNS = {
    "organization": re.compile(r"^org_[a-f0-9]{16}$"),
    "site": re.compile(r"^site_[a-f0-9]{16}$"),
    "enrollment": re.compile(r"^inv_[a-f0-9]{16}$"),
    "node": re.compile(r"^node_[a-f0-9]{16}$"),
    "configuration": re.compile(r"^cfg_[a-f0-9]{16}$"),
}
_EVENT_ACTIONS = {"organization": {"created"}, "site": {"created"}, "enrollment": {"invited"}, "node": {"enrolled", "heartbeat", "revoked"}, "configuration": {"created", "assigned"}}


class CloudSyncError(ValueError):
    pass


class SnapshotRequired(CloudSyncError):
    """The remote feed expired this client's cursor; fetch a full fleet snapshot first."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise CloudSyncError("Sync data must be finite JSON-compatible data.") from exc


def _header_value(headers: Any, name: str) -> str | None:
    """Read HTTP headers case-insensitively, as required by the HTTP field-name rules."""
    if not hasattr(headers, "items"):
        return None
    target = name.casefold()
    for key, value in headers.items():
        if isinstance(key, str) and key.casefold() == target:
            return str(value)
    return None


def validate_sync_base_url(base_url: str) -> str:
    if not isinstance(base_url, str) or not base_url or len(base_url) > 2048:
        raise CloudSyncError("Control Plane base URL must contain 1 to 2048 characters.")
    try:
        parsed = urllib.parse.urlsplit(base_url)
        port = parsed.port
    except ValueError as exc:
        raise CloudSyncError("Control Plane base URL is malformed.") from exc
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise CloudSyncError("Control Plane base URL must use HTTPS and include a hostname.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise CloudSyncError("Control Plane URL cannot contain credentials, query parameters or fragments.")
    if port is not None and not 1 <= port <= 65535:
        raise CloudSyncError("Control Plane URL port is invalid.")
    try:
        host = parsed.hostname.encode("idna").decode("ascii").casefold().rstrip(".")
    except (UnicodeError, AttributeError) as exc:
        raise CloudSyncError("Control Plane hostname is invalid.") from exc
    loopback = host == "localhost"
    if not loopback:
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = False
    if parsed.scheme == "http" and not loopback:
        raise CloudSyncError("Plain HTTP is permitted only for localhost or loopback addresses. Use HTTPS remotely.")
    if parsed.scheme == "https" and port not in (None, 443):
        raise CloudSyncError("Remote Control Plane HTTPS is restricted to port 443.")
    if any(ord(char) < 32 for char in base_url):
        raise CloudSyncError("Control Plane URL contains control characters.")
    # HTTPS hosts are checked again at connection time and pinned to a public IP.
    # This rejects localhost/private targets and prevents DNS rebinding between validation and connect.
    return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path.rstrip("/"), "", ""))


class SyncReplicaStore:
    """Durable local replica of sanitized Control Plane events and its monotonic cursor."""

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
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sync_replica_state (
                    state_id INTEGER PRIMARY KEY CHECK(state_id=1),
                    cursor INTEGER NOT NULL DEFAULT 0,
                    last_sync_at INTEGER,
                    remote_latest_cursor INTEGER NOT NULL DEFAULT 0,
                    org_id TEXT,
                    site_id TEXT,
                    snapshot_cursor INTEGER,
                    snapshot_sha256 TEXT
                );
                INSERT OR IGNORE INTO sync_replica_state(state_id,cursor,last_sync_at,remote_latest_cursor) VALUES(1,0,NULL,0);
                CREATE TABLE IF NOT EXISTS sync_replica_snapshot (
                    snapshot_id INTEGER PRIMARY KEY CHECK(snapshot_id=1),
                    snapshot_json TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL,
                    snapshot_cursor INTEGER NOT NULL,
                    installed_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sync_replica_events (
                    change_id INTEGER PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    site_id TEXT,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    stored_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sync_replica_org_cursor ON sync_replica_events(org_id,change_id);
                """
            )
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(sync_replica_state)").fetchall()}
            for name, declaration in (
                ("org_id", "TEXT"), ("site_id", "TEXT"),
                ("snapshot_cursor", "INTEGER"), ("snapshot_sha256", "TEXT"),
            ):
                if name not in columns:
                    conn.execute(f"ALTER TABLE sync_replica_state ADD COLUMN {name} {declaration}")

    def pin_scope(self, org_id: str | None, site_id: str | None) -> None:
        if org_id is not None and not _ORG_RE.fullmatch(org_id):
            raise CloudSyncError("org_id is invalid.")
        if site_id is not None and not _SITE_RE.fullmatch(site_id):
            raise CloudSyncError("site_id is invalid.")
        scope_org = org_id
        scope_site = site_id
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            state = conn.execute("SELECT cursor,org_id,site_id,snapshot_cursor FROM sync_replica_state WHERE state_id=1").fetchone()
            existing_org, existing_site = state["org_id"], state["site_id"]
            if existing_org is None and existing_site is None and int(state["cursor"]) > 0 and state["snapshot_cursor"] is None:
                conn.rollback()
                raise CloudSyncError("Existing replica has a cursor but no recorded scope. Use a new replica database to avoid mixing filtered feeds.")
            if existing_org is not None or existing_site is not None:
                site_matches = existing_site == scope_site
                org_matches = (scope_org is None and scope_site is not None) or existing_org == scope_org
                if not site_matches or not org_matches:
                    conn.rollback()
                    raise CloudSyncError("Replica database is pinned to a different organization/site scope. Use a separate database for each scope.")
            else:
                conn.execute("UPDATE sync_replica_state SET org_id=?,site_id=? WHERE state_id=1", (scope_org, scope_site))
            conn.commit()

    def get_snapshot(self) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT snapshot_json FROM sync_replica_snapshot WHERE snapshot_id=1").fetchone()
        return json.loads(row["snapshot_json"]) if row else None

    def apply_snapshot(self, snapshot: Any, expected_org_id: str | None, expected_site_id: str | None) -> dict[str, Any]:
        required = {"schema", "snapshot_cursor", "generated_at", "filters", "organizations", "sites", "nodes", "configurations", "assignments", "remote_commands_enabled", "sha256"}
        if not isinstance(snapshot, dict) or set(snapshot) != required or snapshot.get("schema") != _SNAPSHOT_SCHEMA:
            raise CloudSyncError("Remote Control Plane returned an invalid snapshot shape or schema.")
        if snapshot["remote_commands_enabled"] is not False:
            raise CloudSyncError("Remote snapshot must not enable remote commands.")
        cursor = snapshot["snapshot_cursor"]
        if isinstance(cursor, bool) or not isinstance(cursor, int) or not 0 <= cursor <= 9_223_372_036_854_775_000:
            raise CloudSyncError("Snapshot cursor is invalid.")
        filters = snapshot["filters"]
        if not isinstance(filters, dict) or set(filters) != {"org_id", "site_id"} or filters.get("site_id") != expected_site_id:
            raise CloudSyncError("Snapshot scope does not match this replica database.")
        effective_org_id = expected_org_id
        if expected_org_id is not None and filters.get("org_id") != expected_org_id:
            raise CloudSyncError("Snapshot organization scope does not match this replica database.")
        if expected_org_id is None and expected_site_id is not None:
            effective_org_id = filters.get("org_id")
            if not isinstance(effective_org_id, str) or not _ORG_RE.fullmatch(effective_org_id):
                raise CloudSyncError("Site-scoped snapshot must identify its organization.")
        if not isinstance(snapshot["generated_at"], str) or len(snapshot["generated_at"]) > 40:
            raise CloudSyncError("Snapshot timestamp is invalid.")
        try:
            from datetime import datetime
            datetime.fromisoformat(snapshot["generated_at"].replace("Z", "+00:00"))
        except ValueError as exc:
            raise CloudSyncError("Snapshot generated_at must be an ISO 8601 timestamp.") from exc
        digest = snapshot["sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise CloudSyncError("Snapshot SHA-256 is invalid.")
        body = {key: value for key, value in snapshot.items() if key != "sha256"}
        encoded_body = _canonical_json(body).encode("utf-8")
        if len(encoded_body) > _MAX_SNAPSHOT_BYTES:
            raise CloudSyncError("Snapshot exceeds the 8 MiB limit.")
        import hashlib
        calculated = hashlib.sha256(encoded_body).hexdigest()
        if calculated != digest:
            raise CloudSyncError("Snapshot SHA-256 verification failed.")
        arrays = {"organizations": 500, "sites": 2000, "nodes": 5000, "configurations": 5000, "assignments": 5000}
        for key, maximum in arrays.items():
            if not isinstance(snapshot[key], list) or len(snapshot[key]) > maximum:
                raise CloudSyncError(f"Snapshot {key} list exceeds its supported limits.")
        def require_unique(values: list[Any], field: str, label: str) -> set[str]:
            found: set[str] = set()
            for item in values:
                if not isinstance(item, dict) or not isinstance(item.get(field), str) or not item[field] or item[field] in found:
                    raise CloudSyncError(f"Snapshot {label} contains an invalid or duplicate identity.")
                found.add(item[field])
            return found
        org_ids = require_unique(snapshot["organizations"], "org_id", "organizations")
        site_ids = require_unique(snapshot["sites"], "site_id", "sites")
        node_ids = require_unique(snapshot["nodes"], "node_id", "nodes")
        config_ids = require_unique(snapshot["configurations"], "config_id", "configurations")
        assignment_nodes = require_unique(snapshot["assignments"], "node_id", "assignments")
        if len(assignment_nodes) != len(snapshot["assignments"]):
            raise CloudSyncError("Snapshot contains duplicate config assignments.")
        for org in snapshot["organizations"]:
            if set(org) != {"org_id", "name", "status", "created_at"} or not _ORG_RE.fullmatch(org["org_id"]) or org["status"] not in {"active", "disabled"}:
                raise CloudSyncError("Snapshot organization record is invalid.")
        if expected_org_id is not None and org_ids != {expected_org_id}:
            raise CloudSyncError("Snapshot does not contain exactly the requested organization.")
        for site in snapshot["sites"]:
            if set(site) != {"site_id", "org_id", "name", "region", "status", "created_at"} or not _SITE_RE.fullmatch(site["site_id"]) or site["org_id"] not in org_ids:
                raise CloudSyncError("Snapshot site record is invalid or references a missing organization.")
        node_orgs: dict[str, str] = {}
        for site in snapshot["sites"]:
            if site["org_id"] not in org_ids or site["status"] not in {"active", "disabled"} or not isinstance(site["name"], str) or not isinstance(site["region"], str):
                raise CloudSyncError("Snapshot site status or organization reference is invalid.")
        if expected_site_id is not None:
            if site_ids != {expected_site_id}:
                raise CloudSyncError("Snapshot does not contain exactly the requested site.")
            if expected_org_id is not None and next(iter(snapshot["sites"]))["org_id"] != expected_org_id:
                raise CloudSyncError("Snapshot site belongs to another organization.")
        for node in snapshot["nodes"]:
            node_fields = {"node_id", "org_id", "site_id", "name", "key_id", "status", "software_version", "capabilities", "health", "last_seq", "reported_config_version", "last_seen_epoch", "last_seen_at", "created_at", "revoked_at", "presence", "assigned_config_version", "assigned_config_sha256", "config_drift"}
            if set(node) != node_fields or not re.fullmatch(r"node_[a-f0-9]{16}", str(node["node_id"])) or node["org_id"] not in org_ids or node["site_id"] not in site_ids:
                raise CloudSyncError("Snapshot node record is invalid or references missing organization/site records.")
            if isinstance(node["last_seq"], bool) or not isinstance(node["last_seq"], int) or node["last_seq"] < 0 or isinstance(node["reported_config_version"], bool) or not isinstance(node["reported_config_version"], int) or node["reported_config_version"] < 0:
                raise CloudSyncError("Snapshot node sequence and config version must be non-negative integers.")
            if not isinstance(node["key_id"], str) or not re.fullmatch(r"[a-f0-9]{64}", node["key_id"]):
                raise CloudSyncError("Snapshot node key fingerprint is invalid.")
            if node["presence"] not in {"online", "stale", "revoked"} or node["status"] not in {"active", "revoked"} or not isinstance(node["capabilities"], list) or not isinstance(node["health"], dict) or not isinstance(node["config_drift"], bool):
                raise CloudSyncError("Snapshot node status or health fields are invalid.")
            if (node["status"] == "revoked") != (node["presence"] == "revoked"):
                raise CloudSyncError("Snapshot node revocation status and presence disagree.")
            node_orgs[node["node_id"]] = node["org_id"]
        config_orgs: dict[str, str] = {}
        config_versions: dict[str, int] = {}
        for config in snapshot["configurations"]:
            if set(config) != {"config_id", "org_id", "version", "config", "config_sha256", "created_at", "created_by"} or not re.fullmatch(r"cfg_[a-f0-9]{16}", str(config["config_id"])) or config["org_id"] not in org_ids or not isinstance(config["config"], dict):
                raise CloudSyncError("Snapshot configuration record is invalid.")
            if isinstance(config["version"], bool) or not isinstance(config["version"], int) or config["version"] < 1:
                raise CloudSyncError("Snapshot configuration version is invalid.")
            import hashlib
            if hashlib.sha256(_canonical_json(config["config"]).encode("utf-8")).hexdigest() != config["config_sha256"]:
                raise CloudSyncError("Snapshot configuration digest verification failed.")
            try:
                _reject_secret_keys(config["config"])
            except ValueError as exc:
                raise CloudSyncError("Snapshot configuration contains sensitive fields.") from exc
            config_orgs[config["config_id"]] = config["org_id"]
            config_versions[config["config_id"]] = config["version"]
        for assignment in snapshot["assignments"]:
            if set(assignment) != {"node_id", "config_id", "assigned_at"} or assignment["node_id"] not in node_ids or assignment["config_id"] not in config_ids:
                raise CloudSyncError("Snapshot assignment references a missing node or configuration.")
            if node_orgs[assignment["node_id"]] != config_orgs[assignment["config_id"]]:
                raise CloudSyncError("Snapshot assignment crosses organization boundaries.")
        try:
            _reject_secret_keys(body)
        except ValueError as exc:
            raise CloudSyncError("Snapshot contains a credential-like field.") from exc
        encoded = _canonical_json(snapshot)
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            state = conn.execute("SELECT cursor,org_id,site_id FROM sync_replica_state WHERE state_id=1").fetchone()
            if state["site_id"] != expected_site_id or (expected_org_id is not None and state["org_id"] != expected_org_id):
                conn.rollback()
                raise CloudSyncError("Snapshot scope does not match the pinned replica scope.")
            if cursor < int(state["cursor"]):
                conn.rollback()
                raise CloudSyncError("Snapshot cursor cannot move the replica backwards.")
            conn.execute("INSERT INTO sync_replica_snapshot(snapshot_id,snapshot_json,snapshot_sha256,snapshot_cursor,installed_at) VALUES(1,?,?,?,?) ON CONFLICT(snapshot_id) DO UPDATE SET snapshot_json=excluded.snapshot_json,snapshot_sha256=excluded.snapshot_sha256,snapshot_cursor=excluded.snapshot_cursor,installed_at=excluded.installed_at", (encoded, digest, cursor, now))
            conn.execute("DELETE FROM sync_replica_events")
            conn.execute("UPDATE sync_replica_state SET cursor=?,last_sync_at=?,remote_latest_cursor=?,snapshot_cursor=?,snapshot_sha256=?,org_id=? WHERE state_id=1", (cursor, now, cursor, cursor, digest, effective_org_id))
            conn.commit()
        return {"snapshot_cursor": cursor, "snapshot_sha256": digest, "organizations": len(snapshot["organizations"]), "sites": len(snapshot["sites"]), "nodes": len(snapshot["nodes"]), "configurations": len(snapshot["configurations"]), "installed_at": now}

    def cursor(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT cursor FROM sync_replica_state WHERE state_id=1").fetchone()
        return int(row["cursor"])

    def status(self) -> dict[str, Any]:
        with self._connect() as conn:
            state = conn.execute("SELECT cursor,last_sync_at,remote_latest_cursor,org_id,site_id,snapshot_cursor,snapshot_sha256 FROM sync_replica_state WHERE state_id=1").fetchone()
            stats = conn.execute("SELECT COUNT(*) AS events,COALESCE(MIN(change_id),0) AS oldest,COALESCE(MAX(change_id),0) AS newest FROM sync_replica_events").fetchone()
        return {
            "mode": "local_incremental_replica_read_only",
            "cursor": int(state["cursor"]),
            "remote_latest_cursor": int(state["remote_latest_cursor"]),
            "last_sync_epoch": state["last_sync_at"],
            "scope": {"org_id": state["org_id"], "site_id": state["site_id"]},
            "snapshot_cursor": state["snapshot_cursor"],
            "snapshot_sha256": state["snapshot_sha256"],
            "events_stored": int(stats["events"]),
            "oldest_stored_change_id": int(stats["oldest"]),
            "newest_stored_change_id": int(stats["newest"]),
            "remote_commands_enabled": False,
        }

    @staticmethod
    def _validate_event(event: Any) -> tuple[int, dict[str, Any], str]:
        required = {"change_id", "org_id", "site_id", "entity_type", "entity_id", "action", "occurred_at", "payload"}
        if not isinstance(event, dict) or set(event) != required:
            raise CloudSyncError("A sync event has an invalid shape.")
        change_id = event["change_id"]
        if isinstance(change_id, bool) or not isinstance(change_id, int) or not 1 <= change_id <= 9_223_372_036_854_775_000:
            raise CloudSyncError("Sync event change_id is invalid.")
        for field, maximum in (("org_id", 32), ("entity_type", 32), ("entity_id", 96), ("action", 32), ("occurred_at", 40)):
            value = event[field]
            if not isinstance(value, str) or not value or len(value) > maximum or any(ord(char) < 32 for char in value):
                raise CloudSyncError(f"Sync event {field} is invalid.")
        if not _ORG_RE.fullmatch(event["org_id"]):
            raise CloudSyncError("Sync event org_id is invalid.")
        entity_type = event["entity_type"]
        if entity_type not in _ENTITY_PATTERNS or not _ENTITY_PATTERNS[entity_type].fullmatch(event["entity_id"]):
            raise CloudSyncError("Sync event entity identity is invalid.")
        if event["action"] not in _EVENT_ACTIONS[entity_type]:
            raise CloudSyncError("Sync event action is invalid for its entity type.")
        site_id = event["site_id"]
        if site_id is not None and (not isinstance(site_id, str) or not _SITE_RE.fullmatch(site_id)):
            raise CloudSyncError("Sync event site_id is invalid.")
        try:
            from datetime import datetime
            datetime.fromisoformat(event["occurred_at"].replace("Z", "+00:00"))
        except ValueError as exc:
            raise CloudSyncError("Sync event occurred_at must be an ISO 8601 timestamp.") from exc
        payload = event["payload"]
        if not isinstance(payload, dict):
            raise CloudSyncError("Sync event payload must be an object.")
        try:
            _reject_secret_keys(payload)
        except ValueError as exc:
            raise CloudSyncError(f"Sync event payload contains a credential-like field: {exc}") from exc
        encoded = _canonical_json(event)
        if len(encoded.encode("utf-8")) > 12 * 1024:
            raise CloudSyncError("A sync event exceeds 12 KiB.")
        return change_id, event, encoded

    def apply_page(self, page: Any, requested_cursor: int) -> dict[str, Any]:
        if isinstance(requested_cursor, bool) or not isinstance(requested_cursor, int) or requested_cursor < 0:
            raise CloudSyncError("requested_cursor must be a non-negative integer.")
        if not isinstance(page, dict) or page.get("schema") != _EVENT_SCHEMA:
            raise CloudSyncError("Remote Control Plane returned an unsupported sync schema.")
        if page.get("snapshot_required") is True:
            raise SnapshotRequired("Remote cursor expired. Fetch a complete /api/cloud/snapshot before continuing.")
        required = {"schema", "events", "next_cursor", "latest_cursor", "oldest_cursor", "has_more", "snapshot_required", "remote_commands_enabled"}
        if set(page) != required:
            raise CloudSyncError("Remote sync page contains missing or unexpected fields.")
        if page["remote_commands_enabled"] is not False:
            raise CloudSyncError("Remote sync feed must not enable remote commands.")
        events = page["events"]
        if not isinstance(events, list) or len(events) > 500:
            raise CloudSyncError("Remote sync page contains an invalid number of events.")
        next_cursor, latest_cursor, oldest_cursor = page["next_cursor"], page["latest_cursor"], page["oldest_cursor"]
        for field, value in (("next_cursor", next_cursor), ("latest_cursor", latest_cursor), ("oldest_cursor", oldest_cursor)):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 9_223_372_036_854_775_000:
                raise CloudSyncError(f"Remote {field} is invalid.")
        if not isinstance(page["has_more"], bool) or page["snapshot_required"] is not False:
            raise CloudSyncError("Remote sync page flags are invalid.")
        parsed: list[tuple[int, dict[str, Any], str]] = []
        previous = requested_cursor
        for event in events:
            change_id, normalized, encoded = self._validate_event(event)
            if change_id <= previous:
                raise CloudSyncError("Sync event IDs must be strictly increasing after the requested cursor.")
            parsed.append((change_id, normalized, encoded))
            previous = change_id
        if next_cursor < requested_cursor or next_cursor > latest_cursor or oldest_cursor > latest_cursor or oldest_cursor > requested_cursor:
            raise CloudSyncError("Remote sync cursor bounds are inconsistent or the page omitted a required snapshot.")
        if page["has_more"]:
            if not parsed or next_cursor != parsed[-1][0] or next_cursor >= latest_cursor:
                raise CloudSyncError("Remote sync page cannot claim more results without a later cursor.")
        else:
            # When a feed is filtered by organization/site, unrelated global events may
            # follow the last matching event. Advance to the high-watermark only when
            # the server confirms there are no more matching rows in this page window.
            if next_cursor != latest_cursor or (parsed and next_cursor < parsed[-1][0]):
                raise CloudSyncError("A completed sync page must advance to the global high-watermark.")

        now = int(time.time())
        inserted = 0
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            state = conn.execute("SELECT cursor FROM sync_replica_state WHERE state_id=1").fetchone()
            current_cursor = int(state["cursor"])
            if current_cursor != requested_cursor:
                # A second sync worker may have committed first. Accept exact duplicates only.
                if next_cursor <= current_cursor:
                    for change_id, _event, encoded in parsed:
                        existing = conn.execute("SELECT event_json FROM sync_replica_events WHERE change_id=?", (change_id,)).fetchone()
                        if existing is None:
                            conn.rollback()
                            raise CloudSyncError("Concurrent sync changed the local cursor; re-fetch the next page.")
                        if existing["event_json"] != encoded:
                            conn.rollback()
                            raise CloudSyncError("A previously stored change_id has different content.")
                    conn.commit()
                    return {"inserted": 0, "duplicates": len(parsed), "cursor": current_cursor, "has_more": False}
                conn.rollback()
                raise CloudSyncError("Another sync worker advanced the local cursor; retry from the new cursor.")
            for change_id, event, encoded in parsed:
                existing = conn.execute("SELECT event_json FROM sync_replica_events WHERE change_id=?", (change_id,)).fetchone()
                if existing:
                    if existing["event_json"] != encoded:
                        conn.rollback()
                        raise CloudSyncError("A previously stored change_id has different content.")
                    continue
                conn.execute(
                    "INSERT INTO sync_replica_events(change_id,org_id,site_id,entity_type,entity_id,action,occurred_at,event_json,stored_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    (change_id, event["org_id"], event["site_id"], event["entity_type"], event["entity_id"], event["action"], event["occurred_at"], encoded, now),
                )
                inserted += 1
            conn.execute(
                "UPDATE sync_replica_state SET cursor=?,last_sync_at=?,remote_latest_cursor=? WHERE state_id=1",
                (next_cursor, now, latest_cursor),
            )
            # Bound the local replica to the newest 50,000 events.
            conn.execute("DELETE FROM sync_replica_events WHERE change_id NOT IN (SELECT change_id FROM sync_replica_events ORDER BY change_id DESC LIMIT 50000)")
            conn.commit()
        return {"inserted": inserted, "duplicates": len(parsed) - inserted, "cursor": next_cursor, "has_more": page["has_more"]}

    def snapshot_status(self) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT snapshot_sha256,snapshot_cursor,installed_at FROM sync_replica_snapshot WHERE snapshot_id=1").fetchone()
        if row is None:
            return None
        return {"sha256": row["snapshot_sha256"], "cursor": int(row["snapshot_cursor"]), "installed_at": int(row["installed_at"])}

    def list_events(self, limit: int = 100, after: int = 0) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise CloudSyncError("limit must be an integer between 1 and 500.")
        if isinstance(after, bool) or not isinstance(after, int) or after < 0:
            raise CloudSyncError("after must be a non-negative integer.")
        with self._connect() as conn:
            rows = conn.execute("SELECT event_json FROM sync_replica_events WHERE change_id>? ORDER BY change_id ASC LIMIT ?", (after, limit)).fetchall()
        return [json.loads(row["event_json"]) for row in rows]


class _PinnedResponse:
    """Small context manager joining an HTTP response to its pinned TLS socket."""

    def __init__(self, connection: http.client.HTTPSConnection, response: http.client.HTTPResponse) -> None:
        self._connection = connection
        self._response = response
        self.status = int(response.status)
        self.headers = response.headers

    def __enter__(self) -> "_PinnedResponse":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def read(self, size: int = -1) -> bytes:
        return self._response.read(size)

    def close(self) -> None:
        try:
            self._response.close()
        finally:
            self._connection.close()


class CloudSyncPullClient:
    """Pinned-HTTPS incremental pull client. It persists events before advancing its cursor."""

    def __init__(self, database: Path, opener: Any | None = None, timeout_seconds: float = 15.0) -> None:
        self.store = SyncReplicaStore(database)
        if not 1 <= timeout_seconds <= 60:
            raise ValueError("timeout_seconds must be between 1 and 60 seconds.")
        self.timeout_seconds = timeout_seconds
        # A supplied opener is useful for deterministic transport tests. Production uses
        # _open_request(), which resolves once, rejects any non-public DNS answer and
        # pins the TLS socket to that validated address.
        self.opener = opener

    def _open_request(self, request: urllib.request.Request) -> Any:
        if self.opener is not None:
            return self.opener.open(request, timeout=self.timeout_seconds)
        parsed = urllib.parse.urlsplit(request.full_url)
        if parsed.scheme == "http":
            # validate_sync_base_url permits HTTP only for localhost/literal loopback.
            local_opener = urllib.request.build_opener(_NoRedirectHandler())
            return local_opener.open(request, timeout=self.timeout_seconds)
        if parsed.scheme != "https" or not parsed.hostname:
            raise CloudSyncError("Remote Control Plane must use HTTPS.")
        try:
            hostname = parsed.hostname.encode("idna").decode("ascii").casefold().rstrip(".")
            port = parsed.port or 443
        except (UnicodeError, ValueError) as exc:
            raise CloudSyncError("Remote Control Plane host or port is invalid.") from exc
        try:
            ip = _resolve_public_ip(hostname, port)
        except IntegrationHubError as exc:
            raise CloudSyncError("Remote Control Plane hostname did not resolve exclusively to public IP addresses; request blocked.") from exc
        target = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        connection = _PinnedHTTPSConnection(hostname, ip, port, float(self.timeout_seconds))
        try:
            connection.request(request.get_method(), target, headers=dict(request.header_items()))
            response = connection.getresponse()
            return _PinnedResponse(connection, response)
        except Exception:
            connection.close()
            raise

    def _fetch_page(self, base_url: str, token: str, cursor: int, limit: int, org_id: str | None, site_id: str | None) -> dict[str, Any]:
        params: dict[str, str] = {"cursor": str(cursor), "limit": str(limit)}
        if org_id:
            params["org_id"] = org_id
        if site_id:
            params["site_id"] = site_id
        url = base_url + "/api/cloud/sync/changes?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json", "User-Agent": "NODO-Cloud-Sync/0.16"}, method="GET")
        try:
            response = self._open_request(request)
        except urllib.error.HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                raise CloudSyncError("Remote redirects are disabled for authenticated Cloud Sync requests.") from exc
            raise CloudSyncError(f"Remote Control Plane returned HTTP {exc.code}.") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CloudSyncError(f"Unable to reach the remote Control Plane: {type(exc).__name__}.") from exc
        with response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise CloudSyncError(f"Remote Control Plane returned HTTP {status}.")
            content_type = _header_value(response.headers, "Content-Type") or ""
            if "application/json" not in content_type.casefold():
                raise CloudSyncError("Remote Control Plane did not return application/json.")
            content_length = _header_value(response.headers, "Content-Length")
            if content_length:
                try:
                    declared_size = int(content_length)
                except ValueError as exc:
                    raise CloudSyncError("Remote Content-Length is invalid.") from exc
                if declared_size < 0:
                    raise CloudSyncError("Remote Content-Length is invalid.")
                if declared_size > _MAX_RESPONSE_BYTES:
                    raise CloudSyncError("Remote sync response exceeds 2 MiB.")
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise CloudSyncError("Remote sync response exceeds 2 MiB.")
        try:
            payload = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CloudSyncError("Remote sync response is not valid UTF-8 JSON.") from exc
        return payload

    def _fetch_snapshot(self, base_url: str, token: str, org_id: str | None, site_id: str | None) -> dict[str, Any]:
        params: dict[str, str] = {}
        if org_id:
            params["org_id"] = org_id
        if site_id:
            params["site_id"] = site_id
        url = base_url + "/api/cloud/snapshot"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json", "User-Agent": "NODO-Cloud-Sync/0.17"}, method="GET")
        try:
            response = self._open_request(request)
        except urllib.error.HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                raise CloudSyncError("Remote redirects are disabled for authenticated snapshot requests.") from exc
            raise CloudSyncError(f"Remote Control Plane returned HTTP {exc.code} while fetching snapshot.") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CloudSyncError(f"Unable to fetch remote snapshot: {type(exc).__name__}.") from exc
        with response:
            if getattr(response, "status", 200) != 200:
                raise CloudSyncError("Remote Control Plane returned a non-200 snapshot response.")
            content_type = _header_value(response.headers, "Content-Type") or ""
            if "application/json" not in content_type.casefold():
                raise CloudSyncError("Remote snapshot response is not application/json.")
            content_length = _header_value(response.headers, "Content-Length")
            if content_length:
                try:
                    declared = int(content_length)
                except ValueError as exc:
                    raise CloudSyncError("Remote snapshot Content-Length is invalid.") from exc
                if declared < 0 or declared > _MAX_SNAPSHOT_BYTES:
                    raise CloudSyncError("Remote snapshot exceeds the 8 MiB limit.")
            raw = response.read(_MAX_SNAPSHOT_BYTES + 1)
            if len(raw) > _MAX_SNAPSHOT_BYTES:
                raise CloudSyncError("Remote snapshot exceeds the 8 MiB limit.")
        try:
            payload = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CloudSyncError("Remote snapshot is not valid UTF-8 JSON.") from exc
        return payload

    def pull(
        self,
        base_url: str,
        token: str,
        *,
        org_id: str | None = None,
        site_id: str | None = None,
        limit: int = 100,
        max_pages: int = 10,
    ) -> dict[str, Any]:
        base_url = validate_sync_base_url(base_url)
        if not isinstance(token, str) or len(token) < 24 or len(token) > 256 or any(ord(char) < 33 or ord(char) > 126 for char in token):
            raise CloudSyncError("Sync bearer token must contain 24 to 256 visible ASCII characters without whitespace.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise CloudSyncError("limit must be an integer between 1 and 500.")
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= 100:
            raise CloudSyncError("max_pages must be an integer between 1 and 100.")
        if org_id is not None and (not isinstance(org_id, str) or not _ORG_RE.fullmatch(org_id)):
            raise CloudSyncError("org_id is invalid.")
        if site_id is not None and (not isinstance(site_id, str) or not _SITE_RE.fullmatch(site_id)):
            raise CloudSyncError("site_id is invalid.")
        self.store.pin_scope(org_id, site_id)
        cursor = self.store.cursor()
        inserted = 0
        pages = 0
        has_more = False
        latest_cursor = cursor
        snapshot_installed = False
        snapshot_info: dict[str, Any] | None = None
        for _ in range(max_pages):
            page = self._fetch_page(base_url, token, cursor, limit, org_id, site_id)
            try:
                result = self.store.apply_page(page, cursor)
            except SnapshotRequired:
                snapshot = self._fetch_snapshot(base_url, token, org_id, site_id)
                snapshot_info = self.store.apply_snapshot(snapshot, org_id, site_id)
                snapshot_installed = True
                cursor = int(snapshot_info["snapshot_cursor"])
                latest_cursor = cursor
                has_more = True
                continue
            inserted += int(result["inserted"])
            cursor = int(result["cursor"])
            latest_cursor = int(page["latest_cursor"])
            pages += 1
            has_more = bool(page["has_more"])
            if not has_more:
                break
        status = self.store.status()
        return {
            "pages_fetched": pages,
            "events_inserted": inserted,
            "cursor": status["cursor"],
            "remote_latest_cursor": max(status["remote_latest_cursor"], latest_cursor),
            "has_more": has_more,
            "snapshot_installed": snapshot_installed,
            "snapshot": snapshot_info,
            "replica": status,
            "remote_commands_enabled": False,
        }
