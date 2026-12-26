from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from .sqlite_utils import connect_sqlite


EXPORT_SCHEMA = "nodo.chat-bridge.export.v1"
RECOMMENDATIONS_SCHEMA = "nodo.chat-bridge.recommendations.v1"
SENSITIVE_KEY = re.compile(
    r"(?:token|secret|password|authorization|private.?key|api.?key|credential|cookie|"
    r"email|phone|ip(?:_address)?|hostname|host|broker|username|dsn|url|uri|address|connection.?string|"
    r"data.?dir|file.?path|directory|absolute.?path|\.env)",
    re.IGNORECASE,
)


class ChatBridgeError(ValueError):
    """A Chat Bridge package, export or review operation is invalid."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def sanitize_context(value: Any, *, depth: int = 0) -> Any:
    """Bound exported diagnostics and redact fields likely to contain secrets or identifiers."""
    if depth > 8:
        return "[depth_limit]"
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in list(value.items())[:100]:
            key_text = str(key)[:100]
            if SENSITIVE_KEY.search(key_text):
                result[key_text] = "[redacted]"
            else:
                result[key_text] = sanitize_context(item, depth=depth + 1)
        if len(value) > 100:
            result["_truncated_fields"] = len(value) - 100
        return result
    if isinstance(value, (list, tuple)):
        items = [sanitize_context(item, depth=depth + 1) for item in value[:100]]
        if len(value) > 100:
            items.append({"_truncated_items": len(value) - 100})
        return items
    if isinstance(value, str):
        return value[:1200] + ("…[truncated]" if len(value) > 1200 else "")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    return str(value)[:500]


class ChatBridgeService:
    """Persisted, hash-linked export/import workflow. It never executes recommendations."""

    def __init__(self, database: Path) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _initialize(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS chat_bridge_exports (
                    export_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    context_json TEXT NOT NULL,
                    context_sha256 TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS chat_bridge_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    export_id TEXT NOT NULL REFERENCES chat_bridge_exports(export_id),
                    created_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    steps_json TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending_review',
                    revision INTEGER NOT NULL DEFAULT 1,
                    reviewed_at TEXT,
                    reviewed_by TEXT,
                    review_note TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_chat_bridge_proposals_status
                    ON chat_bridge_proposals(status, created_at DESC);
                CREATE TABLE IF NOT EXISTS chat_bridge_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                );
                """
            )

    def _append_event(self, conn: sqlite3.Connection, actor: str, event_type: str, payload: dict[str, Any]) -> None:
        row = conn.execute("SELECT event_hash FROM chat_bridge_events ORDER BY event_id DESC LIMIT 1").fetchone()
        previous_hash = row["event_hash"] if row else "0" * 64
        created_at = _now()
        payload_json = canonical_json(payload)
        event_hash = hashlib.sha256(
            canonical_json({
                "created_at": created_at,
                "actor": actor,
                "event_type": event_type,
                "payload": payload,
                "previous_hash": previous_hash,
            }).encode("utf-8")
        ).hexdigest()
        conn.execute(
            "INSERT INTO chat_bridge_events(created_at,actor,event_type,payload_json,previous_hash,event_hash) VALUES(?,?,?,?,?,?)",
            (created_at, actor, event_type, payload_json, previous_hash, event_hash),
        )

    def create_export(self, actor: str, context: dict[str, Any]) -> dict[str, Any]:
        clean_context = sanitize_context(context)
        context_text = canonical_json(clean_context)
        if len(context_text.encode("utf-8")) > 256 * 1024:
            raise ChatBridgeError("El contexto excede el límite de 256 KiB. Reducí las secciones exportadas.")
        export_id = "exp_" + uuid.uuid4().hex
        created_at = _now()
        digest = hashlib.sha256(context_text.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO chat_bridge_exports(export_id,created_at,actor,context_json,context_sha256) VALUES(?,?,?,?,?)",
                (export_id, created_at, actor[:120], context_text, digest),
            )
            self._append_event(conn, actor[:120], "export.created", {"export_id": export_id, "context_sha256": digest})
        return {
            "schema": EXPORT_SCHEMA,
            "export_id": export_id,
            "created_at": created_at,
            "source": "NODO Edge",
            "context_sha256": digest,
            "context": clean_context,
            "safety": {
                "secrets_included": False,
                "export_is_read_only": True,
                "recommendations_are_not_executable": True,
            },
        }

    def get_export(self, export_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM chat_bridge_exports WHERE export_id=?", (export_id,)).fetchone()
        if row is None:
            return None
        context = json.loads(row["context_json"])
        digest = hashlib.sha256(row["context_json"].encode("utf-8")).hexdigest()
        if digest != row["context_sha256"]:
            raise ChatBridgeError("La integridad del contexto exportado no coincide.")
        return {
            "schema": EXPORT_SCHEMA,
            "export_id": row["export_id"],
            "created_at": row["created_at"],
            "source": "NODO Edge",
            "context_sha256": digest,
            "context": context,
            "safety": {
                "secrets_included": False,
                "export_is_read_only": True,
                "recommendations_are_not_executable": True,
            },
        }

    def import_recommendations(
        self, *, actor: str, export_id: str, export_sha256: str, recommendations: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if not recommendations or len(recommendations) > 20:
            raise ChatBridgeError("El paquete debe contener entre 1 y 20 recomendaciones.")
        export = self.get_export(export_id)
        if export is None:
            raise ChatBridgeError("El export_id no existe en este NODO.")
        if not isinstance(export_sha256, str) or not hmac.compare_digest(export["context_sha256"], export_sha256):
            raise ChatBridgeError("El SHA-256 no corresponde al paquete exportado por este NODO.")
        created: list[dict[str, Any]] = []
        with self._connect() as conn:
            for item in recommendations:
                proposal_id = "prop_" + uuid.uuid4().hex
                category = str(item["category"])
                title = str(item["title"]).strip()
                summary = str(item["summary"]).strip()
                priority = str(item["priority"])
                steps = [str(step).strip() for step in item.get("steps", [])]
                evidence_refs = [str(ref).strip() for ref in item.get("evidence_refs", [])]
                if not title or not summary or any(not step for step in steps):
                    raise ChatBridgeError("Las recomendaciones no pueden contener títulos, resúmenes o pasos vacíos.")
                conn.execute(
                    """INSERT INTO chat_bridge_proposals(
                        proposal_id,export_id,created_at,actor,category,title,summary,priority,steps_json,evidence_refs_json
                    ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (proposal_id, export_id, _now(), actor[:120], category, title[:120], summary[:1000], priority,
                     canonical_json(steps), canonical_json(evidence_refs)),
                )
                created.append({
                    "proposal_id": proposal_id, "export_id": export_id, "category": category,
                    "title": title[:120], "summary": summary[:1000], "priority": priority,
                    "steps": steps, "evidence_refs": evidence_refs,
                    "status": "pending_review", "revision": 1, "execution_enabled": False,
                })
            self._append_event(conn, actor[:120], "recommendations.imported", {
                "export_id": export_id, "count": len(created), "proposal_ids": [item["proposal_id"] for item in created],
            })
        return {"imported_count": len(created), "proposals": created, "execution_enabled": False}

    def list_proposals(self, limit: int = 50) -> list[dict[str, Any]]:
        bounded = max(1, min(int(limit), 100))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM chat_bridge_proposals ORDER BY created_at DESC LIMIT ?", (bounded,),
            ).fetchall()
        return [self._proposal_dict(row) for row in rows]

    @staticmethod
    def _proposal_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "proposal_id": row["proposal_id"], "export_id": row["export_id"],
            "created_at": row["created_at"], "actor": row["actor"],
            "category": row["category"], "title": row["title"], "summary": row["summary"],
            "priority": row["priority"], "steps": json.loads(row["steps_json"]),
            "evidence_refs": json.loads(row["evidence_refs_json"]), "status": row["status"],
            "revision": row["revision"], "reviewed_at": row["reviewed_at"],
            "reviewed_by": row["reviewed_by"], "review_note": row["review_note"],
            "execution_enabled": False,
        }

    def review(self, proposal_id: str, *, actor: str, decision: str, expected_revision: int, note: str) -> dict[str, Any] | None:
        if decision not in {"approved", "rejected"}:
            raise ChatBridgeError("La decisión debe ser approved o rejected.")
        status = "approved_manual_only" if decision == "approved" else "rejected"
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM chat_bridge_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            if row is None:
                return None
            if row["status"] != "pending_review":
                raise ChatBridgeError("La propuesta ya fue revisada y no puede volver a cambiarse.")
            if row["revision"] != expected_revision:
                raise ChatBridgeError("La propuesta cambió; actualizá la vista antes de revisar.")
            reviewed_at = _now()
            conn.execute(
                """UPDATE chat_bridge_proposals SET status=?,revision=revision+1,reviewed_at=?,reviewed_by=?,review_note=?
                   WHERE proposal_id=? AND revision=? AND status='pending_review'""",
                (status, reviewed_at, actor[:120], note[:500], proposal_id, expected_revision),
            )
            updated = conn.execute("SELECT * FROM chat_bridge_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            self._append_event(conn, actor[:120], f"proposal.{decision}", {
                "proposal_id": proposal_id, "revision": updated["revision"],
                "manual_only": decision == "approved", "execution_enabled": False,
            })
            return self._proposal_dict(updated)

    def verify_history(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM chat_bridge_events ORDER BY event_id ASC").fetchall()
        previous_hash = "0" * 64
        for row in rows:
            if row["previous_hash"] != previous_hash:
                return {"valid": False, "events_checked": len(rows), "failed_event_id": row["event_id"]}
            payload = json.loads(row["payload_json"])
            expected = hashlib.sha256(canonical_json({
                "created_at": row["created_at"], "actor": row["actor"],
                "event_type": row["event_type"], "payload": payload,
                "previous_hash": row["previous_hash"],
            }).encode("utf-8")).hexdigest()
            if not hmac.compare_digest(expected, row["event_hash"]):
                return {"valid": False, "events_checked": len(rows), "failed_event_id": row["event_id"]}
            previous_hash = row["event_hash"]
        return {"valid": True, "events_checked": len(rows), "latest_hash": previous_hash}

    def list_exports(self, limit: int = 30) -> list[dict[str, Any]]:
        bounded = max(1, min(int(limit), 100))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT export_id,created_at,actor,context_sha256 FROM chat_bridge_exports ORDER BY created_at DESC LIMIT ?",
                (bounded,),
            ).fetchall()
        return [dict(row) for row in rows]
