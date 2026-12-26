from __future__ import annotations

import contextvars
import json
import math
import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from .sqlite_utils import connect_sqlite

_CURRENT_TRACE: contextvars.ContextVar[str | None] = contextvars.ContextVar("nodo_trace_id", default=None)
_SAFE_ATTRS = {"method", "route", "tool", "credential_id", "status_code", "error_type", "workflow_id", "step_count", "outcome"}


def current_trace_id() -> str | None:
    return _CURRENT_TRACE.get()


def set_current_trace_id(value: str | None):
    return _CURRENT_TRACE.set(value)


def reset_current_trace_id(token: contextvars.Token) -> None:
    _CURRENT_TRACE.reset(token)


def _iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class ObservabilityService:
    """Bounded span store. It records operation metadata only, never request bodies or tool arguments."""

    def __init__(self, database: Path, max_spans: int = 20000) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(max_spans, bool) or not isinstance(max_spans, int) or not 100 <= max_spans <= 200000:
            raise ValueError("max_spans must be between 100 and 200000.")
        self.max_spans = max_spans
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")  # telemetry: a power cut may lose the last spans
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS observability_spans (
                span_id TEXT PRIMARY KEY, trace_id TEXT NOT NULL, parent_span_id TEXT,
                actor TEXT NOT NULL, operation TEXT NOT NULL, status TEXT NOT NULL,
                duration_ms REAL NOT NULL, started_at TEXT NOT NULL, finished_at TEXT NOT NULL,
                attributes_json TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_spans_trace ON observability_spans(trace_id, started_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_spans_finished ON observability_spans(finished_at DESC)")

    @staticmethod
    def _attributes(attributes: dict[str, Any] | None) -> str:
        if attributes is None:
            attributes = {}
        if not isinstance(attributes, dict):
            raise ValueError("span attributes must be an object.")
        safe: dict[str, Any] = {}
        for key, value in list(attributes.items())[:10]:
            if key not in _SAFE_ATTRS:
                continue
            if isinstance(value, (str, int, float, bool)) or value is None:
                if isinstance(value, str):
                    safe[key] = value[:160]
                elif isinstance(value, float) and not math.isfinite(value):
                    continue
                else:
                    safe[key] = value
        return json.dumps(safe, ensure_ascii=False, allow_nan=False, separators=(",", ":"))

    def record_span(self, trace_id: str | None, actor: str, operation: str, status: str, duration_ms: float, attributes: dict[str, Any] | None = None, parent_span_id: str | None = None, started_at: str | None = None) -> dict[str, Any]:
        if not isinstance(actor, str) or len(actor) > 120:
            actor = "unknown"
        if not isinstance(operation, str) or not operation or len(operation) > 120:
            raise ValueError("operation must contain 1 to 120 characters.")
        if status not in {"ok", "error", "denied", "cancelled"}:
            raise ValueError("unsupported span status.")
        if isinstance(duration_ms, bool) or not isinstance(duration_ms, (int, float)) or not math.isfinite(float(duration_ms)) or not 0 <= float(duration_ms) <= 3_600_000:
            raise ValueError("duration_ms must be finite and between 0 and 3600000.")
        trace = trace_id if isinstance(trace_id, str) and re.fullmatch(r"[a-f0-9]{32}", trace_id) else uuid.uuid4().hex
        span_id = uuid.uuid4().hex[:16]
        finished = _iso()
        if started_at is None:
            started_at = finished
        encoded_attributes = self._attributes(attributes)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO observability_spans VALUES(?,?,?,?,?,?,?,?,?,?)",
                (span_id, trace, parent_span_id, actor, operation, status, round(float(duration_ms), 3), started_at, finished, encoded_attributes),
            )
            conn.execute("DELETE FROM observability_spans WHERE rowid IN (SELECT rowid FROM observability_spans ORDER BY finished_at DESC LIMIT -1 OFFSET ?)", (self.max_spans,))
        return {"span_id": span_id, "trace_id": trace, "operation": operation, "status": status, "duration_ms": round(float(duration_ms), 3)}

    def list_spans(self, limit: int = 100, trace_id: str | None = None) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("limit must be an integer.")
        limit = max(1, min(limit, 500))
        with self._connect() as conn:
            if trace_id is not None:
                rows = conn.execute("SELECT * FROM observability_spans WHERE trace_id=? ORDER BY finished_at,span_id LIMIT ?", (trace_id, limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM observability_spans ORDER BY finished_at DESC LIMIT ?", (limit,)).fetchall()
        return [{**dict(row), "attributes": json.loads(row["attributes_json"])} for row in rows]

    def summary(self, minutes: int = 60) -> dict[str, Any]:
        if isinstance(minutes, bool) or not isinstance(minutes, int) or not 1 <= minutes <= 10080:
            raise ValueError("minutes must be between 1 and 10080.")
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with self._connect() as conn:
            rows = conn.execute("SELECT status,duration_ms,operation FROM observability_spans WHERE finished_at>=?", (cutoff,)).fetchall()
        count = len(rows)
        durations = sorted(float(row["duration_ms"]) for row in rows)
        p95 = durations[min(len(durations) - 1, max(0, int(len(durations) * 0.95) - 1))] if durations else 0.0
        by_status: dict[str, int] = {}
        by_operation: dict[str, int] = {}
        for row in rows:
            by_status[row["status"]] = by_status.get(row["status"], 0) + 1
            by_operation[row["operation"]] = by_operation.get(row["operation"], 0) + 1
        return {
            "window_minutes": minutes, "span_count": count,
            "error_count": by_status.get("error", 0), "denied_count": by_status.get("denied", 0),
            "average_duration_ms": round(sum(durations) / count, 3) if count else 0.0,
            "p95_duration_ms": round(p95, 3),
            "by_status": by_status, "by_operation": by_operation,
            "retention_limit": self.max_spans,
            "data_policy": "No request bodies, tool arguments, secrets or tool outputs are stored in spans.",
        }
