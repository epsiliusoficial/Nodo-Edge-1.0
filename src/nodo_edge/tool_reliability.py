"""Persistent, privacy-preserving reliability intelligence for NODO tools.

Only bounded operational metadata is retained: tool name, outcome, duration,
exception class and timestamp. Arguments, prompts, results, identities and
secrets are never accepted by this service.
"""
from __future__ import annotations

import math
import re
import sqlite3
import statistics
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from .config import secure_private_file
from .sqlite_utils import connect_sqlite


_SCHEMA = "nodo.tool-reliability-intelligence.v1"
_TOOL_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,100}$")
_ERROR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,79}$")
_VALID_STATUSES = frozenset({"ok", "error", "denied"})
_SUBSYSTEM_PREFIXES = (
    ("dev_", "development"), ("studio_", "production_studio"),
    ("pro_", "professional"), ("cyber_", "cybersecurity"),
    ("study_", "education"), ("utility_", "utilities"),
    ("nodo_agent_", "agents"), ("nodo_swarm_", "multi_agent"),
    ("nodo_ai_", "ai_workflows"), ("nodo_integration_", "integrations"),
    ("nodo_objective_", "missions"), ("nodo_ahorro_", "efficiency"),
    ("nodo_", "platform"),
)


class ToolReliabilityError(ValueError):
    """Invalid reliability record or query."""


class ToolReliabilityIntelligence:
    """Durable tool telemetry with conservative degradation signals.

    It observes real public tool calls and never changes code, permissions,
    routing or configuration. Alert thresholds are deliberately conservative.
    """

    def __init__(self, database: Path | str, *, max_records: int = 50_000,
                 retention_days: int = 30) -> None:
        if isinstance(max_records, bool) or not isinstance(max_records, int) or not 1_000 <= max_records <= 200_000:
            raise ValueError("max_records must be an integer between 1000 and 200000.")
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or not 7 <= retention_days <= 180:
            raise ValueError("retention_days must be an integer between 7 and 180.")
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.max_records = max_records
        self.retention_days = retention_days
        self._initialize()
        secure_private_file(self.database)

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _initialize(self) -> None:
        with self._connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS tool_call_reliability (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                tool_name TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('ok','error','denied')),
                duration_ms REAL NOT NULL CHECK(duration_ms >= 0),
                error_type TEXT NOT NULL DEFAULT '',
                occurred_at INTEGER NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tool_reliability_time ON tool_call_reliability(occurred_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tool_reliability_name_time ON tool_call_reliability(tool_name, occurred_at DESC)")
            # Enforce the retention contract after upgrades or long idle periods.
            # This runs at startup and report time, not on every tool invocation.
            self._prune(conn)

    def _prune(self, conn: sqlite3.Connection) -> None:
        cutoff = int(time.time()) - self.retention_days * 86400
        conn.execute("DELETE FROM tool_call_reliability WHERE occurred_at < ?", (cutoff,))
        conn.execute(
            "DELETE FROM tool_call_reliability WHERE sequence NOT IN "
            "(SELECT sequence FROM tool_call_reliability ORDER BY sequence DESC LIMIT ?)",
            (self.max_records,),
        )

    def record(self, tool_name: Any, status: Any, duration_ms: Any,
               error_type: Any = None, *, occurred_at: int | None = None) -> bool:
        if not isinstance(tool_name, str) or not _TOOL_RE.fullmatch(tool_name):
            raise ToolReliabilityError("tool_name is invalid.")
        if status not in _VALID_STATUSES:
            raise ToolReliabilityError("status must be ok, error or denied.")
        if isinstance(duration_ms, bool) or not isinstance(duration_ms, (int, float)) or not math.isfinite(float(duration_ms)) or duration_ms < 0 or duration_ms > 86_400_000:
            raise ToolReliabilityError("duration_ms must be a finite non-negative duration no longer than one day.")
        if error_type is None:
            error_label = ""
        elif isinstance(error_type, str) and _ERROR_RE.fullmatch(error_type):
            error_label = error_type
        else:
            raise ToolReliabilityError("error_type must be a class name, not an error message.")
        stamp = int(time.time()) if occurred_at is None else occurred_at
        if isinstance(stamp, bool) or not isinstance(stamp, int) or stamp < 0:
            raise ToolReliabilityError("occurred_at must be a non-negative Unix timestamp.")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.execute(
                "INSERT INTO tool_call_reliability(tool_name,status,duration_ms,error_type,occurred_at) VALUES(?,?,?,?,?)",
                (tool_name, status, round(float(duration_ms), 2), error_label, stamp),
            )
            sequence = int(cursor.lastrowid or 0)
            # Retention maintenance is amortized to avoid a DELETE on every call.
            if sequence % 128 == 0:
                self._prune(conn)
            conn.commit()
        return True

    @staticmethod
    def _percentile(values: list[float], percentile: float) -> float | None:
        if not values:
            return None
        ordered = sorted(values)
        index = min(len(ordered) - 1, max(0, int((len(ordered) - 1) * percentile + 0.5)))
        return round(ordered[index], 2)

    @staticmethod
    def _subsystem(tool_name: str) -> str:
        for prefix, label in _SUBSYSTEM_PREFIXES:
            if tool_name.startswith(prefix):
                return label
        return "other"

    def report(self, visible_tools: list[str] | set[str] | tuple[str, ...], *,
               recent_minutes: int = 60, baseline_days: int = 7) -> dict[str, Any]:
        if isinstance(recent_minutes, bool) or not isinstance(recent_minutes, int) or not 5 <= recent_minutes <= 1440:
            raise ToolReliabilityError("recent_minutes must be from 5 to 1440.")
        if isinstance(baseline_days, bool) or not isinstance(baseline_days, int) or not 1 <= baseline_days <= 30:
            raise ToolReliabilityError("baseline_days must be from 1 to 30.")
        names = sorted({name for name in visible_tools if isinstance(name, str) and _TOOL_RE.fullmatch(name)})
        # Retention must be enforced even for a caller with no visible tools.
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._prune(conn)
            conn.commit()
        if not names:
            rows: list[dict[str, Any]] = []
            total_retained = 0
        else:
            now = int(time.time())
            horizon = now - baseline_days * 86400
            placeholders = ",".join("?" for _ in names)
            with self._connect() as conn:
                total_retained = int(conn.execute(
                    f"SELECT COUNT(*) FROM tool_call_reliability WHERE occurred_at>=? AND tool_name IN ({placeholders})",
                    (horizon, *names),
                ).fetchone()[0])
                rows = [dict(row) for row in conn.execute(
                    f"SELECT tool_name,status,duration_ms,error_type,occurred_at FROM tool_call_reliability "
                    f"WHERE occurred_at>=? AND tool_name IN ({placeholders}) ORDER BY occurred_at DESC LIMIT 50000",
                    (horizon, *names),
                ).fetchall()]
        now = int(time.time())
        recent_cutoff = now - recent_minutes * 60
        by_tool: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_subsystem: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            by_tool[row["tool_name"]].append(row)
            by_subsystem[self._subsystem(row["tool_name"])].append(row)

        tool_reports: list[dict[str, Any]] = []
        alerts: list[dict[str, Any]] = []
        observed_tools = 0
        for name in names:
            all_rows = by_tool.get(name, [])
            recent = [row for row in all_rows if row["occurred_at"] >= recent_cutoff]
            baseline = [row for row in all_rows if row["occurred_at"] < recent_cutoff]
            if not all_rows:
                continue
            observed_tools += 1
            recent_errors = sum(row["status"] == "error" for row in recent)
            recent_denials = sum(row["status"] == "denied" for row in recent)
            baseline_errors = sum(row["status"] == "error" for row in baseline)
            recent_error_rate = recent_errors / len(recent) if recent else 0.0
            baseline_error_rate = baseline_errors / len(baseline) if baseline else None
            recent_latency = [float(row["duration_ms"]) for row in recent]
            baseline_latency = [float(row["duration_ms"]) for row in baseline]
            alerts_for_tool: list[dict[str, Any]] = []

            if len(recent) >= 5 and recent_errors >= 3 and recent_error_rate >= 0.4:
                increase = None if baseline_error_rate is None else round(recent_error_rate - baseline_error_rate, 4)
                if baseline_error_rate is None or increase is None or increase >= 0.2:
                    alert = {
                        "code": "tool_error_surge", "tool": name, "severity": "high" if recent_error_rate >= 0.6 else "warning",
                        "recent_calls": len(recent), "recent_errors": recent_errors,
                        "recent_error_rate": round(recent_error_rate, 4),
                        "baseline_error_rate": round(baseline_error_rate, 4) if baseline_error_rate is not None else None,
                        "confidence": "moderate" if len(baseline) >= 10 else "limited",
                        "recommendation": "Ejecutar los tests de contrato y de regresión de esta herramienta; revisar primero el tipo de excepción y su dependencia, sin cambiar permisos ni datos.",
                    }
                    alerts_for_tool.append(alert)
                    alerts.append(alert)

            latency_regression = None
            if len(recent_latency) >= 8 and len(baseline_latency) >= 12:
                recent_median = float(statistics.median(recent_latency))
                baseline_p95 = float(self._percentile(baseline_latency, 0.95) or 0.0)
                baseline_median = float(statistics.median(baseline_latency))
                threshold = max(baseline_p95 * 2.0, baseline_median + 250.0)
                if recent_median > threshold:
                    latency_regression = {
                        "code": "tool_latency_regression", "tool": name, "severity": "warning",
                        "recent_median_ms": round(recent_median, 2),
                        "baseline_median_ms": round(baseline_median, 2),
                        "baseline_p95_ms": round(baseline_p95, 2),
                        "threshold_ms": round(threshold, 2), "confidence": "moderate",
                        "recommendation": "Perfilar la ruta de ejecución y comprobar I/O local, llamadas repetidas y dependencias lentas antes de optimizar.",
                    }
                    alerts_for_tool.append(latency_regression)
                    alerts.append(latency_regression)

            if any(item["severity"] == "high" for item in alerts_for_tool):
                health = "degraded"
            elif alerts_for_tool:
                health = "attention"
            else:
                health = "observed"
            latest = max(row["occurred_at"] for row in all_rows)
            tool_reports.append({
                "tool": name, "subsystem": self._subsystem(name), "health": health,
                "recent_calls": len(recent), "baseline_calls": len(baseline),
                "recent_errors": recent_errors, "recent_denials": recent_denials,
                "recent_error_rate": round(recent_error_rate, 4),
                "baseline_error_rate": round(baseline_error_rate, 4) if baseline_error_rate is not None else None,
                "recent_p50_ms": self._percentile(recent_latency, 0.50),
                "recent_p95_ms": self._percentile(recent_latency, 0.95),
                "baseline_p50_ms": self._percentile(baseline_latency, 0.50),
                "baseline_p95_ms": self._percentile(baseline_latency, 0.95),
                "last_observed_unix": latest, "alerts": [item["code"] for item in alerts_for_tool],
                "confidence": "moderate" if len(recent) >= 8 and len(baseline) >= 12 else "limited",
            })

        subsystem_reports = []
        for subsystem, entries in sorted(by_subsystem.items()):
            recent = [row for row in entries if row["occurred_at"] >= recent_cutoff]
            if not entries:
                continue
            errors = sum(row["status"] == "error" for row in recent)
            calls = len(recent)
            subsystem_reports.append({
                "subsystem": subsystem, "observed_tools": len({row["tool_name"] for row in entries}),
                "recent_calls": calls, "recent_errors": errors,
                "recent_error_rate": round(errors / calls, 4) if calls else 0.0,
                "recent_p50_ms": self._percentile([float(row["duration_ms"]) for row in recent], 0.50),
            })
        tool_reports.sort(key=lambda item: (item["health"] != "degraded", item["health"] != "attention", -item["recent_calls"], item["tool"]))
        alerts.sort(key=lambda item: (item["severity"] != "high", item["tool"], item["code"]))
        if any(item["severity"] == "high" for item in alerts):
            overall = "degraded"
        elif alerts:
            overall = "attention"
        elif observed_tools == 0:
            overall = "insufficient_data"
        else:
            overall = "observing"
        return {
            "schema": _SCHEMA, "status": overall,
            "window": {"recent_minutes": recent_minutes, "baseline_days": baseline_days, "retention_days": self.retention_days},
            "coverage": {"visible_tools": len(names), "observed_tools_in_baseline": observed_tools,
                         "observed_tools_recent": sum(1 for item in tool_reports if item["recent_calls"]),
                         "unobserved_tools": len(names) - observed_tools},
            "sample_count_in_baseline": total_retained,
            "alerts": alerts[:200], "tools": tool_reports[:500],
            "subsystems": subsystem_reports,
            "privacy": {"arguments_stored": False, "outputs_stored": False, "prompts_stored": False,
                        "principal_ids_stored": False, "secrets_stored": False,
                        "stored_fields": ["tool_name", "status", "duration_ms", "exception_class", "timestamp"],
                        "retention": f"maximum {self.max_records} records and {self.retention_days} days"},
            "automation": {"code_modified": False, "permissions_changed": False, "routing_changed": False,
                           "automatic_remediation": False, "recommended_next_step": "Run the suggested regression checks and review evidence before any change."},
        }


__all__ = ["ToolReliabilityError", "ToolReliabilityIntelligence"]
