"""Privacy-preserving outcome-quality feedback for NODO tools.

The service stores only a tool identifier, a 1..5 score, a small controlled
set of issue labels and a timestamp. It never stores prompts, arguments,
outputs, comments, identities or secrets. Scores are human/agent observations,
not automatic proof of correctness.
"""
from __future__ import annotations

import re
import sqlite3
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from .config import secure_private_file
from .sqlite_utils import connect_sqlite

_SCHEMA = "nodo.tool-outcome-quality.v1"
_TOOL_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,100}$")
_ISSUE_LABELS = {
    "incorrect": "Resultado incorrecto",
    "incomplete": "Resultado incompleto",
    "unusable": "No se pudo usar",
    "unexpected_format": "Formato inesperado",
    "too_slow": "Demasiado lento",
    "environment_gap": "Faltó una dependencia o capacidad del entorno",
    "missing_evidence": "Faltó evidencia o verificación",
    "runtime_mismatch": "No funcionó en el runtime o dispositivo objetivo",
    "provider_failure": "Falló el proveedor o modelo conectado",
    "permission_blocked": "Permisos insuficientes o política bloqueó la tarea",
    "perceptual_quality": "Calidad visual, sonora o perceptual insuficiente",
    "integration_error": "Error de integración o conector",
    "resource_limit": "Límite de memoria, tiempo o tamaño",
    "other": "Otro problema",
}
_ALLOWED_ISSUES = frozenset(_ISSUE_LABELS)


class ToolQualityError(ValueError):
    """Invalid tool quality feedback or report query."""


class ToolOutcomeQualityIntelligence:
    """Aggregate outcome feedback without retaining user content or identity."""

    def __init__(self, database: Path | str, *, max_records: int = 10_000,
                 retention_days: int = 90) -> None:
        if isinstance(max_records, bool) or not isinstance(max_records, int) or not 500 <= max_records <= 100_000:
            raise ValueError("max_records must be an integer between 500 and 100000.")
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or not 7 <= retention_days <= 365:
            raise ValueError("retention_days must be an integer between 7 and 365.")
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
            conn.execute("""CREATE TABLE IF NOT EXISTS tool_outcome_quality (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                tool_name TEXT NOT NULL,
                score INTEGER NOT NULL CHECK(score BETWEEN 1 AND 5),
                issue_codes TEXT NOT NULL DEFAULT '',
                occurred_at INTEGER NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tool_quality_time ON tool_outcome_quality(occurred_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tool_quality_name_time ON tool_outcome_quality(tool_name, occurred_at DESC)")
            self._prune(conn)

    def _prune(self, conn: sqlite3.Connection) -> None:
        cutoff = int(time.time()) - self.retention_days * 86400
        conn.execute("DELETE FROM tool_outcome_quality WHERE occurred_at < ?", (cutoff,))
        conn.execute(
            "DELETE FROM tool_outcome_quality WHERE sequence NOT IN "
            "(SELECT sequence FROM tool_outcome_quality ORDER BY sequence DESC LIMIT ?)",
            (self.max_records,),
        )

    def record(self, tool_name: Any, score: Any, issue_codes: Any = (), *,
               occurred_at: int | None = None) -> dict[str, Any]:
        if not isinstance(tool_name, str) or not _TOOL_RE.fullmatch(tool_name):
            raise ToolQualityError("tool_name is invalid.")
        if isinstance(score, bool) or not isinstance(score, int) or not 1 <= score <= 5:
            raise ToolQualityError("score must be an integer from 1 to 5.")
        if not isinstance(issue_codes, (list, tuple, set, frozenset)) or len(issue_codes) > 3:
            raise ToolQualityError("issue_codes must contain at most three controlled labels.")
        labels = list(issue_codes)
        if any(not isinstance(item, str) or item not in _ALLOWED_ISSUES for item in labels):
            raise ToolQualityError("issue_codes contains an unsupported label.")
        if len(labels) != len(set(labels)):
            raise ToolQualityError("issue_codes must be unique.")
        if score >= 4 and labels:
            raise ToolQualityError("issue_codes are reserved for results scored 1 to 3.")
        stamp = int(time.time()) if occurred_at is None else occurred_at
        if isinstance(stamp, bool) or not isinstance(stamp, int) or stamp < 0:
            raise ToolQualityError("occurred_at must be a non-negative Unix timestamp.")
        encoded_labels = ",".join(sorted(labels))
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.execute(
                "INSERT INTO tool_outcome_quality(tool_name,score,issue_codes,occurred_at) VALUES(?,?,?,?)",
                (tool_name, score, encoded_labels, stamp),
            )
            sequence = int(cursor.lastrowid or 0)
            if sequence % 64 == 0:
                self._prune(conn)
            conn.commit()
        return {"feedback_id": sequence, "tool_name": tool_name, "recorded": True}

    @staticmethod
    def _subsystem(tool_name: str) -> str:
        prefixes = (
            ("dev_", "development"), ("studio_", "production_studio"),
            ("pro_", "professional"), ("cyber_", "cybersecurity"),
            ("study_", "education"), ("utility_", "utilities"),
            ("nodo_agent_", "agents"), ("nodo_swarm_", "multi_agent"),
            ("nodo_ai_", "ai_workflows"), ("nodo_integration_", "integrations"),
            ("nodo_objective_", "missions"), ("nodo_ahorro_", "efficiency"),
            ("nodo_", "platform"),
        )
        for prefix, label in prefixes:
            if tool_name.startswith(prefix):
                return label
        return "other"

    def report(self, visible_tools: Iterable[str]) -> dict[str, Any]:
        names = sorted({name for name in visible_tools if isinstance(name, str) and _TOOL_RE.fullmatch(name)})
        now = int(time.time())
        cutoff = now - self.retention_days * 86400
        if names:
            placeholders = ",".join("?" for _ in names)
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn)
                conn.commit()
                rows = [dict(row) for row in conn.execute(
                    f"SELECT tool_name,score,issue_codes,occurred_at FROM tool_outcome_quality "
                    f"WHERE occurred_at>=? AND tool_name IN ({placeholders}) ORDER BY occurred_at DESC LIMIT ?",
                    (cutoff, *names, self.max_records),
                ).fetchall()]
        else:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                self._prune(conn)
                conn.commit()
            rows = []

        by_tool: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_subsystem: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            by_tool[row["tool_name"]].append(row)
            by_subsystem[self._subsystem(row["tool_name"])].append(row)

        tool_reports: list[dict[str, Any]] = []
        alerts: list[dict[str, Any]] = []
        for name, entries in by_tool.items():
            scores = [int(row["score"]) for row in entries]
            average = sum(scores) / len(scores)
            issue_counts: Counter[str] = Counter()
            for row in entries:
                issue_counts.update(filter(None, str(row["issue_codes"]).split(",")))
            report = {
                "tool": name,
                "subsystem": self._subsystem(name),
                "feedback_count": len(scores),
                "average_score": round(average, 2),
                "low_score_rate": round(sum(score <= 2 for score in scores) / len(scores), 4),
                "score_distribution": {str(value): scores.count(value) for value in range(1, 6)},
                "top_issues": [{"code": code, "label": _ISSUE_LABELS.get(code, code), "count": count} for code, count in sorted(issue_counts.items(), key=lambda item: (-item[1], item[0]))[:3]],
                "last_feedback_unix": max(int(row["occurred_at"]) for row in entries),
                "confidence": "moderate" if len(scores) >= 5 else "limited",
            }
            tool_reports.append(report)
            if len(scores) >= 3 and (average <= 2.8 or report["low_score_rate"] >= 0.5):
                issue_names = ", ".join(item["code"] for item in report["top_issues"][:2]) or "sin categoría repetida"
                alerts.append({
                    "code": "tool_outcome_quality_low", "tool": name,
                    "severity": "high" if average <= 2.0 else "warning",
                    "feedback_count": len(scores), "average_score": round(average, 2),
                    "top_issues": report["top_issues"],
                    "recommendation": f"Priorizar una prueba reproducible y revisar: {issue_names}. No aplicar cambios automáticamente.",
                    "confidence": report["confidence"],
                })

        subsystem_reports = []
        for subsystem, entries in sorted(by_subsystem.items()):
            scores = [int(row["score"]) for row in entries]
            subsystem_reports.append({
                "subsystem": subsystem,
                "rated_tools": len({row["tool_name"] for row in entries}),
                "feedback_count": len(scores),
                "average_score": round(sum(scores) / len(scores), 2),
                "low_score_rate": round(sum(score <= 2 for score in scores) / len(scores), 4),
            })

        tool_reports.sort(key=lambda item: (item["average_score"], -item["feedback_count"], item["tool"]))
        alerts.sort(key=lambda item: (item["severity"] != "high", item["average_score"], item["tool"]))
        total = len(rows)
        overall = ("needs_improvement" if alerts else "observed") if total else "insufficient_data"
        return {
            "schema": _SCHEMA,
            "status": overall,
            "summary": {
                "visible_tools": len(names),
                "rated_tools": len(by_tool),
                "feedback_count": total,
                "average_score": round(sum(int(row["score"]) for row in rows) / total, 2) if total else None,
                "tools_needing_improvement": len(alerts),
            },
            "alerts": alerts[:100],
            "tools": tool_reports[:300],
            "subsystems": subsystem_reports,
            "privacy": {
                "arguments_stored": False, "outputs_stored": False, "prompts_stored": False,
                "comments_stored": False, "principal_ids_stored": False, "secrets_stored": False,
                "stored_fields": ["tool_name", "score", "controlled_issue_codes", "timestamp"],
                "retention": f"maximum {self.max_records} records and {self.retention_days} days",
            },
            "interpretation": "Feedback is an observed usefulness signal, not automatic proof of correctness or a benchmark certification.",
            "automation": {"code_modified": False, "permissions_changed": False, "automatic_remediation": False},
        }


__all__ = ["ToolOutcomeQualityIntelligence", "ToolQualityError"]
