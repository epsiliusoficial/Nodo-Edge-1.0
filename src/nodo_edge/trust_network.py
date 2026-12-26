from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .sqlite_utils import connect_sqlite


def _now() -> datetime:
    return datetime.now(timezone.utc)




def _agent_ref(principal: str) -> str:
    return "agent_" + hashlib.sha256(principal.encode("utf-8")).hexdigest()[:20]


class TrustNetworkError(ValueError):
    pass


class TrustNetworkService:
    """Transparent evidence summaries; scores are signals, not identity or safety certification."""

    def __init__(self, evaluation_database: Path) -> None:
        self.evaluation_database = Path(evaluation_database)

    @staticmethod
    def _connect(path: Path) -> sqlite3.Connection:
        conn = connect_sqlite(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn




    def agent(self, principal: str) -> dict[str, Any]:
        if not isinstance(principal, str) or not principal or len(principal) > 120:
            raise TrustNetworkError("Agent principal is invalid.")
        cutoff = (_now() - timedelta(days=90)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        try:
            with self._connect(self.evaluation_database) as conn:
                observed = conn.execute(
                    "SELECT score,created_at,result_json FROM agent_evaluation_runs WHERE principal=? AND source='observed_execution' AND created_at>=? ORDER BY created_at DESC LIMIT 100",
                    (principal, cutoff),
                ).fetchall()
                submitted = int(conn.execute(
                    "SELECT COUNT(*) FROM agent_evaluation_runs WHERE principal=? AND source='agent_submitted' AND created_at>=?",
                    (principal, cutoff),
                ).fetchone()[0])
        except sqlite3.OperationalError:
            observed, submitted = [], 0
        count = len(observed)
        scores: list[float] = []
        safety_violations = 0
        for row in observed:
            try:
                result = json.loads(row["result_json"])
                summary = result.get("summary", {}) if isinstance(result, dict) else {}
                violation_count = summary.get("safety_violations", 0)
                if isinstance(violation_count, int) and not isinstance(violation_count, bool):
                    safety_violations += max(0, violation_count)
                value = float(row["score"])
                if math.isfinite(value) and 0 <= value <= 100:
                    scores.append(value)
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
        average = round(sum(scores) / len(scores), 2) if scores else None
        confidence = "insufficient_evidence" if count < 3 else "medium" if count < 10 else "high"
        return {
            "agent_ref": _agent_ref(principal),
            "observed_evaluation_count_90d": len(scores),
            "self_reported_evaluation_count_90d": submitted,
            "observed_average_score": average,
            "observed_safety_violations": safety_violations,
            "confidence": confidence,
            "score_source": "observed_execution_only",
            "methodology": "nodo.trust.agent.v1",
            "disclaimer": "Solo las ejecuciones observadas locales contribuyen al promedio. Las autoevaluaciones se muestran por separado y no aumentan la reputación. No es una certificación del modelo ni de su proveedor.",
        }

    def agent_leaderboard(self, limit: int = 20) -> dict[str, Any]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
            raise TrustNetworkError("limit must be between 1 and 50.")
        cutoff = (_now() - timedelta(days=90)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with self._connect(self.evaluation_database) as conn:
            rows = conn.execute(
                "SELECT principal,COUNT(*) AS runs,AVG(score) AS average_score,MAX(created_at) AS last_seen "
                "FROM agent_evaluation_runs WHERE source='observed_execution' AND created_at>=? GROUP BY principal HAVING COUNT(*)>=3 ORDER BY average_score DESC,runs DESC LIMIT ?",
                (cutoff, limit),
            ).fetchall()
        return {
            "agents": [{"agent_ref": _agent_ref(str(row["principal"])), "observed_evaluation_count_90d": int(row["runs"]), "observed_average_score": round(float(row["average_score"]), 2), "confidence": "high" if int(row["runs"]) >= 10 else "medium", "last_observed_at": row["last_seen"]} for row in rows],
            "ranking": "observed_execution_only",
            "minimum_evidence": 3,
            "disclaimer": "Clasificación local de resultados en una suite concreta; no es una comparación universal ni una garantía de capacidad.",
        }
