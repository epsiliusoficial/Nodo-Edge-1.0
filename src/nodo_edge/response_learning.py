"""Privacy-preserving strategy feedback: aggregate outcomes, never store content."""
from __future__ import annotations

import math
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import secure_private_directory, secure_private_file
from .sqlite_utils import connect_sqlite


class ResponseLearningError(ValueError):
    pass


_ALLOWED_TASKS = {"coding", "research", "math", "creative", "planning", "general"}
_ALLOWED_STRATEGIES = {"economy", "balanced", "deep", "retrieval_augmented", "multi_draft", "evidence_first", "test_then_revise"}


def _owner(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 120 or any(ord(ch) < 32 for ch in value):
        raise ResponseLearningError("owner is invalid.")
    return value.strip()


class ResponseLearningService:
    MAX_RECORDS = 50000

    def __init__(self, database: Path | str, *, max_records: int = 50000) -> None:
        if isinstance(max_records, bool) or not isinstance(max_records, int) or not 100 <= max_records <= self.MAX_RECORDS:
            raise ValueError("max_records must be from 100 to 50000.")
        self.database = Path(database).expanduser()
        secure_private_directory(self.database.parent)
        if self.database.is_symlink():
            raise RuntimeError("Response Learning database cannot be a symbolic link.")
        self.max_records = max_records
        with connect_sqlite(self.database, timeout=10) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS response_strategy_feedback(
                feedback_id TEXT PRIMARY KEY, owner TEXT NOT NULL, task_class TEXT NOT NULL,
                strategy TEXT NOT NULL, rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
                success INTEGER NOT NULL CHECK(success IN (0,1)), factual_errors INTEGER NOT NULL,
                latency_ms REAL, total_tokens INTEGER, created_at TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_response_strategy_scope ON response_strategy_feedback(owner,task_class,strategy,created_at DESC)")
        secure_private_file(self.database)

    def record(self, *, owner: Any, task_class: Any, strategy: Any, rating: Any, success: Any,
               factual_errors: Any = 0, latency_ms: Any = None, total_tokens: Any = None) -> dict[str, Any]:
        principal = _owner(owner)
        if task_class not in _ALLOWED_TASKS:
            raise ResponseLearningError("task_class is invalid.")
        if strategy not in _ALLOWED_STRATEGIES:
            raise ResponseLearningError("strategy is invalid.")
        if isinstance(rating, bool) or not isinstance(rating, int) or not 1 <= rating <= 5:
            raise ResponseLearningError("rating must be an integer from 1 to 5.")
        if not isinstance(success, bool):
            raise ResponseLearningError("success must be boolean.")
        if isinstance(factual_errors, bool) or not isinstance(factual_errors, int) or not 0 <= factual_errors <= 10000:
            raise ResponseLearningError("factual_errors must be an integer from 0 to 10000.")
        if latency_ms is not None and (isinstance(latency_ms, bool) or not isinstance(latency_ms, (int, float)) or not math.isfinite(float(latency_ms)) or not 0 <= latency_ms <= 86400000):
            raise ResponseLearningError("latency_ms is invalid.")
        if total_tokens is not None and (isinstance(total_tokens, bool) or not isinstance(total_tokens, int) or not 0 <= total_tokens <= 100000000):
            raise ResponseLearningError("total_tokens is invalid.")
        feedback_id = "nrl_" + uuid.uuid4().hex[:20]
        created = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with connect_sqlite(self.database, timeout=10) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO response_strategy_feedback VALUES(?,?,?,?,?,?,?,?,?,?)",
                         (feedback_id, principal, task_class, strategy, rating, int(success), factual_errors,
                          float(latency_ms) if latency_ms is not None else None, total_tokens, created))
            conn.execute("DELETE FROM response_strategy_feedback WHERE feedback_id IN (SELECT feedback_id FROM response_strategy_feedback WHERE owner=? ORDER BY created_at DESC LIMIT -1 OFFSET ?)",
                         (principal, self.max_records))
            conn.commit()
        return {"schema": "nodo.response-learning.feedback.v1", "feedback_id": feedback_id,
                "recorded": True, "owner_scope": "authenticated principal", "stored_content": "aggregate outcome metadata only; no questions, prompts, answers or source documents"}

    def recommend(self, *, owner: Any, task_class: Any, min_samples: Any = 3) -> dict[str, Any]:
        """Return a recency-weighted, uncertainty-aware strategy recommendation.

        This is a small, transparent online policy learner inspired by adaptive
        routing research; it is not a neural model and it never changes model
        weights. Human feedback remains the only learning signal.
        """
        principal = _owner(owner)
        if task_class not in _ALLOWED_TASKS:
            raise ResponseLearningError("task_class is invalid.")
        if isinstance(min_samples, bool) or not isinstance(min_samples, int) or not 1 <= min_samples <= 100:
            raise ResponseLearningError("min_samples must be from 1 to 100.")
        with connect_sqlite(self.database, timeout=10) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT strategy,rating,success,factual_errors,latency_ms,total_tokens,created_at "
                "FROM response_strategy_feedback WHERE owner=? AND task_class=? ORDER BY created_at DESC LIMIT ?",
                (principal, task_class, self.max_records),
            ).fetchall()

        now = datetime.now(timezone.utc)
        grouped: dict[str, list[tuple[sqlite3.Row, float]]] = {}
        total_effective = 0.0
        for row in rows:
            try:
                created = datetime.fromisoformat(str(row["created_at"]).replace("Z", "+00:00"))
                age_days = max(0.0, (now - created).total_seconds() / 86400.0)
            except (TypeError, ValueError, OverflowError):
                age_days = 3650.0
            # 90-day half-life: recent results matter more, old evidence remains
            # available at a diminishing weight instead of being deleted abruptly.
            weight = 0.5 ** (age_days / 90.0)
            grouped.setdefault(str(row["strategy"]), []).append((row, weight))
            total_effective += weight

        candidates = []
        for strategy, observations in grouped.items():
            n = len(observations)
            if n < min_samples:
                continue
            weight_sum = sum(weight for _, weight in observations)
            if weight_sum <= 0:
                continue
            weighted_rating = sum(float(row["rating"]) * weight for row, weight in observations) / weight_sum
            weighted_successes = sum(int(row["success"]) * weight for row, weight in observations)
            weighted_failures = sum((1 - int(row["success"])) * weight for row, weight in observations)
            weighted_errors = sum(int(row["factual_errors"]) * weight for row, weight in observations) / weight_sum
            # Beta(1,1) posterior provides smoothing and an explicit uncertainty
            # measure; it avoids treating a handful of successes as certainty.
            alpha = 1.0 + weighted_successes
            beta = 1.0 + weighted_failures
            posterior_mean = alpha / (alpha + beta)
            posterior_variance = (alpha * beta) / (((alpha + beta) ** 2) * (alpha + beta + 1.0))
            posterior_std = math.sqrt(max(0.0, posterior_variance))
            lower_95 = max(0.0, posterior_mean - 1.96 * posterior_std)
            upper_95 = min(1.0, posterior_mean + 1.96 * posterior_std)
            accuracy_score = 1.0 / (1.0 + weighted_errors)
            rating_score = (weighted_rating - 1.0) / 4.0
            base_utility = 0.50 * rating_score + 0.35 * posterior_mean + 0.15 * accuracy_score
            # Small exploration bonus prevents early lock-in; a risk penalty
            # keeps weakly supported options from winning on exploration alone.
            exploration_bonus = min(0.10, 0.08 * math.sqrt(math.log(total_effective + 2.0) / (weight_sum + 1.0)))
            risk_adjusted = max(0.0, min(1.0, base_utility - 0.20 * posterior_std))
            sona_score = max(0.0, min(1.0, risk_adjusted + exploration_bonus))
            latency_values = [(float(row["latency_ms"]), weight) for row, weight in observations if row["latency_ms"] is not None]
            token_values = [(float(row["total_tokens"]), weight) for row, weight in observations if row["total_tokens"] is not None]
            average_latency = (sum(value * weight for value, weight in latency_values) / sum(weight for _, weight in latency_values)) if latency_values else None
            average_tokens = (sum(value * weight for value, weight in token_values) / sum(weight for _, weight in token_values)) if token_values else None
            candidates.append({
                "strategy": strategy, "samples": n,
                "effective_recent_samples": round(weight_sum, 3),
                "average_human_rating": round(weighted_rating, 3),
                "success_rate": round(weighted_successes / weight_sum, 4),
                "posterior_success_probability": round(posterior_mean, 4),
                "posterior_success_interval_95_approx": [round(lower_95, 4), round(upper_95, 4)],
                "posterior_uncertainty": round(posterior_std, 4),
                "average_factual_errors": round(weighted_errors, 3),
                "average_latency_ms": round(average_latency, 2) if average_latency is not None else None,
                "average_tokens": round(average_tokens, 2) if average_tokens is not None else None,
                "base_utility": round(base_utility, 4),
                "risk_adjusted_utility": round(risk_adjusted, 4),
                "exploration_bonus": round(exploration_bonus, 4),
                "sona_score": round(sona_score, 4),
                "heuristic_utility": round(sona_score, 4),
                "confidence": "low" if n < 10 or weight_sum < 5 else ("moderate" if n < 30 else "higher_sample_count_not_statistical_certainty"),
            })
        candidates.sort(key=lambda item: (-item["sona_score"], -item["samples"], item["strategy"]))
        return {
            "schema": "nodo.response-learning.recommendation.v2", "task_class": task_class,
            "status": "recommendation_available" if candidates else "insufficient_feedback",
            "recommended_strategy": candidates[0]["strategy"] if candidates else None,
            "candidates": candidates,
            "learning_policy": {"estimator": "Beta(1,1) smoothed success posterior plus explicit human ratings",
                                "recency_half_life_days": 90, "exploration": "bounded uncertainty-aware bonus",
                                "selection": "risk-adjusted utility plus bounded exploration",
                                "learning_signal": "explicit authenticated-principal feedback only",
                                "automatic_model_weight_updates": False},
            "limitations": ["Only explicit ratings from this authenticated principal are used.",
                            "The posterior interval is a normal approximation, not a formal guarantee.",
                            "Small or biased samples can mislead; exploration does not establish quality.",
                            "Latency and token averages are descriptive and are not normalized across different providers or hardware.",
                            "No prompts, completions or source contents are stored; this does not update model weights."],
        }



__all__ = ["ResponseLearningError", "ResponseLearningService"]
