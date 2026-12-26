"""Durable, owner-scoped blind A/B evaluation with output-content minimization.

Candidate text is returned once in randomized presentation order but is never
persisted. Only SHA-256 digests and measurement metadata are stored.
"""
from __future__ import annotations

import hashlib
import json
import math
import random
import re
import secrets
import sqlite3
import statistics
import uuid
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import secure_private_directory, secure_private_file
from .sqlite_utils import connect_sqlite


class BlindEvaluationError(ValueError):
    pass


_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_SHA_RE = re.compile(r"^[a-f0-9]{64}$")
_LABEL_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,96}$")
_TASK_CLASSES = {"coding", "research", "math", "creative", "creative_2d", "creative_3d", "planning", "general"}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise BlindEvaluationError(f"{field} must be a short safe identifier.")
    return value


def _label(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _LABEL_RE.fullmatch(value.strip()):
        raise BlindEvaluationError(f"{field} must contain 1-96 printable characters.")
    clean = value.strip()
    if re.search(r"(?i)(api[_ -]?key|access[_ -]?token|refresh[_ -]?token|password|passwd|secret|authorization|bearer)\s*[:=]", clean):
        raise BlindEvaluationError(f"{field} must not contain credential-like material.")
    if clean.casefold().startswith(("sk-", "ghp_", "xoxb-", "nodo_agent_")):
        raise BlindEvaluationError(f"{field} must not resemble a credential.")
    return clean


def _optional_number(value: Any, field: str, minimum: float, maximum: float, *, integer: bool = False) -> int | float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BlindEvaluationError(f"{field} must be a finite number.")
    number = float(value)
    if not math.isfinite(number) or number < minimum or number > maximum:
        raise BlindEvaluationError(f"{field} must be between {minimum} and {maximum}.")
    if integer and (not isinstance(value, int) or value < 0):
        raise BlindEvaluationError(f"{field} must be a non-negative integer.")
    return int(value) if integer else number


def _owner(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 160 or any(ord(ch) < 32 for ch in value):
        raise BlindEvaluationError("owner is invalid.")
    return value.strip()


class BlindEvaluationService:
    MAX_RECORDS = 50000
    PENDING_TTL_DAYS = 30
    MAX_CANDIDATE_BYTES = 100_000

    def __init__(self, database: Path | str, *, max_records: int = 50000) -> None:
        if isinstance(max_records, bool) or not isinstance(max_records, int) or not 100 <= max_records <= self.MAX_RECORDS:
            raise ValueError("max_records must be between 100 and 50000.")
        self.database = Path(database).expanduser()
        secure_private_directory(self.database.parent)
        if self.database.is_symlink():
            raise RuntimeError("Blind evaluation database cannot be a symbolic link.")
        self.max_records = max_records
        with self._connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=10000")
            conn.execute("""CREATE TABLE IF NOT EXISTS blind_eval_trials(
                trial_id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                suite_id TEXT NOT NULL,
                case_id TEXT NOT NULL,
                replicate INTEGER NOT NULL,
                task_class TEXT NOT NULL,
                task_sha256 TEXT NOT NULL,
                source_a TEXT NOT NULL,
                source_b TEXT NOT NULL,
                source_pair_key TEXT NOT NULL,
                candidate_a_sha256 TEXT NOT NULL,
                candidate_b_sha256 TEXT NOT NULL,
                tokens_a INTEGER,
                tokens_b INTEGER,
                elapsed_a_ms REAL,
                elapsed_b_ms REAL,
                cost_a_usd REAL,
                cost_b_usd REAL,
                status TEXT NOT NULL CHECK(status IN ('pending','scored')),
                score_a INTEGER,
                score_b INTEGER,
                winner TEXT CHECK(winner IN ('A','B','tie') OR winner IS NULL),
                confidence INTEGER,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                scored_at TEXT,
                review_quorum INTEGER NOT NULL DEFAULT 3 CHECK(review_quorum BETWEEN 2 AND 7),
                reviewer_ids_json TEXT NOT NULL DEFAULT '[]',
                UNIQUE(owner,suite_id,case_id,replicate,task_sha256,source_pair_key)
            )""")
            columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(blind_eval_trials)")}
            if "review_quorum" not in columns:
                conn.execute("ALTER TABLE blind_eval_trials ADD COLUMN review_quorum INTEGER NOT NULL DEFAULT 3")
            if "reviewer_ids_json" not in columns:
                conn.execute("ALTER TABLE blind_eval_trials ADD COLUMN reviewer_ids_json TEXT NOT NULL DEFAULT '[]'")
            conn.execute("""CREATE TABLE IF NOT EXISTS blind_eval_reviews(
                review_id TEXT PRIMARY KEY,
                trial_id TEXT NOT NULL REFERENCES blind_eval_trials(trial_id) ON DELETE CASCADE,
                reviewer_id TEXT NOT NULL,
                score_a INTEGER NOT NULL CHECK(score_a BETWEEN 1 AND 10),
                score_b INTEGER NOT NULL CHECK(score_b BETWEEN 1 AND 10),
                winner TEXT NOT NULL CHECK(winner IN ('A','B','tie')),
                confidence INTEGER NOT NULL CHECK(confidence BETWEEN 1 AND 5),
                created_at TEXT NOT NULL,
                UNIQUE(trial_id,reviewer_id)
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_blind_eval_reviews_trial ON blind_eval_reviews(trial_id,created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_blind_eval_owner_suite ON blind_eval_trials(owner,suite_id,status,created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_blind_eval_source ON blind_eval_trials(owner,source_a,source_b,status)")
        secure_private_file(self.database)

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    @contextmanager
    def _connection(self):
        """Yield a SQLite connection and close it even when an operation fails."""
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    def create(self, *, owner: Any, suite_id: Any, case_id: Any, replicate: Any,
               task_sha256: Any, task_class: Any, candidate_a: Any, candidate_b: Any,
               source_a: Any, source_b: Any, tokens_a: Any = None, tokens_b: Any = None,
               elapsed_a_ms: Any = None, elapsed_b_ms: Any = None,
               cost_a_usd: Any = None, cost_b_usd: Any = None,
               review_quorum: Any = 3, reviewer_ids: Any = None) -> dict[str, Any]:
        principal = _owner(owner)
        suite = _id(suite_id, "suite_id")
        case = _id(case_id, "case_id")
        if isinstance(replicate, bool) or not isinstance(replicate, int) or not 1 <= replicate <= 100:
            raise BlindEvaluationError("replicate must be an integer from 1 to 100.")
        if not isinstance(task_sha256, str) or not _SHA_RE.fullmatch(task_sha256):
            raise BlindEvaluationError("task_sha256 must be a lowercase SHA-256 digest of the exact shared task input.")
        if task_class not in _TASK_CLASSES:
            raise BlindEvaluationError("task_class is invalid.")
        if isinstance(review_quorum, bool) or not isinstance(review_quorum, int) or not 2 <= review_quorum <= 7:
            raise BlindEvaluationError("review_quorum must be an integer from 2 to 7.")
        if reviewer_ids is None:
            reviewer_ids = []
        if not isinstance(reviewer_ids, list) or (reviewer_ids and not 2 <= len(reviewer_ids) <= 7):
            raise BlindEvaluationError("reviewer_ids must be omitted or contain 2-7 credential IDs.")
        clean_reviewer_ids = []
        for reviewer_id in reviewer_ids:
            if not isinstance(reviewer_id, str) or not re.fullmatch(r"cred_[a-f0-9]{16}", reviewer_id):
                raise BlindEvaluationError("reviewer_ids must contain opaque credential IDs.")
            if reviewer_id == principal or reviewer_id in clean_reviewer_ids:
                raise BlindEvaluationError("reviewer_ids must be unique and cannot include the trial owner.")
            clean_reviewer_ids.append(reviewer_id)
        if clean_reviewer_ids and review_quorum > len(clean_reviewer_ids):
            raise BlindEvaluationError("review_quorum cannot exceed the number of assigned reviewers.")
        if not isinstance(candidate_a, str) or not candidate_a.strip() or len(candidate_a.encode("utf-8")) > self.MAX_CANDIDATE_BYTES:
            raise BlindEvaluationError("candidate_a must contain 1-100000 UTF-8 bytes.")
        if not isinstance(candidate_b, str) or not candidate_b.strip() or len(candidate_b.encode("utf-8")) > self.MAX_CANDIDATE_BYTES:
            raise BlindEvaluationError("candidate_b must contain 1-100000 UTF-8 bytes.")
        source_a_label, source_b_label = _label(source_a, "source_a"), _label(source_b, "source_b")
        if source_a_label.casefold() == source_b_label.casefold():
            raise BlindEvaluationError("source_a and source_b must be distinct labels.")
        tok_a = _optional_number(tokens_a, "tokens_a", 0, 1_000_000_000, integer=True)
        tok_b = _optional_number(tokens_b, "tokens_b", 0, 1_000_000_000, integer=True)
        elapsed_a = _optional_number(elapsed_a_ms, "elapsed_a_ms", 0.001, 86_400_000)
        elapsed_b = _optional_number(elapsed_b_ms, "elapsed_b_ms", 0.001, 86_400_000)
        cost_a = _optional_number(cost_a_usd, "cost_a_usd", 0, 1_000_000)
        cost_b = _optional_number(cost_b_usd, "cost_b_usd", 0, 1_000_000)

        # Randomize candidate-to-label mapping while keeping source identity hidden.
        swapped = bool(secrets.randbelow(2))
        if swapped:
            shown_a, shown_b = candidate_b, candidate_a
            shown_source_a, shown_source_b = source_b_label, source_a_label
            shown_hash_a = hashlib.sha256(candidate_b.encode("utf-8")).hexdigest()
            shown_hash_b = hashlib.sha256(candidate_a.encode("utf-8")).hexdigest()
            shown_tokens_a, shown_tokens_b = tok_b, tok_a
            shown_elapsed_a, shown_elapsed_b = elapsed_b, elapsed_a
            shown_cost_a, shown_cost_b = cost_b, cost_a
        else:
            shown_a, shown_b = candidate_a, candidate_b
            shown_source_a, shown_source_b = source_a_label, source_b_label
            shown_hash_a = hashlib.sha256(candidate_a.encode("utf-8")).hexdigest()
            shown_hash_b = hashlib.sha256(candidate_b.encode("utf-8")).hexdigest()
            shown_tokens_a, shown_tokens_b = tok_a, tok_b
            shown_elapsed_a, shown_elapsed_b = elapsed_a, elapsed_b
            shown_cost_a, shown_cost_b = cost_a, cost_b

        source_pair_key = "\x1f".join(sorted((source_a_label.casefold(), source_b_label.casefold())))
        trial_id = "nblind_" + uuid.uuid4().hex[:24]
        now = _utc_now()
        expiry = now + timedelta(days=self.PENDING_TTL_DAYS)
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM blind_eval_trials WHERE status='pending' AND expires_at<?", (_iso(now),))
                conn.execute("""INSERT INTO blind_eval_trials(
                    trial_id,owner,suite_id,case_id,replicate,task_class,task_sha256,
                    source_a,source_b,source_pair_key,candidate_a_sha256,candidate_b_sha256,
                    tokens_a,tokens_b,elapsed_a_ms,elapsed_b_ms,cost_a_usd,cost_b_usd,
                    status,created_at,expires_at,review_quorum,reviewer_ids_json
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,?)""",
                    (trial_id, principal, suite, case, replicate, task_class, task_sha256,
                     shown_source_a, shown_source_b, source_pair_key, shown_hash_a, shown_hash_b,
                     shown_tokens_a, shown_tokens_b, shown_elapsed_a, shown_elapsed_b,
                     shown_cost_a, shown_cost_b, _iso(now), _iso(expiry), review_quorum,
                     json.dumps(clean_reviewer_ids, separators=(",", ":"))))
                conn.execute("DELETE FROM blind_eval_trials WHERE trial_id IN (SELECT trial_id FROM blind_eval_trials ORDER BY created_at DESC LIMIT -1 OFFSET ?)", (self.max_records,))
                conn.commit()
        except sqlite3.IntegrityError as exc:
            raise BlindEvaluationError("This suite/case/replicate/task/source pair already exists. Increment replicate to add another blind evaluation.") from exc
        return {
            "schema": "nodo.blind-evaluation.trial.v2", "trial_id": trial_id,
            "suite_id": suite, "case_id": case, "replicate": replicate, "review_quorum": review_quorum,
            "task_sha256": task_sha256, "task_class": task_class,
            "presentation": {"A": shown_a, "B": shown_b},
            "candidate_hashes": {"A": shown_hash_a, "B": shown_hash_b},
            "source_identity_hidden": True, "presentation_randomized": True,
            "expires_at": _iso(expiry),
            "privacy": "candidate text is returned for review but never persisted; only SHA-256 and aggregate metadata are stored",
            "blinding_limitations": ["Visible answer content may reveal its source style or identity.", "The evaluator must receive identical task instructions and rubric for both candidates.", "The source labels are operator-supplied and not independently verified."],
        }

    def review(self, *, owner: Any, reviewer: Any, trial_id: Any, candidate_a: Any, candidate_b: Any,
               score_a: Any, score_b: Any, winner: Any, confidence: Any = 3) -> dict[str, Any]:
        """Accept one independent blind rating tied to the exact randomized candidate pair."""
        trial_owner = _owner(owner)
        reviewer_id = _owner(reviewer)
        if reviewer_id == trial_owner:
            raise BlindEvaluationError("The trial owner cannot count as an independent reviewer.")
        if not isinstance(trial_id, str) or not re.fullmatch(r"nblind_[a-f0-9]{24}", trial_id):
            raise BlindEvaluationError("trial_id is invalid.")
        for value, field in ((candidate_a, "candidate_a"), (candidate_b, "candidate_b")):
            if not isinstance(value, str) or not value.strip() or len(value.encode("utf-8")) > self.MAX_CANDIDATE_BYTES:
                raise BlindEvaluationError(f"{field} must contain 1-100000 UTF-8 bytes.")
        if hashlib.sha256(candidate_a.encode("utf-8")).hexdigest() == hashlib.sha256(candidate_b.encode("utf-8")).hexdigest():
            raise BlindEvaluationError("Candidates must be distinct.")
        for value, field in ((score_a, "score_a"), (score_b, "score_b")):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 10:
                raise BlindEvaluationError(f"{field} must be an integer from 1 to 10.")
        if winner not in {"A", "B", "tie"}:
            raise BlindEvaluationError("winner must be A, B or tie.")
        if (winner == "A" and score_a <= score_b) or (winner == "B" and score_b <= score_a) or (winner == "tie" and score_a != score_b):
            raise BlindEvaluationError("winner must agree with the 1-10 scores: A/B requires a strictly higher score; tie requires equal scores.")
        if isinstance(confidence, bool) or not isinstance(confidence, int) or not 1 <= confidence <= 5:
            raise BlindEvaluationError("confidence must be an integer from 1 to 5.")
        hash_a = hashlib.sha256(candidate_a.encode("utf-8")).hexdigest()
        hash_b = hashlib.sha256(candidate_b.encode("utf-8")).hexdigest()
        now = _iso(_utc_now())
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM blind_eval_trials WHERE trial_id=? AND owner=?", (trial_id, trial_owner)).fetchone()
            if row is None:
                conn.rollback()
                raise BlindEvaluationError("Trial does not exist for this owner.")
            if row["status"] != "pending":
                conn.rollback()
                raise BlindEvaluationError("Trial is no longer accepting independent reviews.")
            try:
                assigned_reviewers = set(json.loads(row["reviewer_ids_json"] or "[]"))
            except (TypeError, ValueError):
                assigned_reviewers = set()
            if reviewer_id not in assigned_reviewers:
                conn.rollback()
                raise BlindEvaluationError("Reviewer is not assigned to this trial.")
            if row["expires_at"] < now:
                conn.execute("DELETE FROM blind_eval_trials WHERE trial_id=?", (trial_id,))
                conn.commit()
                raise BlindEvaluationError("Trial expired.")
            if hash_a != row["candidate_a_sha256"] or hash_b != row["candidate_b_sha256"]:
                conn.rollback()
                raise BlindEvaluationError("Candidate text does not match the randomized A/B trial hashes.")
            try:
                conn.execute("INSERT INTO blind_eval_reviews(review_id,trial_id,reviewer_id,score_a,score_b,winner,confidence,created_at) VALUES(?,?,?,?,?,?,?,?)",
                             ("nreview_" + uuid.uuid4().hex[:20], trial_id, reviewer_id, score_a, score_b, winner, confidence, now))
            except sqlite3.IntegrityError as exc:
                conn.rollback()
                raise BlindEvaluationError("This reviewer has already submitted a rating for the trial.") from exc
            reviews = conn.execute("SELECT score_a,score_b,winner,confidence FROM blind_eval_reviews WHERE trial_id=? ORDER BY created_at", (trial_id,)).fetchall()
            count = len(reviews)
            quorum = int(row["review_quorum"])
            consensus = None
            if count >= quorum:
                median_a = int(round(statistics.median(int(item["score_a"]) for item in reviews)))
                median_b = int(round(statistics.median(int(item["score_b"]) for item in reviews)))
                winner_counts = {choice: sum(1 for item in reviews if item["winner"] == choice) for choice in ("A", "B", "tie")}
                # The median ratings are the final adjudication; vote counts are
                # retained as supporting transparency but cannot contradict the
                # published aggregate score.
                if median_a > median_b:
                    consensus_winner = "A"
                elif median_b > median_a:
                    consensus_winner = "B"
                else:
                    consensus_winner = "tie"
                median_confidence = int(round(statistics.median(int(item["confidence"]) for item in reviews)))
                conn.execute("UPDATE blind_eval_trials SET status='scored',score_a=?,score_b=?,winner=?,confidence=?,scored_at=? WHERE trial_id=? AND owner=? AND status='pending'",
                             (median_a, median_b, consensus_winner, median_confidence, now, trial_id, trial_owner))
                consensus = {"score_a_median": median_a, "score_b_median": median_b,
                             "winner": consensus_winner, "winner_votes": winner_counts,
                             "confidence_median": median_confidence}
            conn.commit()
        return {"schema": "nodo.blind-evaluation.review.v1", "trial_id": trial_id,
                "reviews_received": count, "review_quorum": quorum,
                "status": "consensus_scored" if consensus is not None else "awaiting_reviewers",
                "consensus": consensus,
                "privacy": "reviewer IDs and candidate text are not included in this response; only aggregate review counts and results are returned"}

    def review_report(self, *, owner: Any, trial_id: Any) -> dict[str, Any]:
        principal = _owner(owner)
        if not isinstance(trial_id, str) or not re.fullmatch(r"nblind_[a-f0-9]{24}", trial_id):
            raise BlindEvaluationError("trial_id is invalid.")
        with self._connection() as conn:
            row = conn.execute("SELECT trial_id,status,review_quorum,score_a,score_b,winner,confidence,created_at,expires_at,scored_at FROM blind_eval_trials WHERE trial_id=? AND owner=?", (trial_id, principal)).fetchone()
            if row is None:
                raise BlindEvaluationError("Trial does not exist for this owner.")
            count = conn.execute("SELECT COUNT(*) FROM blind_eval_reviews WHERE trial_id=?", (trial_id,)).fetchone()[0]
        return {"schema": "nodo.blind-evaluation.review-report.v1", "trial_id": trial_id,
                "status": row["status"], "reviews_received": int(count), "review_quorum": int(row["review_quorum"]),
                "consensus": ({"score_a": row["score_a"], "score_b": row["score_b"],
                               "winner": row["winner"], "confidence": row["confidence"]}
                              if row["status"] == "scored" and int(count) >= int(row["review_quorum"]) else None),
                "created_at": row["created_at"], "expires_at": row["expires_at"], "scored_at": row["scored_at"],
                "methodology": "independent credential-scoped reviewers; exact candidate hashes; median scores; majority winner with median-score fallback; no candidate text or reviewer identity persisted in report"}

    def score(self, *, owner: Any, trial_id: Any, score_a: Any, score_b: Any,
              winner: Any, confidence: Any = 3) -> dict[str, Any]:
        principal = _owner(owner)
        if not isinstance(trial_id, str) or not re.fullmatch(r"nblind_[a-f0-9]{24}", trial_id):
            raise BlindEvaluationError("trial_id is invalid.")
        for value, field in ((score_a, "score_a"), (score_b, "score_b")):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 10:
                raise BlindEvaluationError(f"{field} must be an integer from 1 to 10.")
        if winner not in {"A", "B", "tie"}:
            raise BlindEvaluationError("winner must be A, B or tie.")
        if (winner == "A" and score_a <= score_b) or (winner == "B" and score_b <= score_a) or (winner == "tie" and score_a != score_b):
            raise BlindEvaluationError("winner must agree with the 1-10 scores: A/B requires a strictly higher score; tie requires equal scores.")
        if isinstance(confidence, bool) or not isinstance(confidence, int) or not 1 <= confidence <= 5:
            raise BlindEvaluationError("confidence must be an integer from 1 to 5.")
        now = _iso(_utc_now())
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM blind_eval_trials WHERE trial_id=? AND owner=?", (trial_id, principal)).fetchone()
            if row is None:
                conn.rollback()
                raise BlindEvaluationError("Trial does not exist for this owner.")
            if row["status"] != "pending":
                conn.rollback()
                raise BlindEvaluationError("Trial has already been scored.")
            try:
                assigned_reviewers = json.loads(row["reviewer_ids_json"] or "[]")
            except (TypeError, ValueError):
                assigned_reviewers = []
            if assigned_reviewers:
                conn.rollback()
                raise BlindEvaluationError("Owner scoring is disabled for quorum trials; wait for assigned independent reviewers.")
            if row["expires_at"] < now:
                conn.execute("DELETE FROM blind_eval_trials WHERE trial_id=?", (trial_id,))
                conn.commit()
                raise BlindEvaluationError("Trial expired.")
            conn.execute("UPDATE blind_eval_trials SET status='scored',score_a=?,score_b=?,winner=?,confidence=?,scored_at=? WHERE trial_id=? AND owner=? AND status='pending'",
                         (score_a, score_b, winner, confidence, now, trial_id, principal))
            conn.commit()
        return {"schema": "nodo.blind-evaluation.score.v1", "trial_id": trial_id,
                "scored": True, "revealed_sources": {"A": row["source_a"], "B": row["source_b"]},
                "winner_source": row["source_a"] if winner == "A" else row["source_b"] if winner == "B" else "tie",
                "scores": {"A": score_a, "B": score_b}, "confidence": confidence,
                "stored_content": "scores and metadata only; candidate text was never stored"}

    @staticmethod
    def _wilson_interval(successes: int, total: int, *, z: float = 1.959963984540054) -> dict[str, Any]:
        """Two-sided Wilson score interval for a binomial proportion."""
        if total <= 0 or not 0 <= successes <= total:
            return {"available": False, "reason": "no_decisive_trials", "confidence_level": 0.95}
        proportion = successes / total
        z2 = z * z
        denominator = 1.0 + z2 / total
        center = (proportion + z2 / (2.0 * total)) / denominator
        margin = z * math.sqrt((proportion * (1.0 - proportion) / total) + (z2 / (4.0 * total * total))) / denominator
        return {
            "available": True,
            "lower": round(max(0.0, center - margin) * 100.0, 2),
            "upper": round(min(1.0, center + margin) * 100.0, 2),
            "confidence_level": 0.95,
            "method": "wilson_score_interval",
            "observed_decisive_units": total,
        }

    @staticmethod
    def _bootstrap_mean_interval(values: list[float], *, seed_material: str,
                                 minimum_samples: int = 5) -> dict[str, Any]:
        """Deterministic bounded percentile-bootstrap interval for a mean."""
        total = len(values)
        if total < minimum_samples:
            return {
                "available": False, "reason": "insufficient_samples",
                "observed_samples": total, "required_samples": minimum_samples,
                "confidence_level": 0.95, "method": "percentile_bootstrap_mean",
            }
        seed = int.from_bytes(hashlib.sha256(seed_material.encode("utf-8")).digest()[:8], "big")
        rng = random.Random(seed)
        sample_count = min(total, 500)
        sample = rng.sample(values, sample_count) if total > sample_count else list(values)
        n = len(sample)
        estimates = [sum(sample[rng.randrange(n)] for _ in range(n)) / n for _ in range(1000)]
        estimates.sort()
        return {
            "available": True,
            "lower": round(estimates[24], 4),
            "upper": round(estimates[974], 4),
            "confidence_level": 0.95,
            "method": "deterministic_percentile_bootstrap_mean",
            "observed_samples": total,
            "bootstrap_sample_count": sample_count,
            "resamples": 1000,
            "sample_cap_applied": total > sample_count,
        }

    @staticmethod
    def _median_savings_percent(left_values: list[float], right_values: list[float]) -> dict[str, Any]:
        """Positive means the left source used less of a resource than the right."""
        deltas = [((right - left) / right) * 100.0 for left, right in zip(left_values, right_values)
                  if right > 0 and math.isfinite(left) and math.isfinite(right)]
        return {
            "median_left_savings_pct": round(statistics.median(deltas), 2) if deltas else None,
            "paired_samples": len(deltas),
            "interpretation": "positive_means_left_used_less; negative_means_left_used_more",
        }

    def report(self, *, owner: Any, suite_id: Any = None, task_class: Any = None, min_samples: Any = 3) -> dict[str, Any]:
        principal = _owner(owner)
        suite = _id(suite_id, "suite_id") if suite_id is not None else None
        if task_class is not None and task_class not in _TASK_CLASSES:
            raise BlindEvaluationError("task_class is invalid.")
        if isinstance(min_samples, bool) or not isinstance(min_samples, int) or not 1 <= min_samples <= 100:
            raise BlindEvaluationError("min_samples must be an integer from 1 to 100.")
        clauses = ["owner=?", "status='scored'"]
        params: list[Any] = [principal]
        if suite is not None:
            clauses.append("suite_id=?")
            params.append(suite)
        if task_class is not None:
            clauses.append("task_class=?")
            params.append(task_class)
        with self._connection() as conn:
            rows = conn.execute("SELECT * FROM blind_eval_trials WHERE " + " AND ".join(clauses) + " ORDER BY scored_at", params).fetchall()

        sources: dict[str, dict[str, Any]] = defaultdict(lambda: {
            "scores": [], "task_clusters": defaultdict(lambda: {"scores": [], "wins": 0, "losses": 0, "ties": 0}),
            "wins": 0, "losses": 0, "ties": 0,
            "tokens": [], "elapsed_ms": [], "cost_usd": [], "confidence": [],
        })
        pairs: dict[tuple[str, str], dict[str, Any]] = defaultdict(lambda: {
            "trials": 0, "score_diffs": [], "wins": defaultdict(int), "ties": 0,
            "left_elapsed": [], "right_elapsed": [], "left_tokens": [], "right_tokens": [],
            "left_cost": [], "right_cost": [], "task_clusters": defaultdict(lambda: {
                "score_diffs": [], "wins": defaultdict(int), "ties": 0,
            }),
        })
        for row in rows:
            a, b = row["source_a"], row["source_b"]
            sa, sb = int(row["score_a"]), int(row["score_b"])
            stats_a, stats_b = sources[a], sources[b]
            task_case_key = (str(row["case_id"]), str(row["task_sha256"]))
            stats_a["scores"].append(sa); stats_b["scores"].append(sb)
            source_cluster_a = stats_a["task_clusters"][task_case_key]
            source_cluster_b = stats_b["task_clusters"][task_case_key]
            source_cluster_a["scores"].append(sa); source_cluster_b["scores"].append(sb)
            stats_a["confidence"].append(int(row["confidence"])); stats_b["confidence"].append(int(row["confidence"]))
            for target, token, elapsed, cost in (
                (stats_a, row["tokens_a"], row["elapsed_a_ms"], row["cost_a_usd"]),
                (stats_b, row["tokens_b"], row["elapsed_b_ms"], row["cost_b_usd"]),
            ):
                if token is not None: target["tokens"].append(int(token))
                if elapsed is not None: target["elapsed_ms"].append(float(elapsed))
                if cost is not None: target["cost_usd"].append(float(cost))
            if row["winner"] == "A":
                stats_a["wins"] += 1; stats_b["losses"] += 1
                source_cluster_a["wins"] += 1; source_cluster_b["losses"] += 1
            elif row["winner"] == "B":
                stats_b["wins"] += 1; stats_a["losses"] += 1
                source_cluster_b["wins"] += 1; source_cluster_a["losses"] += 1
            else:
                stats_a["ties"] += 1; stats_b["ties"] += 1
                source_cluster_a["ties"] += 1; source_cluster_b["ties"] += 1

            key = tuple(sorted((a, b), key=str.casefold))
            pair = pairs[key]
            pair["trials"] += 1
            task_case_key = (str(row["case_id"]), str(row["task_sha256"]))
            task_cluster = pair["task_clusters"][task_case_key]
            if key[0] == a:
                pair["score_diffs"].append(sa - sb)
                left_elapsed, right_elapsed = row["elapsed_a_ms"], row["elapsed_b_ms"]
                left_tokens, right_tokens = row["tokens_a"], row["tokens_b"]
                left_cost, right_cost = row["cost_a_usd"], row["cost_b_usd"]
            else:
                pair["score_diffs"].append(sb - sa)
                left_elapsed, right_elapsed = row["elapsed_b_ms"], row["elapsed_a_ms"]
                left_tokens, right_tokens = row["tokens_b"], row["tokens_a"]
                left_cost, right_cost = row["cost_b_usd"], row["cost_a_usd"]
            task_cluster["score_diffs"].append(pair["score_diffs"][-1])
            winner_source = a if row["winner"] == "A" else b if row["winner"] == "B" else "tie"
            if winner_source == "tie":
                pair["ties"] += 1
                task_cluster["ties"] += 1
            else:
                pair["wins"][winner_source] += 1
                task_cluster["wins"][winner_source] += 1
            for left_value, right_value, left_key, right_key in (
                (left_elapsed, right_elapsed, "left_elapsed", "right_elapsed"),
                (left_tokens, right_tokens, "left_tokens", "right_tokens"),
                (left_cost, right_cost, "left_cost", "right_cost"),
            ):
                if left_value is not None and right_value is not None:
                    pair[left_key].append(float(left_value))
                    pair[right_key].append(float(right_value))

        source_report = []
        confidence_minimum = max(10, min_samples)
        for source, values in sources.items():
            n = len(values["scores"])
            task_clusters = list(values["task_clusters"].values())
            task_case_means = [statistics.fmean(item["scores"]) for item in task_clusters if item["scores"]]
            task_case_count = len(task_case_means)
            task_case_wins = sum(1 for item in task_clusters if item["wins"] > item["losses"])
            task_case_losses = sum(1 for item in task_clusters if item["losses"] > item["wins"])
            task_case_ties = task_case_count - task_case_wins - task_case_losses
            decisive_task_cases = task_case_wins + task_case_losses
            win_ci = self._wilson_interval(task_case_wins, decisive_task_cases)
            average_ci = self._bootstrap_mean_interval(
                [float(item) for item in task_case_means],
                seed_material=f"blind-source-clustered|{principal}|{suite or '*'}|{task_class or '*'}|{source}",
            )
            source_report.append({
                "source": source, "samples": n, "independent_task_cases": task_case_count,
                "average_score_1_to_10": round(statistics.fmean(task_case_means), 3) if task_case_means else None,
                "average_score_ci95": average_ci,
                "win_rate_excluding_ties": round(task_case_wins / decisive_task_cases, 4) if decisive_task_cases else None,
                "win_rate_ci95": win_ci,
                "wins": values["wins"], "losses": values["losses"], "ties": values["ties"],
                "task_case_wins": task_case_wins, "task_case_losses": task_case_losses, "task_case_ties": task_case_ties,
                "average_tokens": round(statistics.fmean(values["tokens"]), 2) if values["tokens"] else None,
                "token_samples": len(values["tokens"]),
                "median_elapsed_ms": round(statistics.median(values["elapsed_ms"]), 2) if values["elapsed_ms"] else None,
                "latency_samples": len(values["elapsed_ms"]),
                "average_cost_usd": round(statistics.fmean(values["cost_usd"]), 6) if values["cost_usd"] else None,
                "cost_samples": len(values["cost_usd"]),
                "average_evaluator_confidence": round(statistics.fmean(values["confidence"]), 2),
                "sample_status": "meets_min_samples" if task_case_count >= min_samples else "insufficient_sample",
                "confidence_status": "minimum_for_comparative_signal_met" if task_case_count >= confidence_minimum else "insufficient_for_strong_claim",
            })
        source_report.sort(key=lambda item: (-item["average_score_1_to_10"], -item["independent_task_cases"], item["source"].casefold()))

        pair_report = []
        for (left, right), values in pairs.items():
            n = values["trials"]
            wins_left = int(values["wins"].get(left, 0))
            wins_right = int(values["wins"].get(right, 0))
            decisive = wins_left + wins_right
            # Repeated measurements of one exact case/task are correlated. Treat
            # each (case_id, task_sha256) cluster as one independent evidence unit
            # for confidence intervals and comparative verdicts.
            task_clusters = list(values["task_clusters"].values())
            task_case_count = len(task_clusters)
            task_case_diffs = [statistics.fmean(cluster["score_diffs"]) for cluster in task_clusters if cluster["score_diffs"]]
            task_case_wins_left = 0
            task_case_wins_right = 0
            task_case_ties = 0
            for cluster in task_clusters:
                case_left = int(cluster["wins"].get(left, 0))
                case_right = int(cluster["wins"].get(right, 0))
                if case_left > case_right:
                    task_case_wins_left += 1
                elif case_right > case_left:
                    task_case_wins_right += 1
                else:
                    task_case_ties += 1
            decisive_task_cases = task_case_wins_left + task_case_wins_right
            win_ci = self._wilson_interval(task_case_wins_left, decisive_task_cases)
            score_ci = self._bootstrap_mean_interval(
                [float(item) for item in task_case_diffs],
                seed_material=f"blind-pair-clustered|{principal}|{suite or '*'}|{task_class or '*'}|{left}|{right}",
            )
            enough = decisive_task_cases >= confidence_minimum and task_case_count >= confidence_minimum
            score_favors_left = bool(score_ci.get("available") and float(score_ci["lower"]) > 0)
            score_favors_right = bool(score_ci.get("available") and float(score_ci["upper"]) < 0)
            wins_favor_left = bool(win_ci.get("available") and float(win_ci["lower"]) > 50)
            wins_favor_right = bool(win_ci.get("available") and float(win_ci["upper"]) < 50)
            if not enough:
                decision = "insufficient_evidence"
            elif score_favors_left and wins_favor_left:
                decision = "evidence_favors_left"
            elif score_favors_right and wins_favor_right:
                decision = "evidence_favors_right"
            elif score_favors_left or score_favors_right or wins_favor_left or wins_favor_right:
                decision = "mixed_signal_no_clear_winner"
            else:
                decision = "no_clear_winner"
            efficiency = {
                "latency": self._median_savings_percent(values["left_elapsed"], values["right_elapsed"]),
                "tokens": self._median_savings_percent(values["left_tokens"], values["right_tokens"]),
                "cost": self._median_savings_percent(values["left_cost"], values["right_cost"]),
            }
            pair_report.append({
                "source_a": left, "source_b": right, "trials": n,
                "decisive_trials": decisive, "wins_by_source": {left: wins_left, right: wins_right},
                "ties": values["ties"],
                "independent_task_cases": task_case_count,
                "decisive_task_cases": decisive_task_cases,
                "task_case_wins_by_source": {left: task_case_wins_left, right: task_case_wins_right},
                "task_case_ties": task_case_ties,
                "win_rate_a_excluding_ties": round(task_case_wins_left / decisive_task_cases, 4) if decisive_task_cases else None,
                "win_rate_a_ci95": win_ci,
                "average_score_difference_a_minus_b": round(statistics.fmean(task_case_diffs), 3) if task_case_diffs else None,
                "average_trial_score_difference_a_minus_b": round(statistics.fmean(values["score_diffs"]), 3) if values["score_diffs"] else None,
                "score_difference_ci95": score_ci,
                "paired_efficiency": efficiency,
                "decision": decision,
                "minimum_for_strong_claim": confidence_minimum,
                "sample_status": "meets_min_samples" if task_case_count >= min_samples else "insufficient_sample",
            })
        pair_report.sort(key=lambda item: (-item["trials"], item["source_a"].casefold(), item["source_b"].casefold()))
        return {
            "schema": "nodo.blind-evaluation.report.v2", "suite_id": suite, "task_class": task_class,
            "scored_trials": len(rows), "sources": source_report, "head_to_head": pair_report,
            "methodology": {
                "blind_labeling": "randomized A/B per trial",
                "scoring": "human rating 1-10 plus winner consistent with the rating and confidence; quorum consensus is determined by median ratings",
                "minimum_samples": min_samples,
                "minimum_samples_unit": "distinct case_id plus exact task_sha256 clusters",
                "minimum_for_strong_comparative_claim": confidence_minimum,
                "score_uncertainty": "deterministic percentile bootstrap mean interval at 95% confidence; at least five independent task cases",
                "win_rate_uncertainty": "two-sided Wilson score interval at 95% confidence, excluding ties",
                "paired_efficiency": "same-trial measurements only; positive savings percentage means source_a used less than source_b; descriptive, not a significance test",
                "confidence_units": "independent case clusters keyed by case_id plus exact task_sha256; source averages and pairwise score intervals use cluster means; repeated replicates within a cluster count once for independent sample thresholds",
                "pairwise_confidence_units": "each case cluster has one outcome by majority of decisive trial wins; a split cluster is treated as tied",
                "task_matching": "suite/case/replicate and exact shared task SHA-256 supplied by caller",
                "output_storage": "candidate texts are not persisted; SHA-256 digests and metadata only",
            },
            "limitations": [
                "Human ratings may be subjective and rater bias remains possible.",
                "Blind A/B presentation reduces but does not eliminate source-identification bias.",
                "Source names and measurements are supplied by the caller and are not independently verified.",
                "Small samples, task selection and inconsistent rubrics can produce misleading rankings.",
                "Strong comparative signals require at least ten distinct case/task-hash clusters with decisive outcomes; repeated replicates of one case do not count as independent tasks.",
                "This report does not establish universal model rankings or premium-model equivalence.",
            ],
        }



__all__ = ["BlindEvaluationError", "BlindEvaluationService"]
