from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from nodo_edge.blind_evaluation import BlindEvaluationError, BlindEvaluationService
from nodo_edge.security import ADMIN_SCOPES, Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService


class BlindEvaluationV059Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "blind.db"
        self.service = BlindEvaluationService(self.db)
        self.task_hash = hashlib.sha256(b"same exact benchmark task").hexdigest()

    def create(self, *, owner="owner-a", replicate=1, source_a="small+NODO", source_b="premium"):
        return self.service.create(
            owner=owner, suite_id="premium-gap", case_id="coding-01", replicate=replicate,
            task_sha256=self.task_hash, task_class="coding",
            candidate_a="Candidate one solves the requirement and includes tests.",
            candidate_b="Candidate two solves the requirement with a different design.",
            source_a=source_a, source_b=source_b,
            tokens_a=1200, tokens_b=2400, elapsed_a_ms=1800, elapsed_b_ms=2400,
            cost_a_usd=0.0, cost_b_usd=0.04,
        )

    def test_create_randomizes_blind_labels_and_only_persists_hashes(self):
        result = self.create()
        self.assertTrue(result["source_identity_hidden"])
        self.assertEqual({"A", "B"}, set(result["presentation"]))
        self.assertEqual(64, len(result["candidate_hashes"]["A"]))
        self.assertEqual(hashlib.sha256(result["presentation"]["A"].encode()).hexdigest(), result["candidate_hashes"]["A"])
        with sqlite3.connect(self.db) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(blind_eval_trials)")}
            row = conn.execute("SELECT candidate_a_sha256,candidate_b_sha256 FROM blind_eval_trials").fetchone()
        self.assertNotIn("candidate_a", columns)
        self.assertNotIn("candidate_b", columns)
        self.assertNotIn("completion", columns)
        self.assertEqual(64, len(row[0]))
        self.assertEqual(64, len(row[1]))

    def test_score_reveals_sources_only_after_scoring_and_report_aggregates(self):
        first = self.create(replicate=1)
        scored = self.service.score(owner="owner-a", trial_id=first["trial_id"], score_a=9, score_b=6, winner="A", confidence=4)
        self.assertTrue(scored["scored"])
        self.assertEqual(scored["revealed_sources"]["A"], scored["winner_source"])
        second = self.create(replicate=2)
        self.service.score(owner="owner-a", trial_id=second["trial_id"], score_a=8, score_b=6, winner="A", confidence=5)
        report = self.service.report(owner="owner-a", suite_id="premium-gap", min_samples=2)
        self.assertEqual(2, report["scored_trials"])
        small = next(item for item in report["sources"] if item["source"] == "small+NODO")
        self.assertEqual(2, small["samples"])
        self.assertEqual(1, small["independent_task_cases"])
        self.assertEqual("insufficient_sample", small["sample_status"])
        self.assertIn("does not establish universal model rankings", " ".join(report["limitations"]))

    def test_owner_isolation_and_duplicate_scoring(self):
        trial = self.create()
        with self.assertRaises(BlindEvaluationError):
            self.service.score(owner="owner-b", trial_id=trial["trial_id"], score_a=5, score_b=5, winner="tie")
        self.service.score(owner="owner-a", trial_id=trial["trial_id"], score_a=5, score_b=5, winner="tie")
        with self.assertRaises(BlindEvaluationError):
            self.service.score(owner="owner-a", trial_id=trial["trial_id"], score_a=5, score_b=5, winner="tie")
        self.assertEqual(0, self.service.report(owner="owner-b")["scored_trials"])

    def test_duplicate_replicate_is_rejected_even_when_source_order_is_reversed(self):
        self.create()
        with self.assertRaises(BlindEvaluationError):
            self.create(source_a="premium", source_b="small+NODO")

    def test_validation_rejects_invalid_hash_labels_and_nonfinite_cost(self):
        with self.assertRaises(BlindEvaluationError):
            self.service.create(owner="x", suite_id="s", case_id="c", replicate=1, task_sha256="bad", task_class="coding", candidate_a="a", candidate_b="b", source_a="one", source_b="two")
        with self.assertRaises(BlindEvaluationError):
            self.service.create(owner="x", suite_id="s", case_id="c", replicate=1, task_sha256=self.task_hash, task_class="coding", candidate_a="a", candidate_b="b", source_a="same", source_b="SAME")
        with self.assertRaises(BlindEvaluationError):
            self.service.create(owner="x", suite_id="s", case_id="c", replicate=1, task_sha256=self.task_hash, task_class="coding", candidate_a="a", candidate_b="b", source_a="one", source_b="two", cost_a_usd=float("nan"))

if __name__ == "__main__":
    unittest.main()
