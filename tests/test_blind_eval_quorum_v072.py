from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from nodo_edge.blind_evaluation import BlindEvaluationError, BlindEvaluationService


class BlindEvaluationQuorumTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "blind.db"
        self.service = BlindEvaluationService(self.path)
        self.owner = "cred_aaaaaaaaaaaaaaaa"
        self.a = "Candidate A: includes tests, error handling and clear documentation."
        self.b = "Candidate B: shorter answer with missing validation."
        self.trial = self.service.create(
            owner=self.owner, suite_id="core-suite", case_id="case-1", replicate=1,
            task_sha256=hashlib.sha256(b"same task, same constraints").hexdigest(),
            task_class="coding", candidate_a=self.a, candidate_b=self.b,
            source_a="model-alpha", source_b="nodo-pipeline", review_quorum=3,
            reviewer_ids=["cred_bbbbbbbbbbbbbbbb", "cred_cccccccccccccccc", "cred_dddddddddddddddd"],
        )
        self.presentation = self.trial["presentation"]

    def test_three_independent_reviews_generate_median_consensus(self):
        trial_id = self.trial["trial_id"]
        reviews = [
            ("cred_bbbbbbbbbbbbbbbb", 9, 6, "A", 4),
            ("cred_cccccccccccccccc", 8, 6, "A", 5),
            ("cred_dddddddddddddddd", 7, 8, "B", 3),
        ]
        for index, (reviewer, score_a, score_b, winner, confidence) in enumerate(reviews):
            result = self.service.review(
                owner=self.owner, reviewer=reviewer, trial_id=trial_id,
                candidate_a=self.presentation["A"], candidate_b=self.presentation["B"],
                score_a=score_a, score_b=score_b, winner=winner, confidence=confidence,
            )
            if index < 2:
                self.assertEqual("awaiting_reviewers", result["status"])
                self.assertIsNone(result["consensus"])
        self.assertEqual("consensus_scored", result["status"])
        self.assertEqual(3, result["reviews_received"])
        self.assertEqual(3, result["review_quorum"])
        report = self.service.review_report(owner=self.owner, trial_id=trial_id)
        self.assertEqual("scored", report["status"])
        self.assertEqual(3, report["reviews_received"])
        self.assertEqual(8, report["consensus"]["score_a"])
        self.assertEqual(6, report["consensus"]["score_b"])

    def test_owner_cannot_count_as_independent_reviewer_and_hashes_are_enforced(self):
        with self.assertRaises(BlindEvaluationError):
            self.service.review(owner=self.owner, reviewer="cred_eeeeeeeeeeeeeeee", trial_id=self.trial["trial_id"],
                                candidate_a=self.presentation["A"], candidate_b=self.presentation["B"],
                                score_a=8, score_b=7, winner="A")
        with self.assertRaises(BlindEvaluationError):
            self.service.review(owner=self.owner, reviewer=self.owner, trial_id=self.trial["trial_id"],
                                candidate_a=self.presentation["A"], candidate_b=self.presentation["B"],
                                score_a=8, score_b=7, winner="A")
        with self.assertRaises(BlindEvaluationError):
            self.service.review(owner=self.owner, reviewer="cred_bbbbbbbbbbbbbbbb", trial_id=self.trial["trial_id"],
                                candidate_a="tampered text", candidate_b=self.presentation["B"],
                                score_a=8, score_b=7, winner="A")

    def test_owner_cannot_bypass_an_assigned_quorum_with_legacy_score(self):
        with self.assertRaises(BlindEvaluationError):
            self.service.score(owner=self.owner, trial_id=self.trial["trial_id"],
                               score_a=10, score_b=1, winner="A")
        self.service.review(owner=self.owner, reviewer="cred_bbbbbbbbbbbbbbbb",
                            trial_id=self.trial["trial_id"], candidate_a=self.presentation["A"],
                            candidate_b=self.presentation["B"], score_a=8, score_b=6, winner="A")
        with self.assertRaises(BlindEvaluationError):
            self.service.score(owner=self.owner, trial_id=self.trial["trial_id"],
                               score_a=10, score_b=1, winner="A")

    def test_one_credential_can_review_only_once(self):
        args = dict(owner=self.owner, reviewer="cred_bbbbbbbbbbbbbbbb", trial_id=self.trial["trial_id"],
                    candidate_a=self.presentation["A"], candidate_b=self.presentation["B"],
                    score_a=8, score_b=7, winner="A")
        self.service.review(**args)
        with self.assertRaises(BlindEvaluationError):
            self.service.review(**args)

    def test_candidate_text_is_not_persisted_and_reviewer_identity_is_not_exposed(self):
        for reviewer in ("cred_bbbbbbbbbbbbbbbb", "cred_cccccccccccccccc", "cred_dddddddddddddddd"):
            self.service.review(owner=self.owner, reviewer=reviewer, trial_id=self.trial["trial_id"],
                                candidate_a=self.presentation["A"], candidate_b=self.presentation["B"],
                                score_a=8, score_b=6, winner="A")
        with sqlite3.connect(self.path) as conn:
            trial_text = str(conn.execute("SELECT * FROM blind_eval_trials").fetchall())
            columns = [row[1] for row in conn.execute("PRAGMA table_info(blind_eval_reviews)")]
        public_report = str(self.service.review_report(owner=self.owner, trial_id=self.trial["trial_id"]))
        self.assertNotIn("Candidate A:", trial_text)
        self.assertNotIn("Candidate B:", trial_text)
        self.assertNotIn("cred_bbbbbbbbbbbbbbbb", public_report)
        self.assertNotIn("reviewer_id", public_report)
        self.assertIn("reviewer_id", columns)
        self.assertNotIn("candidate_a", columns)
        self.assertNotIn("candidate_b", columns)

    def test_legacy_database_is_migrated_additively(self):
        legacy_path = Path(self.temp.name) / "legacy-blind.db"
        with sqlite3.connect(legacy_path) as conn:
            conn.execute("""CREATE TABLE blind_eval_trials(
                trial_id TEXT PRIMARY KEY, owner TEXT NOT NULL, suite_id TEXT NOT NULL,
                case_id TEXT NOT NULL, replicate INTEGER NOT NULL, task_class TEXT NOT NULL,
                task_sha256 TEXT NOT NULL, source_a TEXT NOT NULL, source_b TEXT NOT NULL,
                source_pair_key TEXT NOT NULL, candidate_a_sha256 TEXT NOT NULL,
                candidate_b_sha256 TEXT NOT NULL, tokens_a INTEGER, tokens_b INTEGER,
                elapsed_a_ms REAL, elapsed_b_ms REAL, cost_a_usd REAL, cost_b_usd REAL,
                status TEXT NOT NULL, score_a INTEGER, score_b INTEGER, winner TEXT,
                confidence INTEGER, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, scored_at TEXT,
                UNIQUE(owner,suite_id,case_id,replicate,task_sha256,source_pair_key)
            )""")
        migrated = BlindEvaluationService(legacy_path)
        with sqlite3.connect(legacy_path) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(blind_eval_trials)")}
            review_table = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='blind_eval_reviews'").fetchone()
        self.assertIn("review_quorum", columns)
        self.assertIn("reviewer_ids_json", columns)
        self.assertIsNotNone(review_table)
        self.assertEqual(0, migrated.report(owner="legacy-owner")["scored_trials"])

    def test_quorum_bounds_and_legacy_single_score(self):
        with self.assertRaises(BlindEvaluationError):
            self.service.create(owner=self.owner, suite_id="s", case_id="c", replicate=1,
                                task_sha256=hashlib.sha256(b"task").hexdigest(), task_class="coding",
                                candidate_a="x", candidate_b="y", source_a="a", source_b="b", review_quorum=1)
        legacy = self.service.create(
            owner=self.owner, suite_id="legacy-suite", case_id="case-legacy", replicate=1,
            task_sha256=hashlib.sha256(b"legacy task").hexdigest(), task_class="coding",
            candidate_a="legacy answer A", candidate_b="legacy answer B", source_a="legacy-a", source_b="legacy-b",
        )
        result = self.service.score(owner=self.owner, trial_id=legacy["trial_id"],
                                    score_a=8, score_b=7, winner="A")
        self.assertTrue(result["scored"])


if __name__ == "__main__":
    unittest.main()
