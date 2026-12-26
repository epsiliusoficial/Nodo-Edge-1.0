from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from nodo_edge.blind_evaluation import BlindEvaluationService
from release_files import app_script


class NodoArenaV211Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.service = BlindEvaluationService(Path(self.temp.name) / "arena.db")

    @staticmethod
    def _task_hash(case: str) -> str:
        return hashlib.sha256(f"identical benchmark instruction for {case}".encode()).hexdigest()

    def _trial(self, replicate: int, *, strong: bool = True, tie: bool = False, case_id: str | None = None, nodo_rating: int = 9, baseline_rating: int = 5):
        case = case_id or f"coding-{replicate:02d}"
        candidate_a = f"NODO implementation for replicate {replicate}: complete result and tests."
        candidate_b = f"Baseline implementation for replicate {replicate}: alternative result."
        trial = self.service.create(
            owner="arena-owner", suite_id="nodo-arena-v1", case_id=case, replicate=replicate,
            task_sha256=self._task_hash(case), task_class="coding",
            candidate_a=candidate_a, candidate_b=candidate_b,
            source_a="NODO Local", source_b="Baseline Model",
            tokens_a=100, tokens_b=210, elapsed_a_ms=900, elapsed_b_ms=1800,
            cost_a_usd=0.001, cost_b_usd=0.004,
        )
        # The returned presentation is randomized. Rate whichever blind slot
        # corresponds to the NODO candidate without exposing source labels.
        nodo_slot = "A" if trial["presentation"]["A"] == candidate_a else "B"
        if tie:
            winner, score_a, score_b = "tie", 7, 7
        elif nodo_rating == baseline_rating:
            winner, score_a, score_b = "tie", nodo_rating, baseline_rating
        elif strong:
            nodo_wins = nodo_rating > baseline_rating
            winner = nodo_slot if nodo_wins else ("B" if nodo_slot == "A" else "A")
            score_a, score_b = (nodo_rating, baseline_rating) if nodo_slot == "A" else (baseline_rating, nodo_rating)
        else:
            winner = "tie"
            score_a, score_b = 7, 7
        result = self.service.score(
            owner="arena-owner", trial_id=trial["trial_id"],
            score_a=score_a, score_b=score_b, winner=winner, confidence=5,
        )
        return trial, result

    def test_wilson_interval_is_bounded_and_reports_sample_size(self):
        interval = self.service._wilson_interval(12, 12)
        self.assertTrue(interval["available"])
        self.assertGreater(interval["lower"], 50)
        self.assertLessEqual(interval["upper"], 100)
        self.assertEqual(12, interval["observed_decisive_units"])

    def test_bootstrap_abstains_below_five_samples(self):
        interval = self.service._bootstrap_mean_interval([1, 2, 3, 4], seed_material="tiny")
        self.assertFalse(interval["available"])
        self.assertEqual("insufficient_samples", interval["reason"])

    def test_arena_reports_strong_task_specific_signal_only_after_ten_trials(self):
        for replicate in range(1, 13):
            self._trial(replicate)
        report = self.service.report(owner="arena-owner", suite_id="nodo-arena-v1", task_class="coding", min_samples=3)
        self.assertEqual("nodo.blind-evaluation.report.v2", report["schema"])
        self.assertEqual(12, report["scored_trials"])
        self.assertEqual(1, len(report["head_to_head"]))
        pair = report["head_to_head"][0]
        self.assertEqual(12, pair["trials"])
        self.assertEqual(12, pair["decisive_trials"])
        expected_decision = "evidence_favors_left" if pair["source_a"] == "NODO Local" else "evidence_favors_right"
        self.assertEqual(expected_decision, pair["decision"])
        self.assertTrue(pair["score_difference_ci95"]["available"])
        self.assertTrue(pair["win_rate_a_ci95"]["available"])
        self.assertIn("latency", pair["paired_efficiency"])
        self.assertIn("tokens", pair["paired_efficiency"])
        self.assertIn("cost", pair["paired_efficiency"])

    def test_source_average_weights_independent_cases_not_repeated_replicates(self):
        for replicate in range(1, 5):
            self._trial(replicate, case_id="frequent-case", nodo_rating=9, baseline_rating=5)
        self._trial(5, case_id="rare-case", nodo_rating=1, baseline_rating=9)
        report = self.service.report(owner="arena-owner", suite_id="nodo-arena-v1")
        nodo = next(item for item in report["sources"] if item["source"] == "NODO Local")
        self.assertEqual(5.0, nodo["average_score_1_to_10"])
        self.assertEqual(2, nodo["independent_task_cases"])

    def test_arena_abstains_with_fewer_than_ten_decisive_trials(self):
        for replicate in range(1, 5):
            self._trial(replicate)
        report = self.service.report(owner="arena-owner", suite_id="nodo-arena-v1", task_class="coding")
        self.assertEqual("insufficient_evidence", report["head_to_head"][0]["decision"])

    def test_repeated_replicates_of_one_task_do_not_count_as_independent_cases(self):
        for replicate in range(1, 13):
            self._trial(replicate, case_id="same-coding-case")
        report = self.service.report(owner="arena-owner", suite_id="nodo-arena-v1")
        pair = report["head_to_head"][0]
        self.assertEqual(12, pair["trials"])
        self.assertEqual(1, pair["independent_task_cases"])
        self.assertEqual("insufficient_evidence", pair["decision"])

    def test_arena_does_not_call_all_ties_a_winner(self):
        for replicate in range(1, 13):
            self._trial(replicate, strong=False, tie=True)
        report = self.service.report(owner="arena-owner", suite_id="nodo-arena-v1")
        pair = report["head_to_head"][0]
        self.assertEqual(12, pair["ties"])
        self.assertEqual(0, pair["decisive_trials"])
        self.assertEqual("insufficient_evidence", pair["decision"])
        self.assertFalse(pair["win_rate_a_ci95"]["available"])

    def test_winner_must_agree_with_ratings(self):
        trial = self.service.create(
            owner="arena-owner", suite_id="nodo-arena-v1", case_id="consistency", replicate=1,
            task_sha256=self._task_hash("consistency"), task_class="coding",
            candidate_a="answer a", candidate_b="answer b", source_a="A source", source_b="B source",
        )
        with self.assertRaisesRegex(ValueError, "winner must agree"):
            self.service.score(owner="arena-owner", trial_id=trial["trial_id"], score_a=9, score_b=4, winner="B")
        scored = self.service.score(owner="arena-owner", trial_id=trial["trial_id"], score_a=9, score_b=4, winner="A")
        self.assertTrue(scored["scored"])

    def test_report_is_owner_scoped(self):
        self._trial(1)
        self.assertEqual(0, self.service.report(owner="another-owner")["scored_trials"])


if __name__ == "__main__":
    unittest.main()
