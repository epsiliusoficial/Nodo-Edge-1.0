from __future__ import annotations

import unittest

from nodo_edge.intelligence_core import IntelligenceCoreError, NODOIntelligenceCore


class IntelligenceSwarmV100Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.core = NODOIntelligenceCore()
        self.goal = "Build an accessible website dashboard with a secure API and automated tests."

    def _phase(self, plan: dict, key: str = "frontend") -> dict:
        return next(item for item in plan["role_decisions"] if item["phase"] == key)

    def test_reviewed_quality_reliability_and_latency_beat_catalog_order(self):
        plan = self.core.plan(
            self.goal,
            "web",
            role_load={"frontend": 0, "ui_ux": 0},
            role_performance={
                "frontend": {
                    "review_samples": 12,
                    "accepted_reviews": 11,
                    "rework_reviews": 1,
                    "rework_rate": 1 / 12,
                    "average_claim_duration_seconds": 35,
                    "average_claim_attempts": 1,
                    "lease_expirations": 0,
                },
                "ui_ux": {
                    "review_samples": 12,
                    "accepted_reviews": 7,
                    "rework_reviews": 5,
                    "rework_rate": 5 / 12,
                    "average_claim_duration_seconds": 110,
                    "average_claim_attempts": 2.5,
                    "lease_expirations": 4,
                },
            },
        )
        phase = self._phase(plan)
        self.assertEqual("frontend", phase["selected_role"])
        self.assertEqual("frontend", next(task for task in plan["tasks"] if task["key"] == "frontend")["role"])
        candidates = {item["role"]: item for item in phase["candidates"]}
        self.assertLess(candidates["frontend"]["score"], candidates["ui_ux"]["score"])
        self.assertGreater(candidates["ui_ux"]["claim_retry_penalty"], 0)
        self.assertGreater(candidates["ui_ux"]["lease_expiration_penalty"], 0)
        self.assertIn("reviewed_rework_rate", plan["role_selection_strategy"])

    def test_poor_review_history_can_overcome_lower_queue_load(self):
        plan = self.core.plan(
            self.goal,
            "web",
            role_load={"frontend": 0, "ui_ux": 1},
            role_performance={
                "frontend": {"review_samples": 8, "rework_rate": 0.875},
                "ui_ux": {"review_samples": 8, "rework_rate": 0.0},
            },
        )
        self.assertEqual("ui_ux", self._phase(plan)["selected_role"])

    def test_sparse_review_history_is_not_used_as_quality_evidence(self):
        plan = self.core.plan(
            self.goal,
            "web",
            role_load={"frontend": 0, "ui_ux": 0},
            role_performance={
                "frontend": {"review_samples": 2, "rework_rate": 0.0},
                "ui_ux": {"review_samples": 0, "rework_rate": None},
            },
        )
        phase = self._phase(plan)
        self.assertEqual("frontend", phase["selected_role"])
        self.assertTrue(all(item["confidence"] == "insufficient_sample" for item in phase["candidates"]))

    def test_selection_trace_is_deterministic_and_explainable(self):
        evidence = {
            "frontend": {"review_samples": 4, "rework_rate": 0.25, "average_claim_attempts": 1.25},
            "ui_ux": {"review_samples": 4, "rework_rate": 0.5, "average_claim_attempts": 1.0},
        }
        first = self.core.plan(self.goal, "web", role_performance=evidence)
        second = self.core.plan(self.goal, "web", role_performance=evidence)
        self.assertEqual(first["role_decisions"], second["role_decisions"])
        self.assertEqual("profile_candidate_order", self._phase(first)["tie_break"])
        self.assertTrue(all("score" in item and "queue_load" in item for item in self._phase(first)["candidates"]))

    def test_plan_identity_tracks_the_review_and_load_snapshot(self):
        base = self.core.plan(self.goal, "web")
        loaded = self.core.plan(self.goal, "web", role_load={"frontend": 4})
        repeated = self.core.plan(self.goal, "web")
        self.assertNotEqual(base["plan_id"], loaded["plan_id"])
        self.assertEqual(base["plan_id"], repeated["plan_id"])
        self.assertEqual(base["decision_context_sha256"], repeated["decision_context_sha256"])

    def test_rejects_inconsistent_review_counts_and_invalid_runtime_metrics(self):
        bad_values = (
            {"review_samples": 3, "rework_rate": 0.0, "average_claim_duration_seconds": -1},
            {"review_samples": 3, "rework_rate": 0.0, "average_claim_attempts": True},
            {"review_samples": 3, "rework_rate": 0.0, "lease_expirations": True},
            {"review_samples": 3, "rework_rate": 0.0, "accepted_reviews": 3, "rework_reviews": 1},
        )
        for metrics in bad_values:
            with self.subTest(metrics=metrics), self.assertRaises(IntelligenceCoreError):
                self.core.plan(self.goal, "web", role_performance={"frontend": metrics})


if __name__ == "__main__":
    unittest.main()
