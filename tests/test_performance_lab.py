from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_edge.performance_lab import PerformanceLabError, PerformanceLabService
from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.ahorro import AhorroService
from nodo_edge.tools import ToolService


class PerformanceLabTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.lab = PerformanceLabService(Path(self.temp.name) / "performance.db")

    def record_pair(self, case="web-01", replicate=1, *, baseline_ms=1000, nodo_ms=500, baseline_quality=70, nodo_quality=82):
        shared = {"suite_id": "release-eval", "case_id": case, "replicate": replicate, "provider": "OpenAI", "model": "Model-X"}
        self.lab.record(**shared, condition="baseline", elapsed_ms=baseline_ms, input_tokens=2000, output_tokens=500, cost_usd=0.08, quality_score=baseline_quality, success=True, defects=4, retries=2)
        self.lab.record(**shared, condition="nodo", elapsed_ms=nodo_ms, input_tokens=1200, output_tokens=400, cost_usd=0.05, quality_score=nodo_quality, success=True, defects=1, retries=1)

    def test_paired_report_calculates_medians_and_deltas(self):
        self.record_pair(replicate=1, baseline_ms=1000, nodo_ms=500)
        self.record_pair(replicate=2, baseline_ms=1200, nodo_ms=400)
        report = self.lab.report(suite_id="release-eval")
        self.assertEqual(2, report["complete_pairs"])
        self.assertEqual("very_limited", report["evidence_grade"])
        self.assertEqual(2.5, report["summary"]["median_time_speedup_x"])
        self.assertEqual(12.0, report["summary"]["median_quality_delta_points"])
        self.assertEqual(36.0, report["summary"]["median_token_reduction_percent"])
        self.assertEqual(37.5, report["summary"]["median_cost_reduction_percent"])

    def test_randomized_counterbalanced_plan_creates_no_fake_measurements(self):
        plan = self.lab.plan(suite_id="ab-suite", case_ids=["case-a", "case-b", "case-c"],
                             provider="Provider-X", model="Model-Y", replicates=4, seed=73)
        self.assertEqual(12, plan["paired_runs"])
        self.assertEqual(24, plan["total_runs"])
        self.assertEqual(0, plan["evidence"]["measurements_created"])
        self.assertEqual(0, plan["evidence"]["provider_calls"])
        grouped = {}
        for run in plan["runs"]:
            grouped.setdefault((run["case_id"], run["replicate"]), []).append(run)
        self.assertEqual(12, len(grouped))
        for case in ("case-a", "case-b", "case-c"):
            orders = []
            for replicate in range(1, 5):
                pair = sorted(grouped[(case, replicate)], key=lambda item: item["order_within_pair"])
                self.assertEqual({"baseline", "nodo"}, {item["condition"] for item in pair})
                orders.append(pair[0]["condition"])
            self.assertNotEqual(orders[0], orders[1])
            self.assertEqual(orders[0], orders[2])
            self.assertEqual(orders[1], orders[3])
        self.assertEqual(plan, self.lab.plan(suite_id="ab-suite", case_ids=["case-a", "case-b", "case-c"],
                                             provider="Provider-X", model="Model-Y", replicates=4, seed=73))

    def test_unpaired_runs_are_not_compared(self):
        self.lab.record(suite_id="s1", case_id="c1", condition="baseline", provider="P", model="M", elapsed_ms=100, quality_score=60, success=True)
        report = self.lab.report(suite_id="s1")
        self.assertEqual(0, report["complete_pairs"])
        self.assertEqual(1, report["unpaired_runs"])
        self.assertIsNone(report["summary"]["median_time_speedup_x"])

    def test_duplicate_replicate_is_rejected_not_overwritten(self):
        values = dict(suite_id="s1", case_id="c1", condition="baseline", provider="P", model="M", elapsed_ms=100, quality_score=60, success=True)
        self.lab.record(**values)
        with self.assertRaises(PerformanceLabError):
            self.lab.record(**values)

    def test_validation_rejects_nonfinite_and_bad_metadata(self):
        with self.assertRaises(PerformanceLabError):
            self.lab.record(suite_id="s1", case_id="c1", condition="baseline", provider="P", model="M", elapsed_ms=float("nan"), quality_score=60, success=True)
        with self.assertRaises(PerformanceLabError):
            self.lab.record(suite_id="../oops", case_id="c1", condition="baseline", provider="P", model="M", elapsed_ms=100, quality_score=60, success=True)
        with self.assertRaises(PerformanceLabError):
            self.lab.record(suite_id="s1", case_id="c1", condition="baseline", provider="P", model="M", elapsed_ms=100, quality_score=101, success=True)

    def test_provider_recommendation_requires_minimum_samples(self):
        self.record_pair(replicate=1)
        self.record_pair(replicate=2, case="web-02")
        self.assertIsNone(self.lab.recommend(suite_id="release-eval", min_samples=3)["recommended"])
        ranked = self.lab.recommend(suite_id="release-eval", min_samples=2, objective="quality")
        self.assertEqual("OpenAI", ranked["recommended"]["provider"])
        self.assertEqual(2, ranked["recommended"]["samples"])
        cost_ranked = self.lab.recommend(suite_id="release-eval", min_samples=2, objective="cost")
        self.assertEqual("OpenAI", cost_ranked["recommended"]["provider"])
        self.assertEqual(2, cost_ranked["recommended"]["cost_samples"])

    def test_sensitive_provider_labels_are_rejected(self):
        with self.assertRaises(PerformanceLabError):
            self.lab.record(suite_id="s1", case_id="c1", condition="baseline", provider="api_key=do-not-store", model="M", elapsed_ms=100, quality_score=60, success=True)

    def test_bootstrap_intervals_are_deterministic_and_require_ten_pairs(self):
        self.record_pair(replicate=1)
        small = self.lab.report(suite_id="release-eval")
        self.assertFalse(small["confidence_intervals_95"]["time_speedup_x"]["available"])
        for replicate in range(2, 11):
            self.record_pair(case=f"web-{replicate:02d}", replicate=replicate,
                             baseline_ms=1000 + replicate * 5, nodo_ms=500 + replicate * 3,
                             baseline_quality=70 + replicate, nodo_quality=80 + replicate)
        first = self.lab.report(suite_id="release-eval")
        second = self.lab.report(suite_id="release-eval")
        ci = first["confidence_intervals_95"]["time_speedup_x"]
        self.assertTrue(ci["available"])
        self.assertEqual("paired_estimate_with_bootstrap_interval", first["evidence_grade"])
        self.assertEqual(10, ci["observed_samples"])
        self.assertEqual(1000, ci["resamples"])
        self.assertLessEqual(ci["lower"], ci["upper"])
        self.assertEqual(ci, second["confidence_intervals_95"]["time_speedup_x"])

    def test_wilson_lower_bound_is_conservative_for_small_samples(self):
        self.assertAlmostEqual(72.2467, self.lab._wilson_lower_bound(10, 10), places=2)
        self.assertLess(self.lab._wilson_lower_bound(9, 10), 90.0)

    def test_route_selector_can_require_statistical_lower_bounds(self):
        for replicate in range(1, 11):
            self.lab.record(
                suite_id="route-eval", case_id=f"case-{replicate}", replicate=replicate,
                condition="nodo", provider="Provider-A", model="Model-A",
                elapsed_ms=400 + replicate, input_tokens=100, output_tokens=30,
                cost_usd=0.01, quality_score=80 + (replicate % 3), success=True,
            )
        conservative = self.lab.select_route(
            suite_id="route-eval", min_samples=10, min_cases=5,
            min_success_rate=95, min_success_lower_bound=80,
        )
        self.assertEqual("no_eligible_candidate", conservative["status"])
        self.assertIn("success_rate_lower_bound_below_minimum",
                      conservative["rejected_candidates"][0]["rejection_reasons"])

        quality_gated = self.lab.select_route(
            suite_id="route-eval", min_samples=10, min_cases=5,
            min_quality_lower_bound=95,
        )
        self.assertEqual("no_eligible_candidate", quality_gated["status"])
        self.assertIn("quality_lower_bound_below_minimum",
                      quality_gated["rejected_candidates"][0]["rejection_reasons"])

    def test_invalid_statistical_route_thresholds_are_rejected(self):
        with self.assertRaises(PerformanceLabError):
            self.lab.select_route(suite_id="s1", min_quality_lower_bound=101)
        with self.assertRaises(PerformanceLabError):
            self.lab.select_route(suite_id="s1", min_success_lower_bound=-1)

    def test_benchmark_tools_require_ai_optimize_scope(self):
        store = Store(Path(self.temp.name) / "denied.db")
        tools = ToolService(store, Policy())
        tools.performance_lab = self.lab
        read_only = Principal("read-only", frozenset({"devices:read"}))
        with self.assertRaises(PermissionError):
            tools.call("nodo_performance_benchmark_report", {}, read_only)

    def test_database_contains_only_metadata_columns(self):
        with self.lab._connect() as conn:
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(performance_runs)")}
        self.assertNotIn("prompt", columns)
        self.assertNotIn("completion", columns)
        self.assertNotIn("output_text", columns)

if __name__ == "__main__":
    unittest.main()
