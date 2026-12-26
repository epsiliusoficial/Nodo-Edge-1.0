from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_edge.performance_lab import PerformanceLabError, PerformanceLabService
from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tools import ToolService
from nodo_edge.workflow_scheduler import WorkflowScheduleError, build_workflow_schedule


class WorkflowSchedulerV050Tests(unittest.TestCase):
    def test_independent_tasks_are_batched_but_nested_file_scopes_are_serialized(self):
        result = build_workflow_schedule([
            {"key": "ui", "role": "frontend", "priority": 5, "estimated_duration_ms": 400, "file_paths": ["src/ui"]},
            {"key": "button", "role": "frontend", "estimated_duration_ms": 200, "file_paths": ["src/ui/button.py"]},
            {"key": "docs", "role": "writer", "estimated_duration_ms": 100, "file_paths": ["docs/guide.md"]},
        ], max_parallel=3)
        self.assertEqual(2, result["wave_count"])
        self.assertEqual({"ui", "docs"}, {item["key"] for item in result["waves"][0]})
        self.assertEqual("button", result["waves"][1][0]["key"])
        self.assertEqual(1, result["conflicts_prevented"])
        self.assertGreater(result["estimates"]["estimated_speedup_x"], 1)

    def test_dependencies_are_strict_wave_barriers(self):
        result = build_workflow_schedule([
            {"key": "discover"},
            {"key": "implement", "depends_on": ["discover"]},
            {"key": "verify", "depends_on": ["implement"]},
        ])
        self.assertEqual([["discover"], ["implement"], ["verify"]], [[x["key"] for x in wave] for wave in result["waves"]])

    def test_cycle_unknown_dependency_and_unsafe_paths_are_rejected(self):
        with self.assertRaises(WorkflowScheduleError):
            build_workflow_schedule([{"key": "a", "depends_on": ["b"]}, {"key": "b", "depends_on": ["a"]}])
        with self.assertRaises(WorkflowScheduleError):
            build_workflow_schedule([{"key": "a", "depends_on": ["missing"]}])
        with self.assertRaises(WorkflowScheduleError):
            build_workflow_schedule([{"key": "a", "file_paths": ["../../secrets.env"]}])

    def test_duration_estimates_are_not_fabricated(self):
        result = build_workflow_schedule([{"key": "a", "estimated_duration_ms": 100}, {"key": "b"}])
        self.assertFalse(result["estimates"]["all_task_durations_supplied"])
        self.assertIsNone(result["estimates"]["estimated_makespan_ms"])
        self.assertIsNone(result["estimates"]["estimated_speedup_x"])

    def test_output_preserves_case_for_case_sensitive_filesystems(self):
        result = build_workflow_schedule([{"key": "a", "file_paths": ["src/MyModule/Entry.py"]}])
        self.assertEqual(["src/MyModule/Entry.py"], result["waves"][0][0]["file_paths"])


class AdaptiveRouteV050Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.lab = PerformanceLabService(Path(self.temp.name) / "performance.db")

    def add_candidate(self, provider, model, *, quality, success=True, latency=500, cost=0.02):
        for index, case in enumerate(("code", "qa", "integration"), start=1):
            self.lab.record(
                suite_id="software", case_id=case, replicate=1, condition="nodo",
                provider=provider, model=model, elapsed_ms=latency + index,
                quality_score=quality, success=success, cost_usd=cost,
            )

    def test_route_select_applies_quality_and_success_gates_and_returns_fallback(self):
        self.add_candidate("Provider-A", "Model-Good", quality=92, latency=600)
        self.add_candidate("Provider-B", "Model-Fast-Bad", quality=60, latency=100)
        self.add_candidate("Provider-C", "Model-Fallback", quality=88, latency=750)
        result = self.lab.select_route(suite_id="software", min_samples=3, min_cases=3)
        self.assertEqual("route_available", result["status"])
        self.assertEqual("Model-Good", result["selected"]["model"])
        self.assertEqual("Model-Fallback", result["fallback"]["model"])
        rejected = {item["model"]: item["rejection_reasons"] for item in result["rejected_candidates"]}
        self.assertIn("quality_below_minimum", rejected["Model-Fast-Bad"])
        self.assertFalse(result["dispatch"]["performed"])

    def test_route_refuses_to_select_if_no_candidate_meets_quality_floor(self):
        self.add_candidate("Provider-A", "Model-Bad", quality=40)
        result = self.lab.select_route(suite_id="software", min_quality=80)
        self.assertEqual("no_eligible_candidate", result["status"])
        self.assertIsNone(result["selected"])

    def test_route_supports_latency_cost_and_provider_allowlists(self):
        self.add_candidate("Provider-A", "Model-A", quality=95, latency=900, cost=0.06)
        self.add_candidate("Provider-B", "Model-B", quality=90, latency=250, cost=0.01)
        result = self.lab.select_route(
            suite_id="software", objective="speed", max_latency_ms=500,
            max_cost_usd=0.03, allowed_providers=["Provider-B"], min_samples=3, min_cases=3,
        )
        self.assertEqual("Model-B", result["selected"]["model"])

    def test_route_validates_thresholds_and_allowlists(self):
        with self.assertRaises(PerformanceLabError):
            self.lab.select_route(suite_id="software", min_quality=101)
        with self.assertRaises(PerformanceLabError):
            self.lab.select_route(suite_id="software", allowed_models=[])

if __name__ == "__main__":
    unittest.main()
