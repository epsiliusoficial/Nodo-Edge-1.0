from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_edge.adaptive_router import AdaptiveModelRouter, AdaptiveRouterError
from nodo_edge.execution_engine import ExecutionEngineError, ExecutionEngineService


class StubExecutionEngine:
    def __init__(self, observations, configured=None, circuits=None, capacity=None):
        self.observations = observations
        self.configured = configured or {"openai": True, "anthropic": True, "ollama": True}
        self.circuits = circuits or {}
        self.capacity = capacity or {}
        self.requested_owner = None

    def routing_observations(self, owner, *, window_days=90):
        self.requested_owner = owner
        return list(self.observations)

    def available_providers(self):
        return [{"provider": key, "configured": value} for key, value in self.configured.items()]

    def governor_status(self):
        rows = []
        states = {"openai": "closed", "anthropic": "closed", "ollama": "closed", **self.circuits}
        for provider, state in states.items():
            row = {"provider": provider, "circuit": {"state": state}}
            row.update(self.capacity.get(provider, {}))
            rows.append(row)
        return {"providers": rows}


def observation(provider, model, *, samples=5, completed=5, accepted_rate=1.0, latency=1000, tokens=500, token_samples=5):
    return {
        "provider": provider, "model": model, "sample_count": samples,
        "completed_samples": completed, "failed_samples": samples - completed,
        "accepted_rate": accepted_rate, "success_rate": completed / samples,
        "median_latency_ms": latency, "median_tokens": tokens, "token_samples": token_samples,
    }


class AdaptiveModelRouterTests(unittest.TestCase):
    def test_quality_objective_prefers_review_accepted_model_over_faster_low_quality_model(self):
        engine = StubExecutionEngine([
            observation("openai", "quality-model", latency=2400, accepted_rate=1.0),
            observation("anthropic", "fast-model", latency=400, accepted_rate=0.2),
        ])
        result = AdaptiveModelRouter(engine).recommend(owner="principal-a", objective="quality")
        self.assertEqual("route_available", result["status"])
        self.assertEqual("openai", result["selected"]["provider"])
        self.assertEqual("quality-model", result["selected"]["model"])
        self.assertEqual("principal-a", engine.requested_owner)

    def test_speed_objective_prefers_low_latency_when_sample_quality_is_similar(self):
        engine = StubExecutionEngine([
            observation("openai", "slow", latency=3000, accepted_rate=0.9),
            observation("anthropic", "quick", latency=500, accepted_rate=0.9),
        ])
        result = AdaptiveModelRouter(engine).recommend(owner="principal-a", objective="speed")
        self.assertEqual("quick", result["selected"]["model"])

    def test_unconfigured_or_open_circuit_candidates_are_not_selected(self):
        engine = StubExecutionEngine(
            [observation("openai", "closed-model"), observation("anthropic", "open-model")],
            configured={"openai": True, "anthropic": True},
            circuits={"anthropic": "open"},
        )
        result = AdaptiveModelRouter(engine).recommend(owner="principal-a")
        self.assertEqual("closed-model", result["selected"]["model"])
        open_item = next(item for item in result["candidates"] if item["model"] == "open-model")
        self.assertEqual("provider_circuit_not_closed", open_item["exclusion_reason"])

    def test_no_route_without_minimum_completed_samples(self):
        engine = StubExecutionEngine([observation("openai", "new-model", samples=4, completed=2)])
        result = AdaptiveModelRouter(engine).recommend(owner="principal-a")
        self.assertEqual("insufficient_evidence", result["status"])
        self.assertIsNone(result["selected"])

    def test_token_efficiency_requires_reported_token_measurements(self):
        engine = StubExecutionEngine([observation("openai", "no-token-data", token_samples=1)])
        result = AdaptiveModelRouter(engine).recommend(owner="principal-a", objective="token_efficiency")
        self.assertEqual("insufficient_evidence", result["status"])
        self.assertEqual("insufficient_token_measurements", result["candidates"][0]["exclusion_reason"])

    def test_invalid_objective_and_window_are_rejected(self):
        router = AdaptiveModelRouter(StubExecutionEngine([]))
        with self.assertRaises(AdaptiveRouterError):
            router.recommend(owner="principal-a", objective="cheapest")
        with self.assertRaises(AdaptiveRouterError):
            router.recommend(owner="principal-a", window_days=0)

    def test_live_provider_capacity_breaks_ties_between_equivalent_models(self):
        capacity = {
            "openai": {"available_slots": 1, "max_concurrent": 4,
                       "dispatch_admissions_last_60_seconds": 80,
                       "dispatch_admissions_per_minute_limit": 120,
                       "remaining_dispatch_admissions_in_window": 40},
            "anthropic": {"available_slots": 4, "max_concurrent": 4,
                          "dispatch_admissions_last_60_seconds": 5,
                          "dispatch_admissions_per_minute_limit": 120,
                          "remaining_dispatch_admissions_in_window": 115},
        }
        engine = StubExecutionEngine([
            observation("openai", "busy-model", latency=1000, accepted_rate=0.9),
            observation("anthropic", "available-model", latency=1000, accepted_rate=0.9),
        ], capacity=capacity)
        result = AdaptiveModelRouter(engine).recommend(owner="principal-a", objective="balanced")
        self.assertEqual("available-model", result["selected"]["model"])
        self.assertLess(result["selected"]["capacity_pressure"], 0.1)
        self.assertEqual(0.15, result["weights"]["live_capacity"])

    def test_provider_with_no_live_slots_is_excluded(self):
        capacity = {
            "openai": {"available_slots": 0, "max_concurrent": 4,
                       "dispatch_admissions_last_60_seconds": 80,
                       "dispatch_admissions_per_minute_limit": 120,
                       "remaining_dispatch_admissions_in_window": 40},
            "anthropic": {"available_slots": 2, "max_concurrent": 4,
                          "dispatch_admissions_last_60_seconds": 5,
                          "dispatch_admissions_per_minute_limit": 120,
                          "remaining_dispatch_admissions_in_window": 115},
        }
        engine = StubExecutionEngine([
            observation("openai", "busy-model"), observation("anthropic", "free-model"),
        ], capacity=capacity)
        result = AdaptiveModelRouter(engine).recommend(owner="principal-a")
        busy = next(item for item in result["candidates"] if item["model"] == "busy-model")
        self.assertFalse(busy["eligible"])
        self.assertEqual("provider_capacity_exhausted", busy["exclusion_reason"])
        self.assertEqual("free-model", result["selected"]["model"])

    def test_exhausted_admission_window_excludes_provider(self):
        capacity = {
            "openai": {"available_slots": 2, "max_concurrent": 4,
                       "dispatch_admissions_last_60_seconds": 120,
                       "dispatch_admissions_per_minute_limit": 120,
                       "remaining_dispatch_admissions_in_window": 0},
        }
        result = AdaptiveModelRouter(StubExecutionEngine(
            [observation("openai", "rate-limited")], capacity=capacity,
        )).recommend(owner="principal-a")
        self.assertEqual("insufficient_evidence", result["status"])
        self.assertEqual("provider_rate_limit_window_exhausted", result["candidates"][0]["exclusion_reason"])


class ExecutionRoutingEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "execution.db"
        self.engine = ExecutionEngineService(self.db)

    def insert(self, run_id, owner, provider, model, *, status="completed", accepted=True):
        now = "2026-12-05T12:00:00.000Z"
        with self.engine._connect() as conn:
            conn.execute(
                """INSERT INTO ai_execution_runs(
                    run_id,idempotency_key,request_sha256,owner,status,provider,model,attempts_json,
                    elapsed_ms,input_tokens,output_tokens,delivery_status,quality_gate_passed,created_at,completed_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, "key-" + run_id, "a" * 64, owner, status, provider, model, "[]",
                 1000.0, 100, 50, "accepted" if accepted else "needs_review", int(accepted), now, now),
            )

    def test_observations_are_principal_scoped_and_metadata_only(self):
        for n in range(3):
            self.insert(f"nexec_{n:020d}", "owner-a", "openai", "model-a")
        for n in range(3, 6):
            self.insert(f"nexec_{n:020d}", "owner-b", "anthropic", "model-b")
        result = self.engine.routing_observations("owner-a")
        self.assertEqual(1, len(result))
        self.assertEqual("model-a", result[0]["model"])
        self.assertEqual(3, result[0]["completed_samples"])
        self.assertNotIn("prompt", result[0])
        self.assertNotIn("completion", result[0])

    def test_invalid_owner_and_window_are_rejected(self):
        with self.assertRaises(ExecutionEngineError):
            self.engine.routing_observations("bad\nowner")
        with self.assertRaises(ExecutionEngineError):
            self.engine.routing_observations("owner-a", window_days=0)


if __name__ == "__main__":
    unittest.main()
