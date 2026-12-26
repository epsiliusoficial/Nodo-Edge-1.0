from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from nodo_edge.workflow_dispatcher import WorkflowDispatchError, WorkflowDispatcherService


class FakeEngine:
    def __init__(self):
        self.calls = []

    def execute(self, **kwargs):
        self.calls.append(dict(kwargs))
        if "FAIL_THIS_TASK" in kwargs["prompt"]:
            return {
                "status": "failed", "delivery_status": "needs_review", "completion": None,
                "run": {"run_id": f"nexec_{len(self.calls):020d}", "provider": kwargs["provider"],
                        "model": kwargs["model"], "elapsed_ms": 7, "error_code": "synthetic_failure"},
                "quality_gate": {"accepted": False},
            }
        return {
            "status": "completed", "delivery_status": "accepted",
            "completion": "shared-result:" + kwargs["prompt"][:32],
            "run": {"run_id": f"nexec_{len(self.calls):020d}", "provider": kwargs["provider"],
                    "model": kwargs["model"], "elapsed_ms": 25,
                    "input_tokens": 140, "output_tokens": 42, "error_code": None},
            "quality_gate": {"accepted": True, "checks": []},
        }


def task(key: str, prompt: str = "Review the same stable architecture.", **kwargs):
    return {"key": key, "role": "analyst", "prompt": prompt,
            "provider": "openai", "model": "gpt-test", **kwargs}


def make_service(folder: str, engine: FakeEngine, pricing_catalog=None):
    return WorkflowDispatcherService(Path(folder) / "workflows.db", engine, pricing_catalog=pricing_catalog)


def test_identical_independent_tasks_share_one_accepted_result_in_request_memory():
    with tempfile.TemporaryDirectory() as folder:
        engine = FakeEngine()
        service = make_service(folder, engine)
        result = service.dispatch(owner="agent-a", tasks=[task("analysis-a"), task("analysis-b")],
                                  reuse_identical_tasks=True, idempotency_key="reuse-duplicate-001")

        assert result["status"] == "completed"
        assert len(engine.calls) == 1
        assert result["optimization"]["eligible_duplicate_tasks"] == 1
        assert result["optimization"]["tasks_reused"] == 1
        assert result["optimization"]["provider_requests_avoided"] == 1
        assert result["optimization"]["input_tokens_avoided"] == 140
        assert result["optimization"]["output_tokens_avoided"] == 42
        reused = next(item for item in result["results"] if item["key"] == "analysis-b")
        assert reused["status"] == "accepted"
        assert reused["completion"] == result["results"][0]["completion"]
        assert reused["execution_run_id"] is None
        assert reused["reused_from_task_key"] == "analysis-a"
        assert reused["source_execution_run_id"] == result["results"][0]["execution_run_id"]
        persisted = result["workflow"]["tasks"]
        assert next(item for item in persisted if item["key"] == "analysis-b")["reused_from_task_key"] == "analysis-a"
        assert "Review the same stable architecture" not in str(persisted)


def test_identical_tasks_are_not_reused_when_option_is_disabled():
    with tempfile.TemporaryDirectory() as folder:
        engine = FakeEngine()
        service = make_service(folder, engine)
        result = service.dispatch(owner="agent-a", tasks=[task("one"), task("two")],
                                  reuse_identical_tasks=False, idempotency_key="reuse-disabled-01")
        assert result["status"] == "completed"
        assert len(engine.calls) == 2
        assert result["optimization"]["eligible_duplicate_tasks"] == 1
        assert result["optimization"]["tasks_reused"] == 0
        assert all(item["reused_from_task_key"] is None for item in result["results"])


def test_identical_task_is_reused_when_its_matching_task_was_in_an_earlier_wave():
    with tempfile.TemporaryDirectory() as folder:
        engine = FakeEngine()
        service = make_service(folder, engine)
        result = service.dispatch(owner="agent-a", tasks=[
            task("same-first"), task("different-middle", prompt="Review a distinct deployment checklist."), task("same-later"),
        ], max_parallel=1, reuse_identical_tasks=True, idempotency_key="reuse-across-waves-01")
        assert result["status"] == "completed"
        assert len(engine.calls) == 2
        reused = next(item for item in result["results"] if item["key"] == "same-later")
        assert reused["reused_from_task_key"] == "same-first"
        assert result["optimization"]["provider_requests_avoided"] == 1


def test_only_strict_explicit_independent_tasks_are_eligible():
    tasks = [
        task("explicit-a", max_output_tokens=128), task("explicit-b", max_output_tokens=128),
        task("different-role", role="reviewer", max_output_tokens=128),
        task("auto", provider="auto", model=None, max_output_tokens=128),
        task("upstream", prompt="Provide the independent upstream input.", max_output_tokens=128),
        task("with-dependency", depends_on=["upstream"], max_output_tokens=128),
        task("with-file-scope", file_paths=["src/app.py"], max_output_tokens=128),
        task("with-fallback", fallbacks=[{"provider": "anthropic", "model": "claude-test"}], max_output_tokens=128),
        task("with-suite", suite_id="quality-suite", max_output_tokens=128),
        task("volatile", prompt="Review the latest architecture", max_output_tokens=128),
        task("relative-date", prompt="Prepare tomorrow's meeting agenda.", max_output_tokens=128),
        task("credential-like", prompt="Use api_key=supersecretvalue to verify", max_output_tokens=128),
    ]
    normalized, schedule, _ = WorkflowDispatcherService._validate_tasks(tasks, 4)
    reuse_map = WorkflowDispatcherService._identical_task_reuse_map(normalized, schedule, True)
    assert reuse_map == {"explicit-b": "explicit-a"}


def test_identical_task_reuse_falls_back_to_normal_execution_when_leader_fails():
    with tempfile.TemporaryDirectory() as folder:
        engine = FakeEngine()
        service = make_service(folder, engine)
        result = service.dispatch(owner="agent-a", tasks=[
            task("first", prompt="FAIL_THIS_TASK"), task("second", prompt="FAIL_THIS_TASK"),
        ], reuse_identical_tasks=True, fail_fast=False, idempotency_key="reuse-failure-001")
        assert len(engine.calls) == 2
        assert result["optimization"]["eligible_duplicate_tasks"] == 1
        assert result["optimization"]["tasks_reused"] == 0
        assert result["status"] == "failed"


def test_cost_estimate_and_cap_account_for_exact_reuse():
    with tempfile.TemporaryDirectory() as folder:
        engine = FakeEngine()
        pricing = {"openai:gpt-test": {"input_usd_per_million": "2", "output_usd_per_million": "8"}}
        service = make_service(folder, engine, pricing)
        one_task = task("first")
        one_bound = service._task_cost_upper_bound(service._validate_tasks([one_task], 2)[0][0])
        estimate = service.estimate(tasks=[one_task, task("second")], max_parallel=2, reuse_identical_tasks=True)
        assert estimate["total_upper_bound_usd"] == service._money(one_bound)
        assert estimate["optimization"]["provider_requests_avoided"] == 1
        assert estimate["tasks"][1]["reused_from_task_key"] == "first"
        result = service.dispatch(owner="agent-a", tasks=[one_task, task("second")], max_parallel=2,
                                  max_cost_usd=str(one_bound + __import__("decimal").Decimal("0.0001")),
                                  reuse_identical_tasks=True, idempotency_key="reuse-cost-cap-01")
        assert result["status"] == "completed"
        assert len(engine.calls) == 1


def test_reuse_flag_is_bound_into_idempotency_request_digest():
    with tempfile.TemporaryDirectory() as folder:
        engine = FakeEngine()
        service = make_service(folder, engine)
        tasks = [task("one"), task("two")]
        service.dispatch(owner="agent-a", tasks=tasks, reuse_identical_tasks=True,
                         idempotency_key="reuse-idempotency-01")
        with pytest.raises(WorkflowDispatchError, match="different workflow"):
            service.dispatch(owner="agent-a", tasks=tasks, reuse_identical_tasks=False,
                             idempotency_key="reuse-idempotency-01")


def test_auto_model_cost_estimate_is_unknown_but_still_returns_reuse_preflight_without_execution():
    with tempfile.TemporaryDirectory() as folder:
        engine = FakeEngine()
        service = make_service(folder, engine)
        estimate = service.estimate(tasks=[
            task("auto-first", provider="auto", model=None),
            task("auto-second", provider="auto", model=None),
        ], reuse_identical_tasks=True)
        assert estimate["executed"] is False
        assert estimate["total_upper_bound_usd"] is None
        assert estimate["unknown_pricing_reasons"] == {
            "auto-first": "provider_model_not_resolved",
            "auto-second": "provider_model_not_resolved",
        }
        # Auto is deliberately ineligible for exact reuse: routing may select different models.
        assert estimate["optimization"]["provider_requests_avoided"] == 0
        assert len(engine.calls) == 0
        with pytest.raises(WorkflowDispatchError, match="cost_budget_requires_explicit_models"):
            service.estimate(tasks=[task("auto-budget", provider="auto", model=None)], max_cost_usd="0.05")


def test_reuse_summary_marks_token_and_latency_metrics_as_measured_not_assumed():
    with tempfile.TemporaryDirectory() as folder:
        engine = FakeEngine()
        service = make_service(folder, engine)
        result = service.dispatch(owner="agent-a", tasks=[task("first"), task("second")],
                                  reuse_identical_tasks=True, idempotency_key="reuse-metrics-001")
        assert result["optimization"]["reused_tasks_with_usage_metrics"] == 1
        assert result["optimization"]["reused_tasks_with_latency_metrics"] == 1
        assert result["optimization"]["sum_task_latency_ms_avoided"] == 25.0


def test_unpriced_explicit_model_estimate_can_still_mark_an_exact_duplicate_as_reusable():
    with tempfile.TemporaryDirectory() as folder:
        engine = FakeEngine()
        service = make_service(folder, engine)
        estimate = service.estimate(tasks=[task("explicit-first"), task("explicit-second")], reuse_identical_tasks=True)
        assert estimate["executed"] is False
        assert estimate["total_upper_bound_usd"] is None
        assert estimate["unknown_pricing_tasks"] == ["explicit-first"]
        assert estimate["tasks"][1]["reused_from_task_key"] == "explicit-first"
        assert estimate["optimization"]["provider_requests_avoided"] == 1
        assert len(engine.calls) == 0
