from __future__ import annotations

import threading
from contextlib import closing
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from nodo_edge.workflow_dispatcher import WorkflowDispatchError, WorkflowDispatcherService
from nodo_edge.execution_engine import ExecutionEngineService


class _Engine:
    def __init__(self, *, started=None, release=None):
        self.started = started
        self.release = release
        self.calls = []

    def execute(self, **kwargs):
        self.calls.append(dict(kwargs))
        if self.started:
            self.started.set()
        if self.release:
            self.release.wait(timeout=4)
        return {
            "status": "completed",
            "delivery_status": "accepted",
            "completion": "OK",
            "run": {
                "run_id": "nexec_" + "c" * 20,
                "provider": kwargs.get("provider", "openai"),
                "model": kwargs.get("model", "model-x"),
                "elapsed_ms": 5,
                "input_tokens": 10,
                "output_tokens": 5,
                "error_code": None,
            },
            "quality_gate": {"accepted": True, "checks": []},
        }


class WorkflowGovernanceV054Tests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "workflows.sqlite3"

    @staticmethod
    def task(key="task-one", **extra):
        return {
            "key": key,
            "prompt": "Do a small safe task.",
            "provider": "openai",
            "model": "model-x",
            **extra,
        }

    @staticmethod
    def catalog():
        return {
            "openai:model-x": {
                "input_usd_per_million": "1.0",
                "output_usd_per_million": "10.0",
            },
            "anthropic:model-y": {
                "input_usd_per_million": "2.0",
                "output_usd_per_million": "20.0",
            },
        }

    def service(self, engine=None, *, max_active=2, pricing=True):
        catalog = self.catalog() if pricing else None
        return WorkflowDispatcherService(
            self.db,
            engine or _Engine(),
            max_active_workflows=max_active,
            pricing_catalog=catalog,
        )

    def test_cost_cap_fails_closed_when_catalog_entry_is_missing(self):
        service = self.service(pricing=False)
        with self.assertRaisesRegex(WorkflowDispatchError, "pricing_not_configured"):
            service.dispatch(owner="agent", tasks=[self.task()], max_cost_usd=1.0)

    def test_cost_cap_rejects_before_any_provider_call(self):
        engine = _Engine()
        service = self.service(engine)
        with self.assertRaisesRegex(WorkflowDispatchError, "cost_budget_exceeded"):
            service.dispatch(owner="agent", tasks=[self.task(max_output_tokens=1024)], max_cost_usd=0.0001)
        self.assertEqual([], engine.calls)

    def test_cost_cap_includes_every_configured_fallback(self):
        engine = _Engine()
        service = self.service(engine)
        task = self.task(fallbacks=[{"provider": "anthropic", "model": "model-y"}], max_output_tokens=256)
        result = service.dispatch(owner="agent", tasks=[task], max_cost_usd=1.0)
        self.assertEqual("completed", result["status"])
        self.assertGreater(float(result["cost"]["conservative_estimate_usd"]), 0)
        self.assertEqual("0.00006000", result["cost"]["reported_usage_cost_usd"])
        state = result["workflow"]["tasks"][0]
        self.assertEqual(10, state["input_tokens"])
        self.assertEqual(5, state["output_tokens"])
        self.assertEqual("0.00006000", state["actual_cost_usd"])

    def test_cost_cap_rejects_auto_routing_without_price_guarantee(self):
        service = self.service()
        task = {"key": "auto", "prompt": "work", "provider": "auto", "suite_id": "suite-x"}
        with self.assertRaisesRegex(WorkflowDispatchError, "explicit_models"):
            service.dispatch(owner="agent", tasks=[task], max_cost_usd=1.0)

    def test_invalid_pricing_catalog_is_rejected(self):
        with self.assertRaises(ValueError):
            WorkflowDispatcherService._validate_pricing_catalog({
                "openai:model-x": {"input_usd_per_million": -1, "output_usd_per_million": 1}
            })

    def test_second_service_instance_does_not_interrupt_live_workflow(self):
        started, release = threading.Event(), threading.Event()
        first_engine = _Engine(started=started, release=release)
        first_service = self.service(first_engine, max_active=1)
        second_service = self.service(_Engine(), max_active=1)
        outcome = {}

        def run():
            try:
                outcome["result"] = first_service.dispatch(
                    owner="agent-a", tasks=[self.task()], idempotency_key="live-workflow-001"
                )
            except Exception as exc:  # pragma: no cover - diagnostic path
                outcome["error"] = exc

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        self.assertTrue(started.wait(timeout=30))
        with closing(first_service._connect()) as connection:
            workflow_id = connection.execute(
                "SELECT workflow_id FROM ai_workflows WHERE status='running'"
            ).fetchone()[0]
        # Constructing/restarting another service must only reclaim expired leases.
        second_service._init_db()
        self.assertEqual("running", second_service.get_workflow(workflow_id, owner="agent-a")["status"])
        with self.assertRaisesRegex(WorkflowDispatchError, "workflow_capacity_reached"):
            second_service.dispatch(owner="agent-b", tasks=[self.task("other")], idempotency_key="other-workflow-001")
        release.set()
        worker.join(timeout=60)
        self.assertFalse(worker.is_alive())
        self.assertNotIn("error", outcome)
        self.assertEqual("completed", outcome["result"]["status"])

    def test_stale_lease_is_recovered_without_replaying_paid_work(self):
        service = self.service()
        result = service.dispatch(owner="agent", tasks=[self.task()], idempotency_key="stale-workflow-001")
        workflow_id = result["workflow"]["workflow_id"]
        with service._connect() as conn:
            conn.execute(
                "UPDATE ai_workflows SET status='running',lease_expires_at='2000-01-01T00:00:00.000Z',completed_at=NULL WHERE workflow_id=?",
                (workflow_id,),
            )
        restarted = self.service()
        recovered = restarted.get_workflow(workflow_id, owner="agent")
        self.assertEqual("interrupted", recovered["status"])

    def test_second_execution_engine_instance_does_not_interrupt_live_run(self):
        database = Path(self.temp.name) / "executions.sqlite3"
        first = ExecutionEngineService(database)
        run_id, reserved = first._reserve_run(
            idempotency_key="shared-run-idem-key",
            request_sha256="d" * 64,
            provider="openai",
            model="model-x",
            owner="agent-a",
            lease_seconds=120,
        )
        self.assertTrue(reserved)
        second = ExecutionEngineService(database)
        status = second.get_run(run_id, owner="agent-a")
        self.assertEqual("running", status["status"])

    def test_shared_database_rejects_inconsistent_global_workflow_limit(self):
        self.service(max_active=1)
        with self.assertRaisesRegex(RuntimeError, "same max_active_workflows"):
            self.service(max_active=2)

    def test_expired_execution_lease_is_marked_interrupted(self):
        database = Path(self.temp.name) / "executions-expired.sqlite3"
        first = ExecutionEngineService(database)
        run_id, _ = first._reserve_run(
            idempotency_key="expired-run-idem-key",
            request_sha256="e" * 64,
            provider="openai",
            model="model-x",
            owner="agent-a",
            lease_seconds=120,
        )
        with first._connect() as conn:
            conn.execute("UPDATE ai_execution_runs SET lease_expires_at='2000-01-01T00:00:00.000Z' WHERE run_id=?", (run_id,))
        restarted = ExecutionEngineService(database)
        self.assertEqual("interrupted", restarted.get_run(run_id, owner="agent-a")["status"])


if __name__ == "__main__":
    unittest.main()
