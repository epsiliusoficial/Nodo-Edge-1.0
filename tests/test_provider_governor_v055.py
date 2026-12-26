from __future__ import annotations

import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from nodo_edge.execution_engine import ExecutionEngineService, ProviderDispatchError


class ProviderGovernorV055Tests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "shared-execution.sqlite3"

    def engine(self, *, concurrency=2, rpm=120):
        return ExecutionEngineService(
            self.database,
            max_concurrent_per_provider=concurrency,
            requests_per_minute_per_provider=rpm,
        )

    def execute(self, engine, key):
        return engine.execute(
            prompt="Return the word ready.", provider="openai", model="model-test",
            idempotency_key=key, timeout_seconds=12,
        )

    def test_separate_instances_share_one_provider_concurrency_limit(self):
        first = self.engine(concurrency=1)
        second = self.engine(concurrency=1)
        first_started = threading.Event()
        release_first = threading.Event()
        second_called = threading.Event()
        outcomes = {}

        def blocking_provider(*_args, **_kwargs):
            first_started.set()
            if not release_first.wait(timeout=5):
                raise AssertionError("test did not release first provider call")
            return "first ready", {"input_tokens": 2, "output_tokens": 1}, "stop"

        def second_provider(*_args, **_kwargs):
            second_called.set()
            return "second ready", {"input_tokens": 2, "output_tokens": 1}, "stop"

        with patch.object(first, "_post_json", side_effect=blocking_provider), \
             patch.object(second, "_post_json", side_effect=second_provider):
            t1 = threading.Thread(target=lambda: outcomes.setdefault("first", self.execute(first, "governor-first-001")), daemon=True)
            t1.start()
            self.assertTrue(first_started.wait(timeout=3))
            t2 = threading.Thread(target=lambda: outcomes.setdefault("second", self.execute(second, "governor-second-001")), daemon=True)
            t2.start()
            time.sleep(0.2)
            self.assertFalse(second_called.is_set(), "second process crossed the shared provider limit")
            status = first.governor_status()
            openai = next(item for item in status["providers"] if item["provider"] == "openai")
            self.assertEqual(1, openai["active_slots"])
            release_first.set()
            t1.join(timeout=4)
            t2.join(timeout=4)

        self.assertFalse(t1.is_alive())
        self.assertFalse(t2.is_alive())
        self.assertEqual("completed", outcomes["first"]["status"])
        self.assertEqual("completed", outcomes["second"]["status"])
        self.assertTrue(second_called.is_set())
        status = first.governor_status()
        openai = next(item for item in status["providers"] if item["provider"] == "openai")
        self.assertEqual(0, openai["active_slots"])
        self.assertEqual(2, openai["dispatch_admissions_last_60_seconds"])

    def test_request_minute_budget_is_shared_and_fails_closed(self):
        engine = self.engine(concurrency=2, rpm=1)
        slot, _ = engine._acquire_provider_slot("openai", "nexec_test", deadline=time.monotonic() + 2)
        self.assertIsNotNone(slot)
        engine._release_provider_slot(slot)
        second_slot, _ = engine._acquire_provider_slot("openai", "nexec_test_two", deadline=time.monotonic() - 0.01)
        self.assertIsNone(second_slot)
        openai = next(item for item in engine.governor_status()["providers"] if item["provider"] == "openai")
        self.assertEqual(1, openai["dispatch_admissions_last_60_seconds"])
        self.assertEqual(0, openai["remaining_dispatch_admissions_in_window"])

    def test_expired_provider_slots_are_reclaimed(self):
        engine = self.engine(concurrency=1)
        with engine._connect() as conn:
            conn.execute(
                "INSERT INTO ai_provider_slots(slot_id,provider,run_id,worker_id,created_at,expires_at) VALUES(?,?,?,?,?,?)",
                ("expired-slot", "openai", "old-run", "dead-worker", time.time() - 500, time.time() - 1),
            )
        status = engine.governor_status()
        openai = next(item for item in status["providers"] if item["provider"] == "openai")
        self.assertEqual(0, openai["active_slots"])
        slot, _ = engine._acquire_provider_slot("openai", "new-run", deadline=time.monotonic() + 2)
        self.assertIsNotNone(slot)
        engine._release_provider_slot(slot)

    def test_workers_must_share_identical_governor_configuration(self):
        self.engine(concurrency=1, rpm=10)
        with self.assertRaisesRegex(RuntimeError, "identical provider governor limits"):
            self.engine(concurrency=2, rpm=10)
        with self.assertRaisesRegex(RuntimeError, "identical provider governor limits"):
            self.engine(concurrency=1, rpm=20)

    def test_slot_is_released_after_provider_error(self):
        engine = self.engine()
        with patch.object(engine, "_post_json", side_effect=ProviderDispatchError("provider_request_rejected")):
            result = self.execute(engine, "governor-error-001")
        self.assertEqual("failed", result["status"])
        openai = next(item for item in engine.governor_status()["providers"] if item["provider"] == "openai")
        self.assertEqual(0, openai["active_slots"])

    def test_governor_settings_are_validated(self):
        with self.assertRaises(ValueError):
            ExecutionEngineService(self.database, requests_per_minute_per_provider=0)
        with self.assertRaises(ValueError):
            ExecutionEngineService(self.database, max_concurrent_per_provider=17)


if __name__ == "__main__":
    unittest.main()
