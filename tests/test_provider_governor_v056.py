from __future__ import annotations

import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from nodo_edge.execution_engine import ExecutionEngineService, ProviderDispatchError


class ProviderGovernorV056Tests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "shared.sqlite3"

    def engine(self, *, global_limit=3, owner_limit=1, threshold=2, cooldown=1):
        return ExecutionEngineService(
            self.database,
            max_concurrent_per_provider=global_limit,
            requests_per_minute_per_provider=120,
            max_concurrent_per_owner=owner_limit,
            circuit_failure_threshold=threshold,
            circuit_cooldown_seconds=cooldown,
        )

    @staticmethod
    def do_execute(engine, key, owner, timeout=2):
        return engine.execute(
            prompt="Return ready.", provider="openai", model="test-model",
            idempotency_key=key, timeout_seconds=timeout, owner=owner,
        )

    def test_owner_cap_prevents_one_principal_monopolizing_global_capacity(self):
        first = self.engine(global_limit=3, owner_limit=1)
        second = self.engine(global_limit=3, owner_limit=1)
        third = self.engine(global_limit=3, owner_limit=1)
        started = threading.Event()
        release = threading.Event()
        other_owner_called = threading.Event()
        results = {}

        def blocking(*_args, **_kwargs):
            started.set()
            if not release.wait(4):
                raise AssertionError("provider call not released")
            return "ready", {"input_tokens": 1, "output_tokens": 1}, "stop"

        def other_owner(*_args, **_kwargs):
            other_owner_called.set()
            return "ready", {"input_tokens": 1, "output_tokens": 1}, "stop"

        with patch.object(first, "_post_json", side_effect=blocking), \
             patch.object(third, "_post_json", side_effect=other_owner):
            t1 = threading.Thread(target=lambda: results.setdefault("first", self.do_execute(first, "owner-fairness-first", "team-a", timeout=8)), daemon=True)
            t1.start()
            self.assertTrue(started.wait(2))
            blocked_slot, _ = second._acquire_provider_slot("openai", "same-owner", deadline=time.monotonic() + 0.15, owner="team-a")
            self.assertIsNone(blocked_slot, "same owner exceeded its concurrency quota")
            t3 = threading.Thread(target=lambda: results.setdefault("other", self.do_execute(third, "owner-fairness-other", "team-b", timeout=5)), daemon=True)
            t3.start()
            self.assertTrue(other_owner_called.wait(2), "a different owner should use remaining global capacity")
            release.set()
            for thread in (t1, t3):
                thread.join(3)
        self.assertFalse(t1.is_alive())
        self.assertFalse(t3.is_alive())
        self.assertEqual("completed", results["first"]["status"])
        self.assertEqual("completed", results["other"]["status"])

    def test_retryable_failures_open_circuit_and_status_is_aggregate(self):
        engine = self.engine(threshold=2, cooldown=1)
        error = ProviderDispatchError("provider_server_error", status_code=503, retryable=True)
        engine._record_provider_outcome("openai", success=False, error=error)
        engine._record_provider_outcome("openai", success=False, error=error)
        status = engine.governor_status()
        item = next(p for p in status["providers"] if p["provider"] == "openai")
        self.assertEqual("open", item["circuit"]["state"])
        self.assertEqual(2, item["circuit"]["failure_count"])
        self.assertNotIn("team-a", repr(status))
        slot, _ = engine._acquire_provider_slot("openai", "blocked-run", deadline=time.monotonic() + 0.02, owner="x")
        self.assertIsNone(slot)

    def test_half_open_allows_only_one_probe_and_success_closes_circuit(self):
        first = self.engine(threshold=2, cooldown=1)
        second = self.engine(threshold=2, cooldown=1)
        failure = ProviderDispatchError("provider_rate_limited", status_code=429, retryable=True)
        first._record_provider_outcome("openai", success=False, error=failure)
        first._record_provider_outcome("openai", success=False, error=failure)
        with first._connect() as conn:
            conn.execute("UPDATE ai_provider_circuits SET open_until=? WHERE provider='openai'", (time.time() - 0.1,))
        self.assertEqual("half_open", first._circuit_snapshot("openai")["state"])
        probe, _ = first._acquire_provider_slot("openai", "probe-one", deadline=time.monotonic() + 1, owner="a")
        self.assertIsNotNone(probe)
        duplicate_probe, _ = second._acquire_provider_slot("openai", "probe-two", deadline=time.monotonic() + 0.05, owner="b")
        self.assertIsNone(duplicate_probe)
        first._record_provider_outcome("openai", success=True, slot_id=probe)
        first._release_provider_slot(probe)
        self.assertEqual("closed", first._circuit_snapshot("openai")["state"])

    def test_non_retryable_half_open_probe_rearms_cooldown(self):
        engine = self.engine(threshold=2, cooldown=1)
        retryable = ProviderDispatchError("provider_rate_limited", status_code=429, retryable=True)
        engine._record_provider_outcome("openai", success=False, error=retryable)
        engine._record_provider_outcome("openai", success=False, error=retryable)
        with engine._connect() as conn:
            conn.execute("UPDATE ai_provider_circuits SET open_until=? WHERE provider='openai'", (time.time() - 0.1,))
        slot, _ = engine._acquire_provider_slot("openai", "auth-probe", deadline=time.monotonic() + 1, owner="a")
        self.assertIsNotNone(slot)
        auth_error = ProviderDispatchError("provider_auth_error", status_code=401, retryable=False)
        engine._record_provider_outcome("openai", success=False, error=auth_error, slot_id=slot)
        engine._release_provider_slot(slot)
        snapshot = engine._circuit_snapshot("openai")
        self.assertEqual("open", snapshot["state"])
        self.assertGreater(snapshot["retry_after_seconds"], 0)

    def test_non_retryable_errors_do_not_open_circuit(self):
        engine = self.engine(threshold=2)
        auth_error = ProviderDispatchError("provider_auth_error", status_code=401, retryable=False)
        for _ in range(5):
            engine._record_provider_outcome("openai", success=False, error=auth_error)
        self.assertEqual("closed", engine._circuit_snapshot("openai")["state"])

    def test_workers_must_share_owner_and_circuit_limits(self):
        self.engine(owner_limit=1, threshold=2, cooldown=1)
        with self.assertRaisesRegex(RuntimeError, "identical provider governor limits"):
            self.engine(owner_limit=2, threshold=2, cooldown=1)
        with self.assertRaisesRegex(RuntimeError, "identical provider governor limits"):
            self.engine(owner_limit=1, threshold=3, cooldown=1)

    def test_open_primary_circuit_is_skipped_and_healthy_fallback_is_used(self):
        engine = self.engine(threshold=2, cooldown=10)
        error = ProviderDispatchError("provider_server_error", status_code=503, retryable=True)
        engine._record_provider_outcome("openai", success=False, error=error)
        engine._record_provider_outcome("openai", success=False, error=error)
        with patch.object(engine, "_post_json", return_value=("fallback ready", {"input_tokens": 1, "output_tokens": 2}, "stop")) as mocked:
            result = engine.execute(
                prompt="Test fallback.", provider="openai", model="primary-model",
                fallbacks=[{"provider": "anthropic", "model": "fallback-model"}],
                idempotency_key="circuit-fallback-001", timeout_seconds=8, owner="team-fallback",
            )
        self.assertEqual("completed", result["status"])
        self.assertTrue(result["fallback_used"])
        self.assertEqual("anthropic", result["run"]["provider"])
        self.assertEqual("not_started", result["run"]["attempts"][0]["status"])
        self.assertEqual("provider_circuit_open", result["run"]["attempts"][0]["error_code"])
        self.assertEqual("anthropic", mocked.call_args.args[0])
        self.assertEqual("open", engine._circuit_snapshot("openai")["state"])

    def test_legacy_provider_slots_table_gets_additive_owner_migration(self):
        import sqlite3
        with sqlite3.connect(self.database) as conn:
            conn.execute("""CREATE TABLE ai_provider_slots(
                slot_id TEXT PRIMARY KEY, provider TEXT NOT NULL, run_id TEXT NOT NULL,
                worker_id TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL
            )""")
        engine = self.engine()
        with engine._connect() as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(ai_provider_slots)")}
        self.assertIn("owner", columns)

    def test_configuration_bounds(self):
        with self.assertRaises(ValueError):
            self.engine(owner_limit=0)
        with self.assertRaises(ValueError):
            self.engine(threshold=1)
        with self.assertRaises(ValueError):
            self.engine(cooldown=0)


if __name__ == "__main__":
    unittest.main()
