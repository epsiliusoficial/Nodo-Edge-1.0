from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from nodo_edge.execution_engine import ExecutionEngineError, ExecutionEngineService, ProviderDispatchError


class _Response:
    status = 200
    headers = {"x-request-id": "req_test_123"}

    def __init__(self, value):
        self.value = json.dumps(value).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit=-1):
        return self.value


class _FakeOpener:
    def __init__(self, response):
        self.response = response
        self.request = None
        self.timeout = None

    def open(self, request, timeout=None):
        self.request = request
        self.timeout = timeout
        return self.response


class ExecutionEngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "ai-execution.db"
        self.engine = ExecutionEngineService(self.path)

    def test_exact_response_cache_reuses_completion_and_avoids_provider_request(self):
        self.engine.configure_response_cache(True, 60)
        with patch.object(self.engine, "_post_json", return_value=("same deterministic answer", {"input_tokens": 120, "output_tokens": 40}, "stop")) as call:
            first = self.engine.execute(prompt="repeatable task", provider="openai", model="gpt-test", owner="agent-a", idempotency_key="cache-first-0001")
            second = self.engine.execute(prompt="repeatable task", provider="openai", model="gpt-test", owner="agent-a", idempotency_key="cache-second-0002")
        self.assertEqual("completed", first["status"])
        self.assertTrue(first["cache"]["stored"])
        self.assertEqual("same deterministic answer", second["completion"])
        self.assertTrue(second["cache"]["hit"])
        self.assertTrue(second["cache"]["provider_request_avoided"])
        self.assertEqual(120, second["cache"]["input_tokens_avoided"])
        self.assertEqual(40, second["cache"]["output_tokens_avoided"])
        self.assertEqual(1, call.call_count)
        self.assertEqual(1, self.engine.response_cache_report()["metrics"]["provider_requests_avoided"])


    def test_explicit_cache_bypass_always_dispatches_fresh_provider_request(self):
        self.engine.configure_response_cache(True, 60)
        with patch.object(self.engine, "_post_json", side_effect=[
            ("cached base answer", {"input_tokens": 10, "output_tokens": 5}, "stop"),
            ("fresh arena answer", {"input_tokens": 10, "output_tokens": 5}, "stop"),
        ]) as call:
            self.engine.execute(prompt="same arena prompt", provider="openai", model="gpt-test", owner="arena", idempotency_key="arena-cache-base-001")
            fresh = self.engine.execute(prompt="same arena prompt", provider="openai", model="gpt-test", owner="arena", idempotency_key="arena-cache-fresh-001", bypass_response_cache=True)
        self.assertEqual("fresh arena answer", fresh["completion"])
        self.assertFalse(fresh["cache"]["eligible"])
        self.assertFalse(fresh["cache"]["hit"])
        self.assertEqual(2, call.call_count)

    def test_concurrent_identical_calls_are_coalesced_into_one_provider_request(self):
        self.engine.configure_response_cache(True, 60)
        def fake_post(*_args):
            time.sleep(1.5)  # long enough for the six calls to overlap on a slow machine
            return ("shared response", {"input_tokens": 90, "output_tokens": 30}, "stop")
        def run(index):
            return self.engine.execute(prompt="same concurrent prompt", provider="openai", model="gpt-test",
                owner="same-owner", idempotency_key=f"singleflight-{index:04d}")
        with patch.object(self.engine, "_post_json", side_effect=fake_post) as call:
            with ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(run, range(6)))
        self.assertEqual(1, call.call_count)
        self.assertTrue(all(item["status"] == "completed" for item in results))
        self.assertEqual({"shared response"}, {item["completion"] for item in results})
        self.assertEqual(5, self.engine.response_cache_report()["metrics"]["provider_requests_avoided"])
        self.assertGreaterEqual(self.engine.response_cache_report()["metrics"]["coalesced_waits"], 5)

    def test_response_cache_isolated_per_owner(self):
        self.engine.configure_response_cache(True, 60)
        with patch.object(self.engine, "_post_json", return_value=("private answer", {"input_tokens": 4, "output_tokens": 3}, "stop")) as call:
            a1 = self.engine.execute(prompt="same", provider="openai", model="gpt-test", owner="owner-a", idempotency_key="owner-a-cache-001")
            b1 = self.engine.execute(prompt="same", provider="openai", model="gpt-test", owner="owner-b", idempotency_key="owner-b-cache-001")
            a2 = self.engine.execute(prompt="same", provider="openai", model="gpt-test", owner="owner-a", idempotency_key="owner-a-cache-002")
        self.assertFalse(a1["cache"]["hit"])
        self.assertFalse(b1["cache"]["hit"])
        self.assertTrue(a2["cache"]["hit"])
        self.assertEqual(2, call.call_count)

    def test_response_cache_rejects_credential_like_output_and_can_be_disabled(self):
        self.engine.configure_response_cache(True, 60)
        with patch.object(self.engine, "_post_json", side_effect=[("API_TOKEN=do-not-cache-this", {"input_tokens": 1, "output_tokens": 1}, "stop"), ("safe second answer", {"input_tokens": 1, "output_tokens": 1}, "stop"), ("safe third answer", {"input_tokens": 1, "output_tokens": 1}, "stop")]) as call:
            first = self.engine.execute(prompt="secret-bearing output", provider="openai", model="gpt-test", idempotency_key="secret-cache-001")
            second = self.engine.execute(prompt="secret-bearing output", provider="openai", model="gpt-test", idempotency_key="secret-cache-002")
            self.engine.configure_response_cache(False, 60)
            third = self.engine.execute(prompt="another task", provider="openai", model="gpt-test", idempotency_key="disabled-cache-001")
        self.assertFalse(first["cache"]["stored"])
        self.assertFalse(second["cache"]["hit"])
        self.assertFalse(third["cache"]["eligible"])
        self.assertEqual(3, call.call_count)
        self.assertEqual(0, self.engine.response_cache_report()["entries"])
        self.assertGreaterEqual(self.engine.response_cache_report()["metrics"]["rejected_sensitive"], 1)

    def test_nfc_equivalent_prompts_reuse_semantically_safe_cache(self):
        self.engine.configure_response_cache(True, 60)
        composed = "Resumen del café y sus costos"
        decomposed = "Resumen del cafe\u0301 y sus costos"
        with patch.object(self.engine, "_post_json", return_value=("respuesta equivalente", {"input_tokens": 40, "output_tokens": 12}, "stop")) as call:
            first = self.engine.execute(prompt=composed, provider="openai", model="gpt-test", owner="owner-nfc", idempotency_key="nfc-first-0001")
            second = self.engine.execute(prompt=decomposed, provider="openai", model="gpt-test", owner="owner-nfc", idempotency_key="nfc-second-0002")
        self.assertFalse(first["cache"]["hit"])
        self.assertTrue(second["cache"]["hit"])
        self.assertEqual("unicode_nfc", second["cache"]["match_mode"])
        self.assertEqual(1, call.call_count)

    def test_json_key_order_and_whitespace_are_canonicalized_for_cache(self):
        self.engine.configure_response_cache(True, 60)
        first_prompt = '{"task":"summarize","limit":5}'
        second_prompt = '{ "limit" : 5, "task" : "summarize" }'
        with patch.object(self.engine, "_post_json", return_value=("{}", {"input_tokens": 30, "output_tokens": 10}, "stop")) as call:
            first = self.engine.execute(prompt=first_prompt, provider="openai", model="gpt-test", owner="owner-json", idempotency_key="json-first-0001", output_format="json")
            second = self.engine.execute(prompt=second_prompt, provider="openai", model="gpt-test", owner="owner-json", idempotency_key="json-second-0002", output_format="json")
        self.assertTrue(first["cache"]["stored"])
        self.assertTrue(second["cache"]["hit"])
        self.assertEqual("json_canonical", second["cache"]["match_mode"])
        self.assertEqual(1, call.call_count)

    def test_time_sensitive_prompts_bypass_response_cache(self):
        self.engine.configure_response_cache(True, 60)
        with patch.object(self.engine, "_post_json", side_effect=[("latest answer one", {"input_tokens": 10, "output_tokens": 5}, "stop"), ("latest answer two", {"input_tokens": 11, "output_tokens": 5}, "stop")]) as call:
            one = self.engine.execute(prompt="What are the latest news today?", provider="openai", model="gpt-test", owner="owner-live", idempotency_key="live-news-0001")
            two = self.engine.execute(prompt="What are the latest news today?", provider="openai", model="gpt-test", owner="owner-live", idempotency_key="live-news-0002")
        self.assertFalse(one["cache"]["eligible"])
        self.assertFalse(two["cache"]["hit"])
        self.assertTrue(two["cache"]["volatile_bypass"])
        self.assertEqual(2, call.call_count)
        self.assertEqual(2, self.engine.response_cache_report()["metrics"]["volatile_bypasses"])

    def test_success_stores_metadata_only_and_reports_usage(self):
        with patch.object(self.engine, "_post_json", return_value=("resultado seguro", {"input_tokens": 12, "output_tokens": 8}, "stop")) as call:
            result = self.engine.execute(prompt="PROMPT PRIVADO ÚNICO", provider="openai", model="gpt-test", idempotency_key="stable-key-0001")
        self.assertEqual("completed", result["status"])
        self.assertEqual("resultado seguro", result["completion"])
        self.assertEqual(12, result["run"]["input_tokens"])
        self.assertEqual("stop", result["run"]["finish_reason"])
        self.assertEqual("accepted", result["run"]["delivery_status"])
        self.assertTrue(result["run"]["quality_gate_passed"])
        self.assertEqual(1, call.call_count)
        with sqlite3.connect(self.path) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(ai_execution_runs)")}
            rows = conn.execute("SELECT * FROM ai_execution_runs").fetchall()
            db_dump = repr(rows)
        self.assertNotIn("prompt", columns)
        self.assertNotIn("completion", columns)
        self.assertNotIn("output_text", columns)
        self.assertNotIn("PROMPT PRIVADO ÚNICO", db_dump)
        self.assertNotIn("resultado seguro", db_dump)

    def test_idempotency_suppresses_same_request_and_rejects_different_request(self):
        with patch.object(self.engine, "_post_json", return_value=("ok", {"input_tokens": 1, "output_tokens": 1}, "stop")) as call:
            first = self.engine.execute(prompt="same", provider="openai", model="gpt-test", idempotency_key="idempotency-001")
            second = self.engine.execute(prompt="same", provider="openai", model="gpt-test", idempotency_key="idempotency-001")
        self.assertEqual("completed", first["status"])
        self.assertEqual("duplicate_suppressed", second["status"])
        self.assertIsNone(second["completion"])
        self.assertEqual(1, call.call_count)
        with self.assertRaises(ExecutionEngineError):
            self.engine.execute(prompt="different", provider="openai", model="gpt-test", idempotency_key="idempotency-001")

    def test_execution_history_isolated_per_owner_and_idempotency_is_owner_scoped(self):
        with patch.object(self.engine, "_post_json", return_value=("ok", {"input_tokens": 1, "output_tokens": 1}, "stop")) as call:
            first = self.engine.execute(prompt="task", provider="openai", model="gpt-test", idempotency_key="same-key-0001", owner="agent-a")
            replay = self.engine.execute(prompt="task", provider="openai", model="gpt-test", idempotency_key="same-key-0001", owner="agent-a")
            second_owner = self.engine.execute(prompt="task", provider="openai", model="gpt-test", idempotency_key="same-key-0001", owner="agent-b")
        self.assertEqual("duplicate_suppressed", replay["status"])
        self.assertEqual("completed", second_owner["status"])
        self.assertNotEqual(first["run"]["run_id"], second_owner["run"]["run_id"])
        self.assertEqual(2, call.call_count)
        self.assertEqual("completed", self.engine.get_run(first["run"]["run_id"], owner="agent-a")["status"])
        with self.assertRaises(ExecutionEngineError):
            self.engine.get_run(first["run"]["run_id"], owner="agent-b")

    def test_fallbacks_share_one_deadline_budget(self):
        import time
        received = []
        def rate_limit(*args):
            received.append(args[-2])
            time.sleep(0.03)
            raise ProviderDispatchError("provider_rate_limited", status_code=429, retryable=True)
        with patch.object(self.engine, "_post_json", side_effect=rate_limit):
            result = self.engine.execute(prompt="task", provider="openai", model="gpt-primary",
                fallbacks=[{"provider": "anthropic", "model": "claude-test"}],
                idempotency_key="deadline-key-001", timeout_seconds=5)
        self.assertEqual("failed", result["status"])
        self.assertEqual(2, len(received))
        self.assertLess(received[1], received[0])
        self.assertLessEqual(result["run"]["elapsed_ms"], 5000)

    def test_retryable_provider_failure_uses_explicit_fallback_once(self):
        with patch.object(self.engine, "_post_json", side_effect=[
            ProviderDispatchError("provider_rate_limited", status_code=429, retryable=True),
            ("fallback result", {"input_tokens": 7, "output_tokens": 5}, "stop"),
        ]) as call:
            result = self.engine.execute(prompt="task", provider="openai", model="gpt-primary",
                                         fallbacks=[{"provider": "anthropic", "model": "claude-test"}],
                                         idempotency_key="fallback-key-001")
        self.assertEqual("completed", result["status"])
        self.assertTrue(result["fallback_used"])
        self.assertEqual("anthropic", result["run"]["provider"])
        self.assertEqual(2, call.call_count)

    def test_ambiguous_network_failure_does_not_fallback(self):
        with patch.object(self.engine, "_post_json", side_effect=ProviderDispatchError("provider_network_error", retryable=False)) as call:
            result = self.engine.execute(prompt="task", provider="openai", model="gpt-primary",
                                         fallbacks=[{"provider": "anthropic", "model": "claude-test"}],
                                         idempotency_key="network-key-001")
        self.assertEqual("failed", result["status"])
        self.assertEqual(1, call.call_count)
        self.assertEqual("provider_network_error", result["run"]["error_code"])
        self.assertEqual("needs_review", result["run"]["delivery_status"])
        self.assertEqual("needs_review", result["delivery_status"])

    def test_auto_routing_refuses_without_measured_eligible_candidate(self):
        class Lab:
            def select_route(self, **_kwargs):
                return {"status": "no_eligible_candidate", "selected": None}
        with self.assertRaisesRegex(ExecutionEngineError, "no_eligible_candidate"):
            self.engine.execute(prompt="task", provider="auto", suite_id="suite-1", performance_lab=Lab())

    def test_auto_routing_uses_only_measured_candidate(self):
        class Lab:
            def select_route(self, **_kwargs):
                return {"status": "route_available", "selected": {"provider": "OpenAI", "model": "gpt-measured", "confidence": "medium", "samples": 5, "case_coverage": 3}}
        with patch.object(self.engine, "_post_json", return_value=("ok", {"input_tokens": 1, "output_tokens": 1}, "stop")) as call:
            result = self.engine.execute(prompt="task", provider="auto", suite_id="suite-1", performance_lab=Lab(), idempotency_key="route-key-001")
        self.assertEqual("completed", result["status"])
        self.assertEqual("gpt-measured", result["run"]["model"])
        self.assertEqual("medium", result["route_evidence"]["confidence"])
        self.assertEqual("openai", call.call_args.args[0])

    def test_real_openai_adapter_uses_secret_header_and_parses_usage(self):
        fake = _FakeOpener(_Response({"choices": [{"message": {"content": "hello"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 4, "completion_tokens": 3}}))
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-secret-not-persisted"}, clear=False):
            self.engine._opener = fake
            content, usage, finish = self.engine._post_json("openai", "gpt-test", "system", "prompt", 100, 15, "chat_completions")
        self.assertEqual("hello", content)
        self.assertEqual({"input_tokens": 4, "output_tokens": 3}, usage)
        self.assertEqual("stop", finish)
        self.assertEqual("https://api.openai.com/v1/chat/completions", fake.request.full_url)
        self.assertEqual("Bearer test-secret-not-persisted", fake.request.get_header("Authorization"))
        body = json.loads(fake.request.data.decode("utf-8"))
        self.assertEqual("gpt-test", body["model"])
        self.assertFalse(body["store"])
        self.assertFalse(body["stream"])

    def test_real_anthropic_adapter_uses_current_version_and_bearer_auth(self):
        fake = _FakeOpener(_Response({
            "content": [{"type": "text", "text": "hola"}, {"type": "text", "text": " mundo"}],
            "usage": {"input_tokens": 9, "output_tokens": 4}, "stop_reason": "end_turn",
        }))
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "anthropic-test-secret"}, clear=False):
            self.engine._opener = fake
            content, usage, finish = self.engine._post_json("anthropic", "claude-test", "system", "prompt", 80, 15)
        self.assertEqual("hola mundo", content)
        self.assertEqual({"input_tokens": 9, "output_tokens": 4}, usage)
        self.assertEqual("end_turn", finish)
        self.assertEqual("https://api.anthropic.com/v1/messages", fake.request.full_url)
        self.assertEqual("Bearer anthropic-test-secret", fake.request.get_header("Authorization"))
        self.assertEqual("2026-10-21", fake.request.get_header("Anthropic-version"))
        self.assertIsNone(fake.request.get_header("X-api-key"))

    def test_openai_responses_adapter_parses_typed_output_and_usage(self):
        fake = _FakeOpener(_Response({
            "status": "completed",
            "output": [{"type": "message", "role": "assistant", "content": [
                {"type": "output_text", "text": "respuesta "},
                {"type": "output_text", "text": "Responses"},
            ]}],
            "usage": {"input_tokens": 21, "output_tokens": 13},
        }))
        with patch.dict(os.environ, {"OPENAI_API_KEY": "response-test-secret"}, clear=False):
            self.engine._opener = fake
            content, usage, finish = self.engine._post_json("openai", "gpt-test", "system rules", "task", 120, 15)
        self.assertEqual("respuesta \nResponses", content)
        self.assertEqual({"input_tokens": 21, "output_tokens": 13}, usage)
        self.assertEqual("completed", finish)
        self.assertEqual("https://api.openai.com/v1/responses", fake.request.full_url)
        body = json.loads(fake.request.data.decode("utf-8"))
        self.assertEqual("task", body["input"])
        self.assertEqual("system rules", body["instructions"])
        self.assertEqual(120, body["max_output_tokens"])
        self.assertFalse(body["store"])
        self.assertEqual("Bearer response-test-secret", fake.request.get_header("Authorization"))

    def test_responses_incomplete_output_is_not_accepted_by_quality_gate(self):
        gate = self.engine._evaluate_output("partial result", "incomplete:max_output_tokens", "text", [], [])
        self.assertFalse(gate["accepted"])
        provider_check = next(item for item in gate["checks"] if item["check"] == "provider_completed")
        self.assertFalse(provider_check["passed"])

    def test_output_quality_gate_rejects_provider_length_and_refusal_finish_reasons(self):
        length_gate = self.engine._evaluate_output("partial", "length", "text", [], [])
        refusal_gate = self.engine._evaluate_output("I cannot help with that request.", "refusal", "text", [], [])
        self.assertFalse(length_gate["accepted"])
        self.assertFalse(refusal_gate["accepted"])

    def test_responses_requires_provider_minimum_output_tokens(self):
        with self.assertRaisesRegex(ExecutionEngineError, "at least 16"):
            self.engine.execute(prompt="task", provider="openai", model="gpt-test", max_output_tokens=8)

    def test_output_quality_gate_checks_json_and_required_forbidden_terms(self):
        valid = self.engine._evaluate_output('{"ok":true,"status":"done"}', "completed", "json", ["done"], ["password"])
        invalid = self.engine._evaluate_output('{"ok":true}', "completed", "json", ["done"], [])
        self.assertTrue(valid["accepted"])
        self.assertFalse(invalid["accepted"])

    def test_execute_returns_needs_review_when_quality_gate_fails(self):
        with patch.object(self.engine, "_post_json", return_value=("{not-json", {"input_tokens": 1, "output_tokens": 1}, "completed")):
            result = self.engine.execute(prompt="task", provider="openai", model="gpt-test", output_format="json", idempotency_key="quality-gate-01")
        self.assertEqual("completed", result["status"])
        self.assertEqual("needs_review", result["delivery_status"])
        self.assertEqual("needs_review", result["run"]["delivery_status"])
        self.assertFalse(result["run"]["quality_gate_passed"])
        self.assertFalse(result["quality_gate"]["accepted"])

    def test_environment_status_never_returns_secret_value(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": "super-secret-value"}, clear=True):
            providers = self.engine.available_providers()
        openai = next(item for item in providers if item["provider"] == "openai")
        self.assertTrue(openai["configured"])
        self.assertNotIn("super-secret-value", repr(providers))

    def test_json_output_contract_is_added_to_provider_system_instructions(self):
        with patch.object(self.engine, "_post_json", return_value=("{}", {"input_tokens": 1, "output_tokens": 1}, "completed")) as call:
            self.engine.execute(prompt="task", provider="openai", model="gpt-test", output_format="json", idempotency_key="json-contract-001")
        self.assertIn("Return exactly one valid JSON value", call.call_args.args[2])

    def test_v052_additive_migration_adds_delivery_acceptance_metadata(self):
        legacy_path = Path(self.temp.name) / "legacy-v051.db"
        with sqlite3.connect(legacy_path) as conn:
            conn.execute("""CREATE TABLE ai_execution_runs(
                run_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, request_sha256 TEXT NOT NULL,
                owner TEXT NOT NULL DEFAULT 'unknown', status TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL,
                attempts_json TEXT NOT NULL, elapsed_ms REAL, input_tokens INTEGER, output_tokens INTEGER,
                finish_reason TEXT, error_code TEXT, created_at TEXT NOT NULL, completed_at TEXT
            )""")
        ExecutionEngineService(legacy_path)
        with sqlite3.connect(legacy_path) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(ai_execution_runs)")}
        self.assertIn("delivery_status", columns)
        self.assertIn("quality_gate_passed", columns)

    def test_startup_marks_ambiguous_running_request_interrupted(self):
        run_id = "nexec_" + "a" * 20
        with sqlite3.connect(self.path) as conn:
            conn.execute("INSERT INTO ai_execution_runs(run_id,idempotency_key,request_sha256,status,provider,model,attempts_json,created_at) VALUES(?,?,?,?,?,?,?,?)",
                         (run_id, "interrupted-key", "b" * 64, "running", "openai", "gpt-test", "[]", "2026-01-01T00:00:00Z"))
        restarted = ExecutionEngineService(self.path)
        self.assertEqual("interrupted", restarted.get_run(run_id)["status"])

    def test_validation_rejects_prompt_and_model_errors(self):
        with self.assertRaises(ExecutionEngineError):
            self.engine.execute(prompt=" ", provider="openai", model="gpt-test")
        with self.assertRaises(ExecutionEngineError):
            self.engine.execute(prompt="task", provider="openai", model="../../host")
        with self.assertRaises(ExecutionEngineError):
            self.engine.execute(prompt="task", provider="openai", model="gpt-test", timeout_seconds=1)


if __name__ == "__main__":
    unittest.main()

class OllamaLocalAdapterV058Tests(unittest.TestCase):
    def test_ollama_adapter_is_loopback_only_and_parses_usage(self):
        with tempfile.TemporaryDirectory() as folder:
            engine = ExecutionEngineService(Path(folder) / "ollama.db")
            fake = _FakeOpener(_Response({"message": {"role": "assistant", "content": "local answer"}, "done": True, "done_reason": "stop", "prompt_eval_count": 15, "eval_count": 30}))
            with patch.dict(os.environ, {"NODO_OLLAMA_ENABLED": "true", "NODO_OLLAMA_PORT": "11434"}, clear=False):
                engine._opener = fake
                content, usage, finish = engine._post_json("ollama", "qwen-small", "system", "prompt", 128, 10)
            self.assertEqual("local answer", content)
            self.assertEqual({"input_tokens": 15, "output_tokens": 30}, usage)
            self.assertEqual("stop", finish)
            self.assertEqual("http://127.0.0.1:11434/api/chat", fake.request.full_url)
            self.assertNotIn("Authorization", fake.request.headers)

    def test_ollama_disabled_and_bad_port_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            engine = ExecutionEngineService(Path(folder) / "ollama.db")
            with patch.dict(os.environ, {"NODO_OLLAMA_ENABLED": "false"}, clear=False):
                with self.assertRaisesRegex(ProviderDispatchError, "provider_not_configured"):
                    engine._post_json("ollama", "qwen-small", "", "prompt", 100, 10)
            with patch.dict(os.environ, {"NODO_OLLAMA_ENABLED": "true", "NODO_OLLAMA_PORT": "99999"}, clear=False):
                with self.assertRaisesRegex(ProviderDispatchError, "ollama_port_invalid"):
                    engine._post_json("ollama", "qwen-small", "", "prompt", 100, 10)

    def test_existing_governor_tables_migrate_to_ollama_provider_check(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "legacy.db"
            with sqlite3.connect(db) as conn:
                conn.execute("CREATE TABLE ai_provider_slots(slot_id TEXT PRIMARY KEY, provider TEXT NOT NULL CHECK(provider IN ('openai','anthropic')), run_id TEXT NOT NULL, worker_id TEXT NOT NULL, owner TEXT NOT NULL DEFAULT 'unknown', created_at REAL NOT NULL, expires_at REAL NOT NULL)")
                conn.execute("CREATE TABLE ai_provider_request_events(event_id TEXT PRIMARY KEY, provider TEXT NOT NULL CHECK(provider IN ('openai','anthropic')), created_at REAL NOT NULL)")
                conn.execute("CREATE TABLE ai_provider_circuit_failures(event_id TEXT PRIMARY KEY, provider TEXT NOT NULL CHECK(provider IN ('openai','anthropic')), created_at REAL NOT NULL, error_code TEXT NOT NULL)")
                conn.execute("CREATE TABLE ai_provider_circuits(provider TEXT PRIMARY KEY CHECK(provider IN ('openai','anthropic')),open_until REAL NOT NULL DEFAULT 0,failure_count INTEGER NOT NULL DEFAULT 0,last_error_code TEXT,probe_slot_id TEXT,updated_at REAL NOT NULL)")
                conn.execute("INSERT INTO ai_provider_request_events VALUES('evt','openai',?)", (__import__("time").time(),))
            engine = ExecutionEngineService(db)
            with sqlite3.connect(db) as conn:
                schema = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='ai_provider_request_events'").fetchone()[0]
                self.assertIn("'ollama'", schema)
                self.assertEqual(1, conn.execute("SELECT COUNT(*) FROM ai_provider_request_events").fetchone()[0])
            self.assertIn("ollama", {row["provider"] for row in engine.governor_status()["providers"]})


class ResponseCachePrivacyAndQuotaV124Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.engine = ExecutionEngineService(Path(self.temp.name) / "cache.db")
        self.engine.configure_response_cache(True, 60)

    def test_personal_data_in_prompt_bypasses_cache(self):
        with patch.object(self.engine, "_post_json", side_effect=[
            ("safe response one", {"input_tokens": 5, "output_tokens": 3}, "stop"),
            ("safe response two", {"input_tokens": 5, "output_tokens": 3}, "stop"),
        ]) as call:
            first = self.engine.execute(prompt="Summarize this request for ana@example.com", provider="openai", model="gpt-test", owner="privacy-owner", idempotency_key="privacy-email-0001")
            second = self.engine.execute(prompt="Summarize this request for ana@example.com", provider="openai", model="gpt-test", owner="privacy-owner", idempotency_key="privacy-email-0002")
        self.assertFalse(first["cache"]["eligible"])
        self.assertFalse(second["cache"]["hit"])
        self.assertEqual(2, call.call_count)
        self.assertEqual(2, self.engine.response_cache_report()["metrics"]["personal_data_prompt_bypasses"])

    def test_personal_data_in_completion_is_never_stored(self):
        with patch.object(self.engine, "_post_json", side_effect=[
            ("Contact ana@example.com for details", {"input_tokens": 5, "output_tokens": 3}, "stop"),
            ("Contact ana@example.com for details", {"input_tokens": 5, "output_tokens": 3}, "stop"),
        ]) as call:
            first = self.engine.execute(prompt="Write a generic support note", provider="openai", model="gpt-test", owner="privacy-owner", idempotency_key="privacy-output-0001")
            second = self.engine.execute(prompt="Write a generic support note", provider="openai", model="gpt-test", owner="privacy-owner", idempotency_key="privacy-output-0002")
        self.assertFalse(first["cache"]["stored"])
        self.assertFalse(second["cache"]["hit"])
        self.assertEqual(2, call.call_count)
        self.assertGreaterEqual(self.engine.response_cache_report()["metrics"]["rejected_personal_data"], 1)

    def test_personal_data_scanner_catches_phone_iban_dni_and_home_paths(self):
        scanner = self.engine._cache_content_safety_reason
        self.assertEqual("personal_or_payment_data", scanner("Call me at +54 351 555-1234"))
        self.assertEqual("personal_or_payment_data", scanner("IBAN GB82 WEST 1234 5698 7654 32"))
        self.assertEqual("personal_or_payment_data", scanner("DNI: 12345678"))
        self.assertEqual("personal_or_payment_data", scanner(r"Open C:\Users\ana\Desktop\file.txt"))
        self.assertEqual("personal_or_payment_data", scanner(r"Review F:\Backup\NODO\src\app.py"))
        self.assertIsNone(scanner("Explain the difference between an API and an SDK."))

    def test_relative_dates_and_browsing_requests_are_not_cached(self):
        for prompt in ("Prepare tomorrow's agenda", "Plan tasks for next week", "Buscar en internet cambios recientes"):
            self.assertTrue(self.engine._cache_prompt_is_volatile(prompt))

    def test_provider_runtime_config_change_invalidates_cached_equivalence(self):
        prompt = "A stable prompt"
        common = dict(prompt=prompt, system_prompt="", targets=[("openai-compatible", "local-model")],
                      max_output_tokens=128, openai_api="responses", output_format="text",
                      required_terms=[], forbidden_terms=[])
        with patch.dict(os.environ, {"NODO_OPENAI_COMPATIBLE_BASE_URL": "https://gateway-a.example/v1", "NODO_OPENAI_COMPATIBLE_API_KEY": "key-a"}, clear=False):
            digest_a, _ = self.engine._response_cache_digest(**common)
        with patch.dict(os.environ, {"NODO_OPENAI_COMPATIBLE_BASE_URL": "https://gateway-b.example/v1", "NODO_OPENAI_COMPATIBLE_API_KEY": "key-a"}, clear=False):
            digest_b, _ = self.engine._response_cache_digest(**common)
        with patch.dict(os.environ, {"NODO_OPENAI_COMPATIBLE_BASE_URL": "https://gateway-a.example/v1", "NODO_OPENAI_COMPATIBLE_API_KEY": "key-b"}, clear=False):
            digest_c, _ = self.engine._response_cache_digest(**common)
        self.assertNotEqual(digest_a, digest_b)
        self.assertNotEqual(digest_a, digest_c)

    def test_per_owner_quota_evicts_only_that_owners_oldest_entries(self):
        self.engine._response_cache_max_owner_items = 2
        with patch.object(self.engine, "_post_json", side_effect=lambda _p, _m, _s, prompt, *_args: ("answer:" + prompt, {"input_tokens": 2, "output_tokens": 2}, "stop")) as call:
            self.engine.execute(prompt="owner-b-stable", provider="openai", model="gpt-test", owner="owner-b", idempotency_key="owner-b-first-0001")
            for index in range(3):
                self.engine.execute(prompt=f"owner-a-stable-{index}", provider="openai", model="gpt-test", owner="owner-a", idempotency_key=f"owner-a-first-{index:04d}")
            owner_b_hit = self.engine.execute(prompt="owner-b-stable", provider="openai", model="gpt-test", owner="owner-b", idempotency_key="owner-b-second-0002")
            owner_a_old_miss = self.engine.execute(prompt="owner-a-stable-0", provider="openai", model="gpt-test", owner="owner-a", idempotency_key="owner-a-second-0002")
        self.assertTrue(owner_b_hit["cache"]["hit"])
        self.assertFalse(owner_a_old_miss["cache"]["hit"])
        self.assertEqual(5, call.call_count)
        report = self.engine.response_cache_report()
        self.assertEqual(2, report["max_owner_entries"])
        self.assertGreaterEqual(report["metrics"]["owner_evictions"], 1)

    def test_cache_entries_expire_and_do_not_survive_ttl(self):
        with patch.object(self.engine, "_post_json", return_value=("short-lived safe answer", {"input_tokens": 4, "output_tokens": 2}, "stop")) as call:
            self.engine.execute(prompt="stable ttl prompt", provider="openai", model="gpt-test", owner="ttl-owner", idempotency_key="ttl-first-0001")
            import time as time_module
            expired_at = time_module.time() + 120
            with patch("nodo_edge.execution_engine.time.time", return_value=expired_at):
                expired = self.engine._get_response_cache(self.engine._response_cache_key("ttl-owner", self.engine._response_cache_digest(
                    prompt="stable ttl prompt", system_prompt="", targets=[("openai", "gpt-test")],
                    max_output_tokens=1024, openai_api="responses", output_format="text", required_terms=[], forbidden_terms=[])[0]))
        self.assertIsNone(expired)
        self.assertEqual(1, call.call_count)
