from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nodo_edge.office_viewcode import OfficeService, OfficeViewcodeError, ViewcodeService
from nodo_edge.execution_engine import ExecutionEngineService
from nodo_edge.agent_swarm import AgentSwarmService
from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tools import ToolService


class OfficeViewcodeV077Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.office = OfficeService(root / "office.db")
        self.viewcode = ViewcodeService(root / "viewcode.db", retention=500)

    def test_office_workspace_uses_real_swarm_task_status_and_labels_presence_limit(self):
        board = {
            "team": {"team_id": "team_1234567890abcdef", "title": "QA"},
            "agents": [{"role": "frontend", "label": "Frontend specialist", "domain": "frontend", "status": "configured"}],
            "tasks": [{"role": "frontend", "title": "Build the dashboard", "status": "claimed"}],
            "task_counts": {"claimed": 1},
        }
        result = self.office.workspace("owner-a", [{"team_id": board["team"]["team_id"], "title": "QA"}], board)
        self.assertEqual("working", result["workers"][0]["status"])
        self.assertEqual("role_slot_not_live_presence", result["workers"][0]["presence"])
        self.assertIn("not proof", result["presence_policy"])

    def test_viewcode_records_activity_and_change_preview_without_applying_it(self):
        self.viewcode.record_activity("owner-a", "dev_code_validate", "Tool call completed", "project-x")
        proposed = self.viewcode.propose_change("owner-a", action="improve", file_path="src/app.py",
            summary="Add request validation", before="def run():\n    pass\n", after="def run(value):\n    if not value:\n        raise ValueError()\n")
        self.assertEqual("proposed", proposed["status"])
        feed = self.viewcode.list_events("owner-a")
        change = next(item for item in feed["events"] if item["event_type"] == "change.proposed")
        self.assertIn("raise ValueError", change["after"])
        self.assertEqual(2, len(feed["events"]))
        self.assertTrue(self.viewcode.verify_chain("owner-a")["valid"])

    def test_viewcode_redacts_secret_like_values_and_blocks_sensitive_paths(self):
        self.viewcode.propose_change("owner-a", action="fix", file_path="src/config.py", summary="Redact test",
            before="API_KEY=sk-" + "abcdefghijklmnopqrstuvwxyz" + "123456\nDEBUG=True", after="API_KEY=[REDACTED]\nDEBUG=False")
        feed = self.viewcode.list_events("owner-a")
        self.assertNotIn("sk-" + "abcdefghijklmnopqrstuvwxyz" + "123456", repr(feed))
        with self.assertRaises(OfficeViewcodeError):
            self.viewcode.propose_change("owner-a", action="add", file_path="../../.env", summary="bad path", before="", after="secret")
        self.assertTrue(self.viewcode.verify_chain("owner-a")["valid"])

    def test_viewcode_decisions_are_append_only_and_single_use(self):
        proposed = self.viewcode.propose_change("owner-a", action="add", file_path="src/new.py", summary="Add module", before="", after="VALUE = 1")
        decision = self.viewcode.decide("owner-a", proposed["event_id"], "approved", "Reviewed by owner")
        self.assertEqual("approved", decision["status"])
        with self.assertRaises(OfficeViewcodeError):
            self.viewcode.decide("owner-a", proposed["event_id"], "rejected")
        change = next(item for item in self.viewcode.list_events("owner-a")["events"] if item["event_id"] == proposed["event_id"])
        self.assertEqual("approved", change["status"])
        # The original event is unchanged; a separate decision event is appended.
        self.assertEqual(2, len(self.viewcode.list_events("owner-a")["events"]))
        self.assertTrue(self.viewcode.verify_chain("owner-a")["valid"])

    def test_viewcode_feed_isolated_by_principal(self):
        self.viewcode.record_activity("owner-a", "dev_project_list", "Listed local projects")
        self.assertEqual(1, len(self.viewcode.list_events("owner-a")["events"]))
        self.assertEqual(0, len(self.viewcode.list_events("owner-b")["events"]))

class OpenAICompatibleAdapterV077Tests(unittest.TestCase):
    class _Response:
        status = 200
        headers = {"x-request-id": "req_compat_test"}
        def __enter__(self): return self
        def __exit__(self, *_args): return False
        def read(self, _limit=-1):
            return json.dumps({"choices": [{"message": {"content": "compat response"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 3, "completion_tokens": 2}}).encode()

    class _Opener:
        def __init__(self, response): self.response, self.request = response, None
        def open(self, request, timeout=None): self.request = request; return self.response

    def test_openai_compatible_adapter_uses_custom_loopback_url(self):
        with tempfile.TemporaryDirectory() as temp:
            engine = ExecutionEngineService(Path(temp) / "exec.db")
            fake = self._Opener(self._Response())
            engine._opener = fake
            with patch.dict(os.environ, {"NODO_OPENAI_COMPATIBLE_BASE_URL": "http://127.0.0.1:18000/v1", "NODO_OPENAI_COMPATIBLE_API_KEY": ""}, clear=False):
                content, usage, finish = engine._post_json("openai-compatible", "local-model", "system", "hello", 64, 5)
            self.assertEqual("http://127.0.0.1:18000/v1/chat/completions", fake.request.full_url)
            self.assertEqual("compat response", content)
            self.assertEqual({"input_tokens": 3, "output_tokens": 2}, usage)
            self.assertEqual("stop", finish)

    def test_openai_compatible_rejects_plain_http_non_loopback_and_remote_without_key(self):
        with tempfile.TemporaryDirectory() as temp:
            engine = ExecutionEngineService(Path(temp) / "exec.db")
            with patch.dict(os.environ, {"NODO_OPENAI_COMPATIBLE_BASE_URL": "http://example.com/v1", "NODO_OPENAI_COMPATIBLE_API_KEY": "test-key"}, clear=False):
                with self.assertRaises(Exception) as caught:
                    engine._post_json("openai-compatible", "model", "", "hello", 32, 5)
            self.assertIn("base_url_invalid", str(caught.exception))
            with patch.dict(os.environ, {"NODO_OPENAI_COMPATIBLE_BASE_URL": "https://gateway.example/v1", "NODO_OPENAI_COMPATIBLE_API_KEY": ""}, clear=False):
                with self.assertRaises(Exception) as caught:
                    engine._post_json("openai-compatible", "model", "", "hello", 32, 5)
            self.assertIn("provider_not_configured", str(caught.exception))

    def test_viewcode_observes_ai_execution_metadata_without_prompt_or_completion(self):
        with tempfile.TemporaryDirectory() as temp:
            engine = ExecutionEngineService(Path(temp) / "exec.db")
            recorder = ViewcodeService(Path(temp) / "viewcode-execution.db")
            engine.viewcode = recorder
            with patch.object(engine, "_post_json", return_value=("private completion", {"input_tokens": 4, "output_tokens": 3}, "stop")):
                result = engine.execute(prompt="private prompt text", provider="openai", model="gpt-test",
                    owner="credential-123", viewcode_owner="owner-a", max_output_tokens=32,
                    timeout_seconds=5, idempotency_key="viewcode-run-0001")
            self.assertEqual("completed", result["status"])
            feed = recorder.list_events("owner-a")
            self.assertEqual(1, len(feed["events"]))
            event = feed["events"][0]
            self.assertEqual("ai.execution.completed", event["action"])
            self.assertIn("gpt-test", event["target"])
            self.assertIn("tokens input/output 4/3", event["summary"])
            self.assertNotIn("private prompt text", repr(feed))
            self.assertNotIn("private completion", repr(feed))
            self.assertEqual(0, len(recorder.list_events("credential-123")["events"]))

    def test_sqlite_provider_tables_migrate_for_compatible_adapter(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "exec.db"
            ExecutionEngineService(path)
            with __import__("sqlite3").connect(path) as conn:
                for table in ("ai_provider_slots", "ai_provider_request_events", "ai_provider_circuit_failures", "ai_provider_circuits"):
                    sql = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()[0]
                    self.assertIn("openai-compatible", sql)


if __name__ == "__main__":
    unittest.main()
