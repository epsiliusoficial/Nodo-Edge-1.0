from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from nodo_edge.web_free_relay import ChatGPTWebFreeRelay, WebFreeRelayError


TOOLS = [
    {
        "name": "list_devices",
        "description": "List local devices.",
        "requiredScopes": ["devices:read"],
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "read_temperature",
        "description": "Read a device temperature.",
        "requiredScopes": ["devices:read"],
        "inputSchema": {
            "type": "object",
            "properties": {"device_id": {"type": "string", "minLength": 1, "maxLength": 50}},
            "required": ["device_id"],
            "additionalProperties": False,
        },
    },
]


class RelayV115Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ChatGPTWebFreeRelay(Path(self.temp.name) / "relay.db")
        self.created = self.service.create_session("local-admin", TOOLS, platform="chatgpt_free", access_mode="starter")
        self.session_id = self.created["package"]["session_id"]

    def tearDown(self):
        self.temp.cleanup()

    def test_extracts_fenced_json_surrounded_by_prose(self):
        raw = "Acá están las llamadas:\n```json\n" + json.dumps({
            "schema": "nodo.chatgpt-free.tool-requests.v1",
            "session_id": self.session_id,
            "requests": [{"call_id": "c1", "tool": "list_devices", "arguments": {}}],
        }) + "\n```\nEso es todo."
        result = self.service.import_model_response(actor="local-admin", session_id=self.session_id, raw_text=raw)
        self.assertEqual(1, result["imported_count"])
        self.assertEqual("nodo_requests", result["source_format"])
        self.assertTrue(result["warnings"])
        self.assertFalse(result["execution_enabled"])

    def test_normalizes_openai_tool_calls_with_string_arguments(self):
        raw = json.dumps({"tool_calls": [{"id": "call_abc", "type": "function", "function": {
            "name": "read_temperature", "arguments": "{\"device_id\":\"sensor-1\"}"
        }}]})
        result = self.service.import_model_response(actor="local-admin", session_id=self.session_id, raw_text=raw)
        self.assertEqual(1, result["imported_count"])
        self.assertEqual("tool_calls", result["source_format"])
        self.assertEqual({"device_id": "sensor-1"}, result["requests"][0]["arguments"])

    def test_normalizes_anthropic_tool_use(self):
        raw = json.dumps({"content": [{"type": "tool_use", "id": "toolu_01", "name": "list_devices", "input": {}}]})
        result = self.service.import_model_response(actor="local-admin", session_id=self.session_id, raw_text=raw)
        self.assertEqual(1, result["imported_count"])
        self.assertEqual("anthropic_content", result["source_format"])

    def test_normalizes_gemini_function_call(self):
        raw = json.dumps({"candidates": [{"content": {"parts": [{"functionCall": {
            "name": "read_temperature", "args": {"device_id": "sensor-2"}
        }}]}}]})
        result = self.service.import_model_response(actor="local-admin", session_id=self.session_id, raw_text=raw)
        self.assertEqual(1, result["imported_count"])
        self.assertEqual("gemini_function_calls", result["source_format"])

    def test_normalizes_raw_openai_choice_envelope(self):
        raw = json.dumps({"choices": [{"message": {"tool_calls": [{"id": "x1", "function": {
            "name": "list_devices", "arguments": "{}"
        }}]}}]})
        result = self.service.import_model_response(actor="local-admin", session_id=self.session_id, raw_text=raw)
        self.assertEqual(1, result["imported_count"])
        self.assertEqual("openai_choices_tool_calls", result["source_format"])

    def test_normalizes_ollama_message_envelope(self):
        raw = json.dumps({"message": {"tool_calls": [{"function": {
            "name": "list_devices", "arguments": {}
        }}]}})
        result = self.service.import_model_response(actor="local-admin", session_id=self.session_id, raw_text=raw)
        self.assertEqual(1, result["imported_count"])
        self.assertTrue(result["source_format"].startswith("ollama_"))

    def test_rejects_wrong_session_before_import(self):
        raw = json.dumps({"session_id": "nwf_" + "0" * 32, "requests": [
            {"call_id": "c1", "tool": "list_devices", "arguments": {}}
        ]})
        with self.assertRaisesRegex(WebFreeRelayError, "otra sesión"):
            self.service.import_model_response(actor="local-admin", session_id=self.session_id, raw_text=raw)

    def test_partial_validation_imports_only_good_calls_and_suggests_tool_name(self):
        raw = json.dumps({"requests": [
            {"call_id": "ok1", "tool": "list_devices", "arguments": {}},
            {"call_id": "bad1", "tool": "list_devces", "arguments": {}},
            {"call_id": "bad2", "tool": "read_temperature", "arguments": {}},
        ]})
        result = self.service.import_model_response(actor="local-admin", session_id=self.session_id, raw_text=raw)
        self.assertEqual(1, result["imported_count"])
        self.assertEqual(2, result["rejected_count"])
        self.assertIn("list_devices", result["rejected"][0]["issue"])
        self.assertIn("device_id", result["rejected"][1]["issue"])

    def test_rejects_unsupported_or_malformed_model_output(self):
        with self.assertRaisesRegex(WebFreeRelayError, "No encontré JSON válido"):
            self.service.parse_model_response(raw_text="No tengo llamadas que proponer.", session_id=self.session_id)
        with self.assertRaisesRegex(WebFreeRelayError, "no contiene requests"):
            self.service.parse_model_response(raw_text='{"message":"hello"}', session_id=self.session_id)
        with self.assertRaisesRegex(WebFreeRelayError, "argumentos que no son JSON"):
            self.service.parse_model_response(raw_text='{"tool_calls":[{"function":{"name":"list_devices","arguments":"{bad}"}}]}', session_id=self.session_id)

    def test_task_hint_selects_relevant_tools_and_reduces_context(self):
        created = self.service.create_session(
            "local-admin", TOOLS, platform="chatgpt_free", access_mode="starter", task_hint="leer temperatura del dispositivo",
        )
        self.assertTrue(created["task_filtered"])
        self.assertEqual(2, created["tools_total_count"])
        self.assertEqual(1, created["tools_count"])
        self.assertEqual("read_temperature", created["package"]["tools"][0]["name"])
        self.assertIn("subconjunto seleccionado", created["prompt"])

    def test_task_filter_falls_back_to_full_catalog_when_no_match(self):
        created = self.service.create_session(
            "local-admin", TOOLS, platform="chatgpt_free", access_mode="starter", task_hint="astrofotografia espacial",
        )
        self.assertFalse(created["task_filtered"])
        self.assertEqual(2, created["tools_count"])

    def test_task_hint_is_not_persisted_in_session_database(self):
        private_hint = "unique-private-task-hint-8f91a3"
        created = self.service.create_session(
            "local-admin", TOOLS, platform="chatgpt_free", access_mode="starter", task_hint=private_hint,
        )
        with self.service._connect() as conn:
            row = conn.execute(
                "SELECT tool_catalog_json FROM web_free_relay_sessions WHERE session_id=?",
                (created["package"]["session_id"],),
            ).fetchone()
        self.assertNotIn(private_hint, row["tool_catalog_json"])

    def test_session_list_and_restore_include_catalog_and_prompt(self):
        row = self.service.list_session(actor="local-admin", session_id=self.session_id)
        self.assertEqual(self.session_id, row["package"]["session_id"])
        self.assertIn("ChatGPT Web gratuito", row["prompt"])
        recent = self.service.list_recent_sessions(actor="local-admin")
        self.assertEqual(self.session_id, recent[0]["session_id"])
        self.assertEqual("starter", recent[0]["access_mode"])

    def test_legacy_session_table_migrates_without_dropping_rows(self):
        db = Path(self.temp.name) / "legacy.db"
        with sqlite3.connect(db) as conn:
            conn.execute("CREATE TABLE web_free_relay_sessions (session_id TEXT PRIMARY KEY, actor TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, tool_catalog_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active')")
            conn.execute("INSERT INTO web_free_relay_sessions VALUES('legacy','local-admin','2026-01-01T00:00:00Z','2027-01-01T00:00:00Z','[]','active')")
        migrated = ChatGPTWebFreeRelay(db)
        with migrated._connect() as conn:
            row = conn.execute("SELECT session_id,platform,access_mode FROM web_free_relay_sessions WHERE session_id='legacy'").fetchone()
        self.assertEqual("legacy", row["session_id"])
        self.assertEqual("generic", row["platform"])
        self.assertEqual("full", row["access_mode"])

    def test_imported_requests_remain_pending_and_never_execute(self):
        result = self.service.import_model_response(
            actor="local-admin", session_id=self.session_id,
            raw_text='{"requests":[{"tool":"list_devices","arguments":{}}]}',
        )
        self.assertEqual("pending_review", result["requests"][0]["status"])
        self.assertFalse(result["execution_enabled"])
        session = self.service.list_session(actor="local-admin", session_id=self.session_id)
        self.assertEqual("pending_review", session["requests"][0]["status"])


if __name__ == "__main__":
    unittest.main()
