from __future__ import annotations

import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from nodo_edge.web_free_relay import (
    CATALOG_SCHEMA,
    RESULT_SCHEMA,
    ChatGPTWebFreeRelay,
    WebFreeRelayError,
    _stamp,
    _now,
)
from release_files import app_script


TOOLS = [
    {
        "name": "list_devices",
        "description": "List devices.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "read_temperature",
        "description": "Read one device.",
        "inputSchema": {
            "type": "object",
            "properties": {"device_id": {"type": "string", "minLength": 1, "maxLength": 50}},
            "required": ["device_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "run_simulation",
        "description": "Synthetic only.",
        "inputSchema": {
            "type": "object",
            "properties": {"scenario_id": {"type": "string"}},
            "required": ["scenario_id"],
            "additionalProperties": False,
        },
    },
]


class WebFreeRelayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ChatGPTWebFreeRelay(Path(self.temp.name) / "relay.db")
        self.created = self.service.create_session("local-admin", TOOLS)
        self.session_id = self.created["package"]["session_id"]

    def tearDown(self):
        self.temp.cleanup()

    def import_one(self, *, call_id="call_1", tool="list_devices", arguments=None):
        return self.service.import_requests(
            actor="local-admin", session_id=self.session_id,
            requests=[{"call_id": call_id, "tool": tool, "arguments": arguments or {}}],
        )

    def test_create_catalog_is_snapshotted_and_contains_no_credentials(self):
        package = self.created["package"]
        self.assertEqual(CATALOG_SCHEMA, package["schema"])
        self.assertEqual(3, package["tools_count"])
        self.assertEqual("manual_user_approval", package["execution_mode"])
        self.assertFalse(package["safety"]["automatic_execution"])
        self.assertNotIn("nodo_agent_", str(package))
        self.assertNotIn("DO_NOT_EXPORT_SECRET", str(package))
        self.assertIn("no podés ejecutar herramientas", self.created["prompt"])
        self.assertEqual(36, len(self.session_id))

    def test_starter_catalogue_only_contains_strict_read_scoped_tools(self):
        scoped_tools = [
            {**TOOLS[0], "requiredScopes": ["devices:read"]},
            {**TOOLS[1], "requiredScopes": ["devices:read", "telemetry:read"]},
            {**TOOLS[2], "requiredScopes": ["simulation:write"]},
            {"name": "nodo_ahorro_prepare", "description": "prepare", "inputSchema": {"type": "object"}, "requiredScopes": ["ai:optimize"]},
        ]
        created = self.service.create_session("local-admin", scoped_tools, platform="chatgpt_free", access_mode="starter")
        package = created["package"]
        self.assertEqual("chatgpt_free", package["platform"])
        self.assertEqual("starter", package["access_mode"])
        self.assertTrue(package["safety"]["starter_catalogue_is_read_only"])
        self.assertEqual({"list_devices", "read_temperature"}, {item["name"] for item in package["tools"]})
        self.assertIn("no existe una conexión de red directa", created["prompt"])

    def test_full_catalogue_can_be_prepared_for_other_web_ais(self):
        created = self.service.create_session("local-admin", TOOLS, platform="gemini_web", access_mode="full")
        self.assertEqual("gemini_web", created["package"]["platform"])
        self.assertEqual(3, created["tools_count"])
        self.assertIn("Gemini Web", created["prompt"])
        with self.assertRaisesRegex(WebFreeRelayError, "platform"):
            self.service.create_session("local-admin", TOOLS, platform="made_up", access_mode="full")

    def test_import_validates_schema_and_does_not_execute(self):
        imported = self.import_one(tool="read_temperature", arguments={"device_id": "compressor-01"})
        self.assertEqual(1, imported["imported_count"])
        self.assertFalse(imported["execution_enabled"])
        self.assertEqual("pending_review", imported["requests"][0]["status"])
        listed = self.service.list_session(actor="local-admin", session_id=self.session_id)
        self.assertEqual("pending_review", listed["requests"][0]["status"])
        self.assertIsNone(listed["results_package"])

    def test_rejects_unknown_tool_missing_field_extra_field_and_wrong_type(self):
        with self.assertRaisesRegex(WebFreeRelayError, "no pertenece al catálogo"):
            self.import_one(tool="shell_exec")
        with self.assertRaisesRegex(WebFreeRelayError, "Falta el argumento obligatorio"):
            self.import_one(tool="read_temperature", arguments={})
        with self.assertRaisesRegex(WebFreeRelayError, "Argumentos no permitidos"):
            self.import_one(tool="read_temperature", arguments={"device_id": "x", "path": "C:/"})
        with self.assertRaisesRegex(WebFreeRelayError, "debe ser de tipo string"):
            self.import_one(tool="read_temperature", arguments={"device_id": 123})

    def test_duplicate_call_id_is_rejected(self):
        self.import_one(call_id="same")
        with self.assertRaisesRegex(WebFreeRelayError, "ya fue importada"):
            self.import_one(call_id="same")

    def test_other_actor_cannot_use_session(self):
        with self.assertRaisesRegex(WebFreeRelayError, "pertenece a otro principal"):
            self.service.list_session(actor="agent:guest", session_id=self.session_id)

    def test_expired_session_is_rejected(self):
        expired = _stamp(_now() - timedelta(minutes=1))
        with self.service._connect() as conn:
            conn.execute("UPDATE web_free_relay_sessions SET expires_at=? WHERE session_id=?", (expired, self.session_id))
        with self.assertRaisesRegex(WebFreeRelayError, "expiró"):
            self.import_one()

    def test_execute_requires_pending_call_and_results_can_round_trip(self):
        imported = self.import_one()
        request_id = imported["requests"][0]["request_id"]
        executed = self.service.execute_request(
            actor="local-admin", request_id=request_id,
            executor=lambda name, args: {"tool": name, "devices": [{"id": "motor-01"}], "args": args},
        )
        self.assertEqual("executed", executed["status"])
        listed = self.service.list_session(actor="local-admin", session_id=self.session_id)
        self.assertEqual(RESULT_SCHEMA, listed["results_package"]["schema"])
        self.assertEqual("motor-01", listed["results_package"]["results"][0]["result"]["devices"][0]["id"])
        with self.assertRaisesRegex(WebFreeRelayError, "no se permite repetirla"):
            self.service.execute_request(
                actor="local-admin", request_id=request_id, executor=lambda _name, _args: {"unexpected": True}
            )

    def test_failed_tool_call_is_reported_without_retry(self):
        imported = self.import_one()
        request_id = imported["requests"][0]["request_id"]
        executed = self.service.execute_request(
            actor="local-admin", request_id=request_id,
            executor=lambda _name, _args: (_ for _ in ()).throw(RuntimeError("simulated failure")),
        )
        self.assertEqual("failed", executed["status"])
        listed = self.service.list_session(actor="local-admin", session_id=self.session_id)
        self.assertEqual("failed", listed["results_package"]["results"][0]["status"])
        self.assertIn("simulated failure", listed["results_package"]["results"][0]["error"])

    def test_request_batch_size_and_call_id_format_are_bounded(self):
        with self.assertRaisesRegex(WebFreeRelayError, "entre 1 y 8"):
            self.service.import_requests(actor="local-admin", session_id=self.session_id, requests=[])
        with self.assertRaisesRegex(WebFreeRelayError, "formato inválido"):
            self.import_one(call_id="bad call id")

if __name__ == "__main__":
    unittest.main()
