from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_edge.web_free_relay import ChatGPTWebFreeRelay, WebFreeRelayError
from release_files import app_script


TOOLS = [
    {
        "name": "read_temperature",
        "description": "Read temperature and status from a connected device sensor.",
        "requiredScopes": ["devices:read"],
        "inputSchema": {"type": "object", "properties": {"device_id": {"type": "string"}}, "required": ["device_id"], "additionalProperties": False},
    },
    {
        "name": "list_devices",
        "description": "List available local devices.",
        "requiredScopes": ["devices:read"],
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "device_restart",
        "description": "Restart a device and change its runtime state.",
        "requiredScopes": ["devices:write", "device:restart"],
        "inputSchema": {"type": "object", "properties": {"device_id": {"type": "string"}}, "required": ["device_id"], "additionalProperties": False},
    },
]


class RelayTaskPlannerV117Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ChatGPTWebFreeRelay(Path(self.temp.name) / "relay.db")

    def tearDown(self):
        self.temp.cleanup()

    def test_plan_selects_relevant_tools_and_explains_permissions(self):
        plan = self.service.build_task_plan(
            "Leer temperatura de un dispositivo y revisar su estado", TOOLS,
            platform="chatgpt_free", access_mode="starter",
        )
        names = {item["name"] for item in plan["tools"]}
        self.assertIn("read_temperature", names)
        self.assertNotIn("device_restart", names)
        self.assertEqual(["devices:read"], plan["required_scopes"])
        self.assertTrue(plan["requires_human_approval"])
        self.assertFalse(plan["executable"])
        self.assertFalse(plan["automatic_execution"])

    def test_full_plan_marks_mutating_tools_and_warns(self):
        plan = self.service.build_task_plan("Reiniciar un dispositivo", TOOLS, access_mode="full")
        self.assertTrue(plan["selection"]["matched"])
        self.assertIn("device_restart", {item["name"] for item in plan["tools"]})
        self.assertIn("device_restart", plan["permission_summary"]["privileged_or_mutating_tools"])
        self.assertTrue(any("privilegiados" in warning for warning in plan["warnings"]))

    def test_plan_limit_can_be_reused_when_creating_the_actual_session(self):
        plan = self.service.build_task_plan("Leer temperatura del dispositivo", TOOLS, access_mode="starter", max_tools=1)
        created = self.service.create_session(
            "local-admin", TOOLS, platform="chatgpt_free", access_mode="starter",
            task_hint="Leer temperatura del dispositivo", max_tools=plan["selection"]["max_tools"],
        )
        self.assertEqual(plan["tools"][0]["name"], created["package"]["tools"][0]["name"])
        self.assertEqual(1, created["package"]["selection_limit"])
        self.assertEqual(1, created["tools_count"])

    def test_unknown_task_does_not_fabricate_tools_and_keeps_wide_catalog_recommendation(self):
        plan = self.service.build_task_plan("Astronomía infrarroja submarina", TOOLS, access_mode="starter")
        self.assertFalse(plan["selection"]["matched"])
        self.assertEqual([], plan["tools"])
        self.assertTrue(any("No se encontraron coincidencias" in warning for warning in plan["warnings"]))
        self.assertEqual(2, plan["selection"]["catalogue_size_if_no_confident_match"])

    def test_plan_has_token_range_but_never_invents_money_cost(self):
        plan = self.service.build_task_plan("Leer temperatura", TOOLS)
        usage = plan["usage_estimate"]
        self.assertGreaterEqual(usage["input_tokens_min"], 1)
        self.assertGreaterEqual(usage["input_tokens_typical"], usage["input_tokens_min"])
        self.assertGreaterEqual(usage["input_tokens_max"], usage["input_tokens_typical"])
        self.assertIsNone(plan["cost_estimate"]["amount"])
        self.assertEqual("unknown", plan["cost_estimate"]["status"])

    def test_plan_is_preview_only_and_does_not_create_a_session_or_persist_task(self):
        private_task = "unique-private-planning-query-7e88c"
        plan = self.service.build_task_plan(private_task, TOOLS)
        self.assertEqual("preview_only", plan["status"])
        self.assertEqual([], self.service.list_recent_sessions(actor="local-admin"))
        with self.service._connect() as conn:
            self.assertEqual(0, conn.execute("SELECT COUNT(*) FROM web_free_relay_sessions").fetchone()[0])

    def test_dashboard_exposes_plan_preview_and_explicit_prepare_action(self):
        root = Path(__file__).resolve().parents[1]
        html = (root / "src/nodo_edge/static/index.html").read_text(encoding="utf-8")
        javascript = app_script(root / "src/nodo_edge/static")
        self.assertIn('id="webFreeRelayPlanBtn"', html)
        self.assertIn('id="webFreeRelayPlanPrepareBtn"', html)
        self.assertIn("/api/chatgpt-free-relay/plan", javascript)
        self.assertIn("relay-plan-metrics", javascript)

    def test_invalid_task_platform_access_and_tool_limit_are_rejected(self):
        for kwargs in (
            {"task": "", "tools": TOOLS},
            {"task": "x" * 1001, "tools": TOOLS},
            {"task": "Leer", "tools": TOOLS, "platform": "unknown"},
            {"task": "Leer", "tools": TOOLS, "access_mode": "unsafe"},
            {"task": "Leer", "tools": TOOLS, "max_tools": 0},
            {"task": "Leer", "tools": TOOLS, "max_tools": 13},
        ):
            task = kwargs.pop("task")
            tools = kwargs.pop("tools")
            with self.assertRaises(WebFreeRelayError):
                self.service.build_task_plan(task, tools, **kwargs)


if __name__ == "__main__":
    unittest.main()
