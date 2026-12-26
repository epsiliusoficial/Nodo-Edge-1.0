from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_edge.web_free_relay import ChatGPTWebFreeRelay, WebFreeRelayError
from release_files import app_script


class RelayCatalogueBudgetV120Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ChatGPTWebFreeRelay(Path(self.temp.name) / "relay.db")
        self.tools = [
            {
                "name": "read_temperature_extended",
                "description": "Read temperature details " + ("temperature " * 1800),
                "requiredScopes": ["devices:read"],
                "inputSchema": {
                    "type": "object",
                    "properties": {f"sensor_option_{index}": {"type": "string", "description": "temperature sensor setting"} for index in range(500)},
                    "required": ["sensor_option_0"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "read_temperature",
                "description": "Read the current temperature from a sensor.",
                "requiredScopes": ["devices:read"],
                "inputSchema": {
                    "type": "object",
                    "properties": {"device_id": {"type": "string"}},
                    "required": ["device_id"],
                    "additionalProperties": False,
                },
            },
        ]

    def tearDown(self):
        self.temp.cleanup()

    def test_planner_fits_high_relevance_catalogue_within_hard_estimated_budget(self):
        plan = self.service.build_task_plan(
            "Leer temperatura", self.tools, access_mode="starter", max_tools=8,
            catalogue_budget_tokens=512,
        )
        self.assertTrue(plan["selection"]["matched"])
        self.assertLessEqual(plan["selection"]["catalogue_tokens_estimated"], 512)
        self.assertEqual(["read_temperature"], [item["name"] for item in plan["tools"]])
        self.assertEqual(1, plan["selection"]["tools_excluded_by_budget"])
        self.assertGreater(plan["optimization"]["catalogue_budget"]["estimated_tokens_saved"], 0)
        self.assertEqual("budget_constrained", plan["selection"]["catalogue_budget_reason"])
        self.assertTrue(any("límite de contexto" in warning for warning in plan["warnings"]))

    def test_session_creation_uses_exact_same_tool_subset_and_budget(self):
        plan = self.service.build_task_plan(
            "Leer temperatura", self.tools, access_mode="starter", max_tools=8,
            catalogue_budget_tokens=512,
        )
        created = self.service.create_session(
            "local-admin", self.tools, access_mode="starter", task_hint="Leer temperatura",
            max_tools=8, catalogue_budget_tokens=512,
        )
        self.assertEqual(
            [item["name"] for item in plan["tools"]],
            [item["name"] for item in created["package"]["tools"]],
        )
        self.assertLessEqual(created["package"]["catalogue_tokens_estimated"], 512)
        self.assertTrue(created["package"]["catalogue_budget_applied"])
        self.assertEqual(1, created["package"]["catalogue_budget_excluded_tools"])

    def test_budget_too_small_fails_closed_in_preview_and_session(self):
        only_large = [self.tools[0]]
        plan = self.service.build_task_plan(
            "Leer temperatura", only_large, access_mode="starter", catalogue_budget_tokens=512,
        )
        self.assertFalse(plan["selection"]["matched"])
        self.assertEqual([], plan["tools"])
        self.assertEqual("budget_too_small", plan["selection"]["catalogue_budget_reason"])
        self.assertEqual(0, plan["selection"]["catalogue_size_if_no_confident_match"])
        self.assertTrue(any("demasiado pequeño" in warning for warning in plan["warnings"]))
        with self.assertRaisesRegex(WebFreeRelayError, "no alcanza para incluir"):
            self.service.create_session(
                "local-admin", only_large, access_mode="starter", task_hint="Leer temperatura",
                catalogue_budget_tokens=512,
            )
        self.assertEqual([], self.service.list_recent_sessions(actor="local-admin"))

    def test_budget_is_ignored_for_unscoped_legacy_session_without_task_hint(self):
        created = self.service.create_session(
            "local-admin", self.tools, access_mode="starter", task_hint=None,
            catalogue_budget_tokens=512,
        )
        self.assertEqual(2, created["tools_count"])
        self.assertFalse(created["package"]["catalogue_budget_applied"])
        self.assertEqual("no_task_hint", created["package"]["catalogue_budget_reason"])

    def test_default_without_budget_preserves_previous_selection_behavior(self):
        plan = self.service.build_task_plan("Leer temperatura", self.tools, access_mode="starter")
        created = self.service.create_session(
            "local-admin", self.tools, access_mode="starter", task_hint="Leer temperatura",
        )
        self.assertEqual([item["name"] for item in plan["tools"]], [item["name"] for item in created["package"]["tools"]])
        self.assertIsNone(plan["selection"]["catalogue_budget_tokens"])

    def test_invalid_budget_is_rejected_in_both_paths(self):
        for budget in (0, 511, 30001, True, 1.5):
            with self.subTest(budget=budget):
                with self.assertRaises(WebFreeRelayError):
                    self.service.build_task_plan("Leer temperatura", self.tools, catalogue_budget_tokens=budget)
                with self.assertRaises(WebFreeRelayError):
                    self.service.create_session("local-admin", self.tools, task_hint="Leer temperatura", catalogue_budget_tokens=budget)

    def test_dashboard_exposes_budget_choice_and_sends_it_to_both_preview_and_session(self):
        root = Path(__file__).resolve().parents[1]
        html = (root / "src/nodo_edge/static/index.html").read_text(encoding="utf-8")
        javascript = app_script(root / "src/nodo_edge/static")
        self.assertIn('id="webFreeRelayCatalogBudget"', html)
        self.assertIn("catalogue_budget_tokens: Number($('#webFreeRelayCatalogBudget').value)", javascript)
        self.assertIn("budgetTokens: Number(plan.selection?.catalogue_budget_tokens || 0)", javascript)
        self.assertIn("payload.catalogue_budget_tokens = Number(budgetTokens)", javascript)
        self.assertIn("createWebFreeRelaySession({ budgetTokens: selectedBudget })", javascript)


if __name__ == "__main__":
    unittest.main()
