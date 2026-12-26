from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_edge.web_free_relay import ChatGPTWebFreeRelay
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


class RelayTaskPlannerV118Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ChatGPTWebFreeRelay(Path(self.temp.name) / "relay.db")

    def tearDown(self):
        self.temp.cleanup()

    def test_sequential_stages_form_dependency_chain_and_gate_mutating_tool(self):
        task = "Leer temperatura y después reiniciar el dispositivo"
        plan = self.service.build_task_plan(task, TOOLS, access_mode="full")
        self.assertEqual("nodo.relay.task-plan.v2", plan["schema"])
        self.assertEqual(2, plan["selection"]["subtasks_detected"])
        self.assertEqual(["stage_1"], plan["stages"][1]["depends_on"])
        self.assertEqual(["read_temperature"], plan["stages"][0]["tools"])
        self.assertEqual(["device_restart"], plan["stages"][1]["tools"])
        self.assertEqual([{"from": "stage_1", "to": "stage_2", "kind": "depends_on"}], plan["workflow_graph"]["edges"])
        self.assertEqual(["stage_1", "stage_2"], plan["workflow_graph"]["critical_path"])
        self.assertEqual([], plan["workflow_graph"]["parallel_candidates"])
        restart_approval = next(item for item in plan["approval_points"] if item["stage_id"] == "stage_2")
        self.assertTrue(restart_approval["requires_human_approval"])
        self.assertTrue(restart_approval["additional_privileged_review"])
        self.assertEqual(["device_restart"], restart_approval["privileged_tools"])
        self.assertFalse(plan["executable"])
        self.assertFalse(plan["automatic_execution"])

    def test_independent_stages_and_session_use_the_same_tool_catalogue(self):
        task = "Leer temperatura y listar dispositivos"
        plan = self.service.build_task_plan(task, TOOLS, access_mode="full", max_tools=8)
        self.assertEqual(2, len(plan["stages"]))
        self.assertTrue(all(stage["parallel_candidate"] for stage in plan["stages"]))
        self.assertEqual([], plan["workflow_graph"]["edges"])
        self.assertEqual(["read_temperature"], plan["stages"][0]["tools"])
        self.assertEqual(["list_devices"], plan["stages"][1]["tools"])
        created = self.service.create_session(
            "local-admin", TOOLS, platform="chatgpt_free", access_mode="full",
            task_hint=task, max_tools=8,
        )
        self.assertEqual([item["name"] for item in plan["tools"]], [item["name"] for item in created["package"]["tools"]])
        self.assertTrue(any("no las ejecuta en paralelo" in note for note in plan["optimization"]["notes"]))

    def test_duplicate_subtasks_are_removed_and_reported(self):
        plan = self.service.build_task_plan("Leer temperatura; leer temperatura", TOOLS, access_mode="starter")
        self.assertEqual(1, len(plan["stages"]))
        self.assertEqual(1, plan["optimization"]["duplicate_subtasks_removed"])
        self.assertTrue(any("exactamente repetida" in note for note in plan["optimization"]["notes"]))

    def test_generic_object_words_alone_do_not_select_an_unrelated_tool(self):
        plan = self.service.build_task_plan("Revisar el estado del dispositivo", TOOLS, access_mode="full")
        self.assertFalse(plan["selection"]["matched"])
        self.assertEqual([], plan["tools"])
        self.assertEqual("no_confident_match", plan["stages"][0]["tool_match"])

    def test_conjunction_between_objects_is_not_misread_as_two_actions(self):
        parts, duplicates = self.service._decompose_task("Leer temperatura y estado del dispositivo")
        self.assertEqual(1, len(parts))
        self.assertEqual(0, duplicates)

    def test_sequential_connector_with_accent_is_recognized_and_repeated_stage_is_deduped(self):
        parts, duplicates = self.service._decompose_task("Revisar el estado y después revisar el estado")
        self.assertEqual(1, len(parts))
        self.assertEqual(1, duplicates)

    def test_dashboard_exposes_execution_monitor_and_explicit_refresh_semantics(self):
        root = Path(__file__).resolve().parents[1]
        html = (root / "src/nodo_edge/static/index.html").read_text(encoding="utf-8")
        javascript = app_script(root / "src/nodo_edge/static")
        css = (root / "src/nodo_edge/static/mobile-relay.css").read_text(encoding="utf-8")
        self.assertIn('id="webFreeRelayExecutionBoard"', html)
        self.assertIn("renderWebFreeRelayExecutionBoard(session)", javascript)
        self.assertIn("relay-execution-track", javascript)
        self.assertIn("relay-execution-metrics", css)
        self.assertIn("Actualizá la sesión para consultar cambios externos", javascript)

    def test_task_decomposition_is_bounded_to_eight_stages(self):
        task = "; ".join(f"revisar item {index}" for index in range(1, 12))
        parts, _duplicates = self.service._decompose_task(task)
        self.assertLessEqual(len(parts), 8)
        self.assertIn("revisar item 11", parts[-1]["text"])


if __name__ == "__main__":
    unittest.main()
