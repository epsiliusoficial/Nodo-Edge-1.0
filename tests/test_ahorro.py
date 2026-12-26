from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from nodo_edge.ahorro import AhorroError, AhorroService
from nodo_edge.security import ADMIN_SCOPES, Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService


class FakeClock:
    def __init__(self, value: float = 1_000.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


class AhorroServiceTests(unittest.TestCase):
    def test_default_settings_are_enabled_and_persisted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ahorro-settings.json"
            service = AhorroService(path)
            self.assertTrue(service.get_settings()["enabled"])
            self.assertTrue(service.get_settings()["auto_compact_results"])
            reloaded = AhorroService(path)
            self.assertEqual("balanced", reloaded.get_settings()["mode"])

    def test_prepare_rejects_invalid_input_and_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            service = AhorroService(Path(directory) / "settings.json")
            with self.assertRaises(AhorroError):
                service.prepare(" ")
            with self.assertRaises(AhorroError):
                service.prepare("hacer tarea", constraints=["x"] * 21)
            with self.assertRaises(AhorroError):
                service.prepare("hacer tarea", mode="magic")

    def test_settings_update_is_strict_and_persistent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            service = AhorroService(path)
            service.update_settings({"mode": "economy", "compact_threshold_chars": 8000})
            self.assertEqual("economy", AhorroService(path).get_settings()["mode"])
            with self.assertRaises(AhorroError):
                service.update_settings({"unknown": True})
            with self.assertRaises(AhorroError):
                service.update_settings({"preview_items": 1})

    def test_preflight_does_not_modify_arguments_and_records_each_call(self):
        with tempfile.TemporaryDirectory() as directory:
            service = AhorroService(Path(directory) / "settings.json")
            arguments = {"project_id": "demo", "path": "src/main.py"}
            before = dict(arguments)
            result = service.preflight("dev_file_read", arguments, owner="credential-a")
            self.assertEqual("read", result["family"])
            self.assertEqual(before, arguments)
            metrics = service.report()["metrics"]
            self.assertEqual(1, metrics["preflight_runs"])
            self.assertEqual(1, metrics["preflight_enabled_runs"])
            self.assertEqual(1, metrics["preflight_families"]["read"])

    def test_graphics_tools_are_classified_and_prioritized_by_ahorro(self):
        with tempfile.TemporaryDirectory() as directory:
            service = AhorroService(Path(directory) / "settings.json")
            game2d = service.prepare("Crear un videojuego 2D con sprites y tilemap")
            self.assertIn("dev_2d_autotile_generate", game2d["execution_plan"])
            self.assertIn("dev_graphics_pipeline_plan", game2d["execution_plan"])
            self.assertIn("dev_2d_level_layout_generate", game2d["execution_plan"])
            self.assertEqual("write", service.preflight("dev_2d_autotile_generate", {"asset_id": "demo"}, owner="cred")["family"])
            self.assertEqual("write", service.preflight("dev_2d_level_layout_generate", {"asset_id": "demo"}, owner="cred")["family"])
            self.assertEqual("write", service.preflight("dev_3d_scene_blockout_generate", {"asset_id": "demo"}, owner="cred")["family"])
            self.assertEqual("write", service.preflight("dev_graphics_pipeline_plan", {"asset_id": "demo"}, owner="cred")["family"])

    def test_prepare_removes_repeated_context_lines_without_removing_task_or_constraints(self):
        with tempfile.TemporaryDirectory() as directory:
            service = AhorroService(Path(directory) / "settings.json")
            plan = service.prepare("Implementar una API segura", context="API actual\nContrato v1\nAPI actual\n", constraints=["No borrar funciones"])
            self.assertEqual(1, plan["duplicate_context_lines_removed"])
            self.assertIn("Contrato v1", plan["optimized_prompt"])
            self.assertIn("No borrar funciones", plan["optimized_prompt"])

    def test_response_cache_settings_are_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            service = AhorroService(Path(directory) / "settings.json")
            self.assertTrue(service.get_settings()["response_cache_enabled"])
            service.update_settings({"response_cache_enabled": False, "response_cache_ttl_seconds": 300})
            self.assertFalse(service.get_settings()["response_cache_enabled"])
            with self.assertRaises(AhorroError):
                service.update_settings({"response_cache_ttl_seconds": 29})

    def test_provider_context_budget_is_conservative_and_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            service = AhorroService(Path(directory) / "settings.json")
            service.update_settings({"context_budget_tokens": 50000, "reserved_output_tokens": 6000, "provider_profile": "claude"})
            budget = service.context_budget("auto", current_context_tokens=10000, task_tokens=30000)
            self.assertEqual(48000, budget["working_budget_tokens"])
            self.assertEqual(6000, budget["reserved_output_tokens"])
            self.assertEqual(32000, budget["remaining_input_budget_tokens"])
            self.assertTrue(budget["task_fits_estimate"])  # 30000 <= 32000
            self.assertEqual(0, budget["over_budget_by_tokens"])
            over = service.context_budget("auto", current_context_tokens=10000, task_tokens=33000)
            self.assertEqual(1000, over["over_budget_by_tokens"])

if __name__ == "__main__":
    unittest.main()

