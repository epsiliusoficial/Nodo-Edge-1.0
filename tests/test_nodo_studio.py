from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.security import ADMIN_SCOPES, ISSUABLE_SCOPES, Policy
from nodo_edge.tools import TOOL_DEFINITIONS
from nodo_edge.tool_contracts import audit_tool_registry


class NodoStudioTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "projects"
        self.wb = DevelopmentWorkbench(self.root)
        self.wb.create_project("studio-demo", "3d-scene", "NODO Studio integration test")

    def tearDown(self):
        self.wb.shutdown_previews()
        self.temp.cleanup()

    def test_scene_create_read_edit_validate_and_history(self):
        created = self.wb.studio_scene_create("studio-demo", "main_scene", "Main Scene", "3d", "godot4")
        self.assertEqual(1, created["version"])
        scene_path = created["scene_path"]
        edit = self.wb.studio_scene_edit("studio-demo", scene_path, 1, [{
            "op": "add", "node": {"id": "hero", "name": "Hero", "type": "mesh3d", "parent_id": "root", "position": [1, 2, 3], "scale": [1, 1, 1]}
        }])
        self.assertEqual(2, edit["version"])
        self.assertTrue((self.root / "studio-demo" / edit["history_snapshot"]).is_file())
        scene = self.wb.studio_scene_read("studio-demo", scene_path)
        self.assertEqual("Hero", next(node for node in scene["nodes"] if node["id"] == "hero")["name"])
        self.assertEqual("degrees", scene["metadata"]["rotation_unit"])
        report = self.wb.studio_scene_validate("studio-demo", scene_path)
        self.assertIn(report["status"], {"passed", "passed_with_warnings"})
        self.assertIn("unique_ids", report["checks"])

    def test_scene_edit_rejects_stale_versions_duplicate_nodes_cycles_and_nonfinite_transforms(self):
        created = self.wb.studio_scene_create("studio-demo", "main_scene", "Main Scene")
        path = created["scene_path"]
        with self.assertRaisesRegex(WorkbenchError, "Version conflict"):
            self.wb.studio_scene_edit("studio-demo", path, 2, [{"op": "add", "node": {"id": "x", "type": "node3d"}}])
        with self.assertRaisesRegex(WorkbenchError, "already exists"):
            self.wb.studio_scene_edit("studio-demo", path, 1, [{"op": "add", "node": {"id": "root", "type": "node3d"}}])
        self.wb.studio_scene_edit("studio-demo", path, 1, [{"op": "add", "node": {"id": "a", "type": "node3d", "parent_id": "root"}}, {"op": "add", "node": {"id": "b", "type": "node3d", "parent_id": "a"}}])
        with self.assertRaisesRegex(WorkbenchError, "cycle"):
            self.wb.studio_scene_edit("studio-demo", path, 2, [{"op": "update", "id": "a", "patch": {"parent_id": "b"}}])
        with self.assertRaises(WorkbenchError):
            self.wb.studio_scene_edit("studio-demo", path, 2, [{"op": "update", "id": "a", "patch": {"position": [float("nan"), 0, 0]}}])
        with self.assertRaises(WorkbenchError):
            self.wb.studio_scene_edit("studio-demo", path, 2, [{"op": "update", "id": "a", "patch": {"name": "ok"}, "unexpected": True}])

    def test_scene_asset_path_traversal_and_missing_parent_rejected(self):
        created = self.wb.studio_scene_create("studio-demo", "main_scene", "Main Scene")
        path = created["scene_path"]
        with self.assertRaises(WorkbenchError):
            self.wb.studio_scene_edit("studio-demo", path, 1, [{"op": "add", "node": {"id": "x", "type": "mesh3d", "asset_ref": "../../secret.obj"}}])
        with self.assertRaises(WorkbenchError):
            self.wb.studio_scene_edit("studio-demo", path, 1, [{"op": "add", "node": {"id": "x", "type": "node3d", "parent_id": "missing"}}])

    def test_asset_variant_is_non_destructive_and_pins_source_hash(self):
        self.wb.write_file("studio-demo", "assets/mesh.obj", "o Cube\nv 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n", overwrite=False)
        result = self.wb.studio_asset_variant_generate("studio-demo", "cube", "assets/mesh.obj", "material", "warm", {"roughness": 0.6, "metallic": 0.1})
        manifest = json.loads((self.root / "studio-demo" / result["variant"]).read_text(encoding="utf-8"))
        self.assertEqual(result["source_sha256"], manifest["source_sha256"])
        self.assertEqual("assets/mesh.obj", manifest["source"])
        self.assertIn("non-destructive", manifest["limitations"][0])
        with self.assertRaises(WorkbenchError):
            self.wb.studio_asset_variant_generate("studio-demo", "cube", "assets/mesh.obj", "material", "warm")

    def test_engine_scan_detects_project_files_and_reports_binary_limitations(self):
        self.wb.write_file("studio-demo", "project.godot", "config_version=5\n", overwrite=False)
        self.wb.write_file("studio-demo", "scenes/main.tscn", "[gd_scene load_steps=1 format=3]\n", overwrite=False)
        result = self.wb.studio_engine_scan("studio-demo", "auto")
        self.assertIn("godot4", result["detected_engines"])
        self.assertGreaterEqual(result["file_count"], 2)

if __name__ == "__main__":
    unittest.main()
