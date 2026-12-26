from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.security import ADMIN_SCOPES, ISSUABLE_SCOPES, Policy
from nodo_edge.tools import TOOL_DEFINITIONS
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.agent_swarm import ROLE_CATALOG, PROFILES
from nodo_edge.graphics_lab import write_png_rgb


class ModAndStoryStudioTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "projects"
        self.wb = DevelopmentWorkbench(self.root)
        self.wb.create_project("mod-demo", "game3d", "Mod and cinematic test")

    def tearDown(self):
        self.wb.shutdown_previews()
        self.temp.cleanup()

    def test_generic_mod_package_rejects_traversal_and_records_hashes(self):
        self.wb.write_file("mod-demo", "mods/source/readme.txt", "original mod content", overwrite=False)
        result = self.wb.mod_package_build("mod-demo", "generic_mod", ["mods/source/readme.txt"])
        self.assertEqual(1, result["file_count"])
        self.assertEqual(64, len(result["sha256"]))
        with self.assertRaises(WorkbenchError):
            self.wb.mod_package_build("mod-demo", "bad_mod", ["../../outside.txt"])

    def test_mod_workspace_rejects_invalid_ids_and_overwrite(self):
        self.wb.mod_workspace_create("mod-demo", "valid_mod", "Valid Mod")
        with self.assertRaises(WorkbenchError):
            self.wb.mod_workspace_create("mod-demo", "../escape", "Bad")
        with self.assertRaises(WorkbenchError):
            self.wb.mod_workspace_create("mod-demo", "valid_mod", "Duplicate")

    def test_storyboard_generates_story_script_svg_and_studio_scene_manifests(self):
        result = self.wb.storyboard_generate(
            "mod-demo", "last_sentinel", "The Last Sentinel",
            "A lone explorer discovers an abandoned guardian and must decide whether to wake it before the storm arrives.",
            "3d", "cinematic_realism", "sci_fi", 120, 8,
        )
        self.assertEqual(8, result["shot_count"])
        self.assertTrue(result["starter_assets_generated"])
        self.assertIn("3d", result["starter_assets"])
        self.assertTrue((self.root / "mod-demo" / result["starter_assets"]["3d"]["hero_model"]).is_file())
        self.assertTrue((self.root / "mod-demo" / result["contact_sheet"]).is_file())
        self.assertTrue((self.root / "mod-demo" / result["script"]).is_file())
        first_scene = result["scene_manifests"][0]
        scene = self.wb.studio_scene_read("mod-demo", first_scene)
        self.assertEqual("3d", scene["dimension"])
        self.assertGreaterEqual(len(scene["nodes"]), 5)

    def test_resource_and_skin_exports_do_not_overwrite_each_other(self):
        self.wb.mod_workspace_create("mod-demo", "separate_packs", "Separate Packs", "minecraft_bedrock", "complete")
        resource = self.wb.mod_bedrock_pack_build("mod-demo", "separate_packs", "Separate Packs", "resource_pack", "minecraft_bedrock", ["textures"])
        skin = self.wb.mod_bedrock_pack_build("mod-demo", "separate_packs", "Separate Packs", "skin_pack", "minecraft_bedrock", ["skin"])
        self.assertNotEqual(resource["package"], skin["package"])
        resource_file = self.root / "mod-demo" / resource["package"]
        skin_file = self.root / "mod-demo" / skin["package"]
        self.assertTrue(resource_file.is_file())
        self.assertTrue(skin_file.is_file())
        with zipfile.ZipFile(resource_file) as archive:
            self.assertIn("textures/entity/separate_packs.png", archive.namelist())
        with zipfile.ZipFile(skin_file) as archive:
            self.assertIn("skins.json", archive.namelist())

    def test_skin_pack_accepts_replacement_texture_and_has_bedrock_skin_manifest(self):
        self.wb.mod_workspace_create("mod-demo", "forest_skin", "Forest Skin", "minecraft_bedrock", "skin")
        skin_png = self.root / "mod-demo" / "source_skin.png"
        write_png_rgb(skin_png, 64, 64, bytearray([80, 140, 190] * 64 * 64))
        result = self.wb.mod_bedrock_pack_build(
            "mod-demo", "forest_skin", "Forest Skin", "skin_pack", "minecraft_bedrock", ["skin"],
            [{"source_path": "source_skin.png", "target_path": "forest_skin_custom.png", "pack_side": "skin"}],
        )
        package = self.root / "mod-demo" / result["package"]
        with zipfile.ZipFile(package) as archive:
            manifest = json.loads(archive.read("manifest.json"))
            skins = json.loads(archive.read("skins.json"))
            self.assertEqual("skin_pack", manifest["modules"][0]["type"])
            self.assertEqual("forest_skin_custom.png", skins["skins"][0]["texture"])
            self.assertIn("forest_skin_custom.png", archive.namelist())
        self.assertEqual("bedrock_format_generated_requires_engine_validation", result["compatibility_status"])

    def test_asset_staging_and_complete_workspace_package(self):
        self.wb.mod_workspace_create("mod-demo", "craft_pack", "Craft Pack", "crafting_and_building", "complete")
        source = self.root / "mod-demo" / "forest_texture.png"
        write_png_rgb(source, 16, 16, bytearray([20, 130, 70] * 16 * 16))
        staged = self.wb.mod_asset_stage("mod-demo", "craft_pack", [{
            "source_path": "forest_texture.png", "asset_id": "forest_block", "category": "textures",
            "source": "NODO demo", "license": "CC0-demo-original",
        }])
        self.assertEqual(1, staged["asset_count"])
        mapping = [{"source_path": staged["assets"][0]["path"], "target_path": "textures/blocks/forest_block.png", "pack_side": "resource"}]
        result = self.wb.mod_bedrock_pack_build("mod-demo", "craft_pack", "Craft Pack", "resource_pack", "crafting_and_building", ["textures"], mapping)
        self.assertEqual("best_effort_unverified", result["compatibility_status"])
        generic = self.wb.mod_package_build("mod-demo", "craft_pack")
        self.assertEqual("complete_workspace", generic["manifest"]["packaged_scope"])
        self.assertGreater(generic["file_count"], 3)

    def test_story_hybrid_prompts_timeline_and_export(self):
        story = self.wb.storyboard_generate(
            "mod-demo", "hybrid_fable", "Hybrid Fable",
            "A young inventor crosses a painted valley and enters a vast mechanical city to recover a lost song.",
            "hybrid", "stylized_realism", "adventure", 75, 6, False,
        )
        dimensions = []
        for scene_path in story["scene_manifests"]:
            dimensions.append(self.wb.studio_scene_read("mod-demo", scene_path)["dimension"])
        self.assertEqual(["2d", "3d", "2d", "3d", "2d", "3d"], dimensions)
        prompt = self.wb.story_visual_prompt_generate("mod-demo", "hybrid_fable", "shot_01", "2.39:1", "blender")
        self.assertTrue(prompt["prompt_file"].endswith("shot_01.json"))
        timeline = self.wb.story_animation_plan("mod-demo", "hybrid_fable", 24, "blender", "cinematic")
        self.assertEqual(36, timeline["track_count"])
        package = self.wb.story_package_export("mod-demo", "hybrid_fable")
        self.assertTrue((self.root / "mod-demo" / package["package"]).is_file())
        self.assertGreater(package["file_count"], 10)

    def test_engine_mod_scaffolds_include_expected_project_files(self):
        self.wb.mod_workspace_create("mod-demo", "godot_plugin", "Godot Plugin", "godot4")
        godot_plugin = self.root / "mod-demo" / "mods" / "godot_plugin" / "engine" / "godot4" / "addons" / "godot_plugin" / "plugin.gd"
        self.assertTrue(godot_plugin.is_file())
        self.wb.mod_workspace_create("mod-demo", "unreal_plugin", "Unreal Plugin", "unreal5")
        module_cpp = self.root / "mod-demo" / "mods" / "unreal_plugin" / "engine" / "unreal5" / "Plugins" / "unreal_plugin" / "Source" / "unreal_plugin" / "Private" / "unreal_plugin.cpp"
        self.assertTrue(module_cpp.is_file())
        self.assertIn("IMPLEMENT_MODULE", module_cpp.read_text(encoding="utf-8"))

    def test_swarm_has_modding_and_cinematic_profiles(self):
        self.assertIn("modding", PROFILES)
        self.assertIn("crafting_and_building", PROFILES)
        self.assertIn("cinematic_story", PROFILES)
        for profile in ("modding", "crafting_and_building", "cinematic_story"):
            self.assertLessEqual(len(PROFILES[profile]), 18)
            self.assertTrue(all(role in ROLE_CATALOG for role in PROFILES[profile]))


if __name__ == "__main__":
    unittest.main()
