from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nodo_edge.ahorro import AhorroService, AhorroError
from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.security import ADMIN_SCOPES, Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService


class GameGraphicsLabTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.projects = self.root / "projects"
        self.wb = DevelopmentWorkbench(self.projects)
        self.wb.create_project("graphics-lab", "game3d", "Graphics Lab test project")

    def tearDown(self):
        self.wb.shutdown_previews()
        self.tmp.cleanup()

    def test_material_pack_creates_tileable_pbr_maps_and_png_preview(self):
        result = self.wb.generate_material_pack("graphics-lab", "rock_demo", "rock", 128, 77)
        material_dir = self.projects / "graphics-lab" / "assets" / "materials" / "rock_demo"
        self.assertTrue((material_dir / "base_color.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(128, result["resolution"])
        self.assertTrue(result["tileable"])
        self.assertTrue(result["screenshot_base64"])
        manifest = json.loads((material_dir / "material.json").read_text(encoding="utf-8"))
        self.assertIn("normal", manifest["maps"])
        self.assertTrue((material_dir / "height_16.png").is_file())
        with self.assertRaises(WorkbenchError):
            self.wb.generate_material_pack("graphics-lab", "rock_demo", "rock", 128, 77)

    def test_2d_atlas_and_parallax_background_are_editable(self):
        atlas = self.wb.generate_2d_atlas("graphics-lab", "forest_tiles", "nature", 24, 8)
        self.assertEqual(32, atlas["tile_count"])
        self.assertTrue(atlas["screenshot_base64"])
        atlas_json = json.loads((self.projects / "graphics-lab" / atlas["manifest"]).read_text(encoding="utf-8"))
        self.assertEqual(8, atlas_json["columns"])
        bg = self.wb.generate_2d_background("graphics-lab", "forest_bg", "forest", 1280, 720, 99)
        svg = (self.projects / "graphics-lab" / bg["svg"]).read_text(encoding="utf-8")
        self.assertIn('id="layer-far"', svg)
        self.assertIn('id="layer-mid"', svg)
        self.assertEqual(4, len(bg["layers"]))

    def test_sprite_visual_bounds_are_measured_per_frame_and_verified_against_png(self):
        sprite = self.wb.generate_2d_sprite_sheet("graphics-lab", "pose_metrics", "hero", 64, "stylized", 42, True)
        project = self.projects / "graphics-lab"
        manifest_path = project / sprite["manifest"]
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertTrue(manifest["rendering"]["per_frame_visual_metrics"])
        self.assertTrue(all(isinstance(frame.get("visual_bounds"), list) and len(frame["visual_bounds"]) == 4 for frame in manifest["frames"]))
        self.assertTrue(all(frame["opaque_pixel_count"] > 0 and frame["opaque_coverage_pct"] > 0 for frame in manifest["frames"]))

        audit = self.wb.production_2d_sprite_audit(
            "graphics-lab", sprite["files"]["spritesheet"], 64, 64, expected_frames=24, manifest_path=sprite["manifest"]
        )
        self.assertEqual("passed", audit["frame_geometry"]["status"])
        self.assertEqual(len(manifest["frames"]), audit["frame_geometry"]["checked_frames"])
        self.assertEqual(0, audit["frame_geometry"]["mismatches"])
        temporal = audit["animation_analysis"]
        self.assertTrue(temporal["available"])
        self.assertEqual("nodo.sprite-animation-analysis.v1", temporal["schema"])
        self.assertEqual(set(manifest["animations"]), {item["clip"] for item in temporal["clips"]})
        for clip in temporal["clips"]:
            self.assertEqual(clip["frame_count"], len(clip["centroid_path"]))
            self.assertEqual(max(0, clip["frame_count"] - 1), len(clip["transitions"]))
            self.assertGreater(clip["effective_fps"], 0)
            self.assertIsNotNone(clip["mean_bbox_iou"])
            self.assertIsNotNone(clip["mean_pivot_to_centroid_px"])
        # Every per-frame visual statistic comes from the PNG decoder, not a manifest claim.
        measured = audit["pixel_analysis"]["frames"][0]
        self.assertIn("alpha_centroid", measured)
        self.assertIn("bbox_fill_pct", measured)
        self.assertIn("bbox_aspect_ratio", measured)

        # The audit must detect stale/tampered visual metadata rather than trusting the manifest.
        manifest["frames"][0]["opaque_pixel_count"] += 1
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        tampered = self.wb.production_2d_sprite_audit(
            "graphics-lab", sprite["files"]["spritesheet"], 64, 64, expected_frames=24, manifest_path=sprite["manifest"]
        )
        self.assertEqual("needs_attention", tampered["status"])
        self.assertEqual(1, tampered["frame_geometry"]["mismatches"])
        self.assertIn("frame_geometry_manifest_mismatch", {item["code"] for item in tampered["findings"]})

    def test_2d_autotile_generates_sixteen_cardinal_masks(self):
        result = self.wb.generate_2d_autotile("graphics-lab", "forest_autotile", "nature", 24, 19)
        self.assertEqual(16, result["tile_count"])
        self.assertTrue(result["screenshot_base64"])
        root = self.projects / "graphics-lab"
        manifest = json.loads((root / result["manifest"]).read_text(encoding="utf-8"))
        self.assertEqual({"north": 1, "east": 2, "south": 4, "west": 8}, manifest["mask_bits"])
        self.assertEqual(list(range(16)), [tile["mask"] for tile in manifest["tiles"]])
        self.assertTrue((root / result["texture"]).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

    def test_2d_level_layout_generates_preview_spawn_exit_and_collision_rectangles(self):
        result = self.wb.generate_2d_level_layout("graphics-lab", "forest_level", 48, 24, "forest", 16, 13)
        self.assertGreater(result["platform_count"], 0)
        self.assertGreater(result["collision_rectangle_count"], 0)
        root = self.projects / "graphics-lab"
        manifest = json.loads((root / result["files"]["manifest"]).read_text(encoding="utf-8"))
        self.assertIn("player_spawn", manifest)
        self.assertIn("exit", manifest)
        self.assertTrue((root / result["files"]["preview"]).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual([48, 24], manifest["grid_size_tiles"])
        with self.assertRaises(WorkbenchError):
            self.wb.generate_2d_level_layout("graphics-lab", "bad_level", 10, 24)

    def test_3d_scene_blockout_generates_obj_mtl_and_bounds_manifest(self):
        result = self.wb.generate_3d_scene_blockout("graphics-lab", "city_blockout", "urban", 128, "low", 31)
        root = self.projects / "graphics-lab"
        obj = (root / result["files"]["obj"]).read_text(encoding="utf-8")
        mtl = (root / result["files"]["mtl"]).read_text(encoding="utf-8")
        manifest = json.loads((root / result["manifest"]).read_text(encoding="utf-8"))
        self.assertIn("mtllib scene_blockout.mtl", obj)
        self.assertIn("newmtl building", mtl)
        self.assertGreater(result["object_count"], 1)
        self.assertIn("bounds", manifest["objects"][0])
        self.assertIn("not final production art", manifest["limitations"])

    def test_graphics_pipeline_plan_is_saved_with_phased_quality_gates(self):
        result = self.wb.generate_graphics_pipeline_plan(
            "graphics-lab", "open_world_plan", "game3d",
            "Open world stylized-realistic with dense city, countryside and vehicles.",
            "unreal5", "ultra", "desktop", "cinematic grounded realism",
        )
        plan = result["plan"]
        self.assertEqual(7, len(plan["phases"]))
        self.assertIn("dev_material_texture_generate", plan["recommended_tools"])
        self.assertIn("guarantee of AAA fidelity", plan["limitations"])
        self.assertTrue((self.projects / "graphics-lab" / result["files"]["json"]).is_file())
        with self.assertRaises(WorkbenchError):
            self.wb.generate_graphics_pipeline_plan("graphics-lab", "open_world_plan", "game3d", "Another brief long enough.")

    def test_terrain_heightmap_obj_and_manifest_are_consistent(self):
        result = self.wb.generate_terrain("graphics-lab", "mountain_test", "mountains", 33, 256, 5)
        self.assertEqual(1089, result["vertex_count"])
        self.assertEqual(2048, result["triangle_count"])
        root = self.projects / "graphics-lab"
        obj = (root / result["files"]["mesh"]).read_text(encoding="utf-8")
        self.assertEqual(1089, sum(1 for line in obj.splitlines() if line.startswith("v ")))
        self.assertEqual(2048, sum(1 for line in obj.splitlines() if line.startswith("f ")))
        heightmap = (root / result["files"]["heightmap"]).read_bytes()
        self.assertEqual(16, heightmap[24])
        self.assertTrue(result["screenshot_base64"])

    def test_profile_shader_and_lod_plan_create_artifacts(self):
        profile = self.wb.generate_graphics_profile("graphics-lab", "desktop_high", "godot4", "high", "desktop")
        self.assertTrue((self.projects / "graphics-lab" / profile["files"]["json"]).is_file())
        mobile = self.wb.generate_graphics_profile("graphics-lab", "mobile_low", "godot4", "ultra", "mobile")
        self.assertLessEqual(mobile["profile"]["budget"]["texture_memory_mb"], 1024)
        shader = self.wb.generate_shader_recipe("graphics-lab", "wind_leaf", "foliage_wind")
        shader_source = (self.projects / "graphics-lab" / shader["file"]).read_text(encoding="utf-8")
        self.assertIn("shader_type spatial", shader_source)
        model = self.wb.generate_3d_model("graphics-lab", "LodRobot", "robot", quality="draft")
        lod = self.wb.model_lod_plan("graphics-lab", model["file"], "desktop")
        self.assertEqual(4, len(lod["levels"]))
        self.assertTrue((self.projects / "graphics-lab" / lod["file"]).is_file())
        self.assertTrue(lod["collision_proxy"]["not_generated"])

    def test_graphics_audit_and_quality_gate_include_assets(self):
        self.wb.generate_material_pack("graphics-lab", "concrete_a", "concrete", 128, 3)
        report = self.wb.audit_graphics_assets("graphics-lab")
        self.assertGreaterEqual(report["asset_count"], 5)
        self.assertGreater(report["texture_bytes"], 0)
        self.assertIn("On-disk compressed bytes", report["budgets"]["warning"])
        audit = self.wb.audit_project("graphics-lab")
        self.assertIn("graphics_report", audit)
        gate = self.wb.quality_gate("graphics-lab")
        self.assertIn("graphics_assets", gate)

    def test_specialized_graphics_prompt_contains_realistic_constraints(self):
        prompt = self.wb.generate_graphics_prompt("environment3d", "Ciudad abierta con edificios, vegetación y tránsito.", "unreal5", "ultra", "desktop", "cinematic")
        self.assertIn("PBR", prompt["prompt"])
        self.assertIn("Do not claim GTA V/VI", prompt["prompt"])
        self.assertIn("dev_terrain_generate", prompt["recommended_tools"])
        self.assertIn("dev_3d_scene_blockout_generate", prompt["recommended_tools"])
        two_d_prompt = self.wb.generate_graphics_prompt("game2d", "Plataformas con biomas y checkpoints.", "godot4")
        self.assertIn("dev_2d_level_layout_generate", two_d_prompt["recommended_tools"])
        base_prompt = self.wb.build_prompt("game3d", "Crear un juego de exploración con una ciudad modular.")
        self.assertIn("Game Graphics Lab", base_prompt["prompt"])

    def test_2d_sprite_sheet_exports_animation_manifest_and_normal_map(self):
        result = self.wb.generate_2d_sprite_sheet("graphics-lab", "hero_walk", "hero", 64, "stylized", 42, True)
        root = self.projects / "graphics-lab"
        sheet = (root / result["files"]["spritesheet"]).read_bytes()
        normal = (root / result["files"]["normal_map"]).read_bytes()
        manifest = json.loads((root / result["manifest"]).read_text(encoding="utf-8"))
        self.assertTrue(sheet.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertTrue(normal.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(17, result["frame_count"])
        self.assertEqual({"idle", "run", "jump", "attack"}, set(manifest["animations"]))
        self.assertTrue(all("pivot" in frame and "hitbox" in frame for frame in manifest["frames"]))

    def test_2d_playability_audit_uses_generated_level_manifest(self):
        level = self.wb.generate_2d_level_layout("graphics-lab", "audit_level", 48, 24, "forest", 16, 17)
        audit = self.wb.audit_2d_level_playability("graphics-lab", level["files"]["manifest"])
        self.assertEqual("nodo.graphics.2d-playability-audit.v1", audit["schema"])
        self.assertTrue(audit["exit_reachable_heuristic"])
        self.assertGreaterEqual(audit["surface_count"], level["platform_count"])
        self.assertIn("heuristic", audit["method"])

    def test_3d_prop_forge_obj_is_inspectable_and_manifest_has_independent_colliders(self):
        prop = self.wb.generate_3d_prop_forge("graphics-lab", "drone_prop", "robot_drone", "hero", 19)
        inspected = self.wb.inspect_3d_mesh("graphics-lab", prop["files"]["obj"])
        root = self.projects / "graphics-lab"
        manifest = json.loads((root / prop["manifest"]).read_text(encoding="utf-8"))
        colliders = json.loads((root / prop["files"]["collisions"]).read_text(encoding="utf-8"))
        self.assertEqual("passed", inspected["status"])
        self.assertGreater(inspected["triangles"], 100)
        self.assertGreaterEqual(manifest["object_count"], 5)
        self.assertTrue(colliders["proxies"])
        obj_text = (root / prop["files"]["obj"]).read_text(encoding="utf-8")
        self.assertIn("\nvn ", obj_text)
        self.assertRegex(obj_text, r"(?m)^f [0-9]+/[0-9]+/[0-9]+")
        self.assertIn("vt ", obj_text)
        self.assertTrue(manifest["uv_export"]["generated"])
        self.assertTrue(manifest["normal_export"]["generated"])
        self.assertGreater(prop["normal_count"], 0)
        self.assertEqual(100.0, inspected["source_normal_coverage_pct"])
        self.assertEqual(0, inspected["source_zero_normal_vectors"])
        self.assertEqual(0, inspected["source_non_unit_normal_vectors"])
        self.assertTrue(any(item.get("normal_mode") == "cylinder" for item in manifest["objects"]))
        self.assertTrue(any(item.get("normal_mode") == "smooth" for item in manifest["objects"]))
        audit = self.wb.model_quality_audit("graphics-lab", prop["files"]["obj"])
        self.assertNotIn("missing_vertex_normals", {item["code"] for item in audit["findings"]})

    def test_obj_mtl_libraries_are_resolved_and_missing_or_escaping_refs_are_reported(self):
        prop = self.wb.generate_3d_prop_forge("graphics-lab", "mtl_audit", "sci_fi_crate", "draft", 73)
        root = self.projects / "graphics-lab"
        obj_path = root / prop["files"]["obj"]
        mtl_path = root / prop["files"]["mtl"]

        inspected = self.wb.inspect_3d_mesh("graphics-lab", prop["files"]["obj"])
        self.assertGreater(inspected["materials"], 0)
        self.assertEqual([], inspected["missing_obj_material_refs"])
        self.assertNotIn("no_materials", {item["code"] for item in self.wb.model_quality_audit("graphics-lab", prop["files"]["obj"])["findings"]})

        original_obj = obj_path.read_text(encoding="utf-8")
        obj_path.write_text(original_obj + "\nusemtl material_that_does_not_exist\n", encoding="utf-8")
        unresolved = self.wb.inspect_3d_mesh("graphics-lab", prop["files"]["obj"])
        self.assertIn("material_that_does_not_exist", unresolved["missing_obj_material_refs"])
        unresolved_audit = self.wb.model_quality_audit("graphics-lab", prop["files"]["obj"])
        self.assertIn("missing_obj_material_reference", {item["code"] for item in unresolved_audit["findings"]})

        # A relative traversal must not be followed, even if a matching MTL
        # exists next to the project directory. This remains a missing ref.
        obj_path.write_text(original_obj.replace("mtllib prop.mtl", "mtllib ../outside.mtl"), encoding="utf-8")
        (root / "outside.mtl").write_text(mtl_path.read_text(encoding="utf-8"), encoding="utf-8")
        escaped = self.wb.inspect_3d_mesh("graphics-lab", prop["files"]["obj"])
        self.assertEqual(0, escaped["materials"])
        self.assertTrue(escaped["missing_obj_material_refs"])

        # Symlinked material files are also rejected before resolving the link.
        linked_mtl = mtl_path.with_name("linked.mtl")
        external_target = root / "outside_link_target.mtl"
        external_target.write_text(mtl_path.read_text(encoding="utf-8"), encoding="utf-8")
        try:
            linked_mtl.symlink_to(external_target)
        except (OSError, NotImplementedError):
            self.skipTest("This platform does not permit creating file symlinks.")
        obj_path.write_text(original_obj.replace("mtllib prop.mtl", "mtllib linked.mtl"), encoding="utf-8")
        symlinked = self.wb.inspect_3d_mesh("graphics-lab", prop["files"]["obj"])
        self.assertEqual(0, symlinked["materials"])
        self.assertTrue(symlinked["missing_obj_material_refs"])

    def test_all_procedural_prop_exports_have_complete_valid_normals(self):
        prop_types = (
            "sci_fi_crate", "barrel", "street_lamp", "pine_tree", "broadleaf_tree",
            "rock_cluster", "fantasy_arch", "energy_crystal", "robot_drone",
        )
        observed_normal_modes = set()
        for index, prop_type in enumerate(prop_types):
            result = self.wb.generate_3d_prop_forge("graphics-lab", f"normals_{index}", prop_type, "draft", 20261215 + index)
            inspected = self.wb.inspect_3d_mesh("graphics-lab", result["files"]["obj"])
            audit = self.wb.model_quality_audit("graphics-lab", result["files"]["obj"])
            root = self.projects / "graphics-lab"
            manifest = json.loads((root / result["manifest"]).read_text(encoding="utf-8"))
            observed_normal_modes.update(item.get("normal_mode") for item in manifest["objects"])
            self.assertGreater(result["normal_count"], 0, prop_type)
            self.assertEqual(100.0, inspected["source_normal_coverage_pct"], prop_type)
            self.assertEqual(0, inspected["source_zero_normal_vectors"], prop_type)
            self.assertEqual(0, inspected["source_non_unit_normal_vectors"], prop_type)
            self.assertEqual(0, inspected["boundary_edges"], prop_type)
            self.assertEqual(0, inspected["nonmanifold_edges"], prop_type)
            self.assertEqual(0, inspected["inconsistent_winding_edges"], prop_type)
            self.assertNotIn("missing_vertex_normals", {item["code"] for item in audit["findings"]}, prop_type)
            self.assertGreater(inspected["materials"], 0, prop_type)
            self.assertEqual([], inspected["missing_obj_material_refs"], prop_type)
            self.assertNotIn("no_materials", {item["code"] for item in audit["findings"]}, prop_type)
        self.assertTrue({"flat", "smooth", "cylinder"}.issubset(observed_normal_modes))

    def test_all_procedural_props_have_uvs_and_outward_signed_winding(self):
        prop_types = (
            "sci_fi_crate", "barrel", "street_lamp", "pine_tree", "broadleaf_tree",
            "rock_cluster", "fantasy_arch", "energy_crystal", "robot_drone",
        )
        root = self.projects / "graphics-lab"
        for index, prop_type in enumerate(prop_types):
            result = self.wb.generate_3d_prop_forge("graphics-lab", f"uv_winding_{index}", prop_type, "draft", 4810 + index)
            obj_path = root / result["files"]["obj"]
            manifest = json.loads((root / result["manifest"]).read_text(encoding="utf-8"))
            lines = obj_path.read_text(encoding="utf-8").splitlines()
            vertices = [tuple(map(float, line.split()[1:4])) for line in lines if line.startswith("v ")]
            uvs = [tuple(map(float, line.split()[1:3])) for line in lines if line.startswith("vt ")]
            face_lines = [line.split()[1:] for line in lines if line.startswith("f ")]
            self.assertEqual(result["uv_count"], len(uvs), prop_type)
            self.assertEqual(result["face_count"], len(face_lines), prop_type)
            self.assertEqual(sum(len(face) for face in face_lines), len(uvs), prop_type)
            self.assertTrue(all(all(len(token.split("/")) == 3 and token.split("/")[1] for token in face) for face in face_lines), prop_type)
            uv_manifest = manifest["uv_export"]
            self.assertTrue(uv_manifest["generated"], prop_type)
            self.assertEqual(len(face_lines), uv_manifest["chart_count"], prop_type)
            # Every polygon has a unique, inset atlas tile; face bboxes may not overlap.
            grid_cols = max(1, __import__("math").ceil(len(face_lines) ** 0.5))
            grid_rows = max(1, __import__("math").ceil(len(face_lines) / grid_cols))
            for face_index, tokens in enumerate(face_lines):
                uv_points = [uvs[int(token.split("/")[1]) - 1] for token in tokens]
                col, row = face_index % grid_cols, face_index // grid_cols
                u0, u1 = col / grid_cols, (col + 1) / grid_cols
                v0, v1 = 1 - (row + 1) / grid_rows, 1 - row / grid_rows
                self.assertTrue(all(u0 < uv[0] < u1 and v0 < uv[1] < v1 for uv in uv_points), (prop_type, face_index))
            # Each generated primitive is closed. Positive signed volume verifies outward winding.
            for component in manifest["objects"]:
                start = int(component["face_start"])
                stop = start + int(component["face_count"])
                volume = 0.0
                for face_tokens in face_lines[start:stop]:
                    indices = [int(token.split("/")[0]) - 1 for token in face_tokens]
                    p0 = vertices[indices[0]]
                    for tri in range(1, len(indices) - 1):
                        p1, p2 = vertices[indices[tri]], vertices[indices[tri + 1]]
                        cross = (p1[1]*p2[2]-p1[2]*p2[1], p1[2]*p2[0]-p1[0]*p2[2], p1[0]*p2[1]-p1[1]*p2[0])
                        volume += (p0[0]*cross[0] + p0[1]*cross[1] + p0[2]*cross[2]) / 6.0
                self.assertGreater(volume, 1e-9, (prop_type, component["name"], volume))

    def test_3d_rig_blueprint_and_world_partition_are_bounded(self):
        rig = self.wb.generate_3d_rig_blueprint("graphics-lab", "hero_rig", "humanoid", "advanced")
        world = self.wb.generate_3d_world_partition_plan("graphics-lab", "open_world", 2048, 256, "desktop", "high")
        rig_data = json.loads((self.projects / "graphics-lab" / rig["file"]).read_text(encoding="utf-8"))
        world_data = json.loads((self.projects / "graphics-lab" / world["file"]).read_text(encoding="utf-8"))
        self.assertGreaterEqual(rig["bone_count"], 18)
        self.assertIn("animation_clips", rig_data)
        self.assertIn("IK solver data", rig_data["limitations"])
        self.assertEqual(64, world["cell_count"])
        self.assertEqual(64, len(world_data["cells"]))
        self.assertIn("no runtime streaming system", world_data["limitations"].lower())

    def test_graphics_budget_plan_is_a_heuristic_and_matches_target_frame_time(self):
        budget = self.wb.generate_graphics_budget_plan("graphics-lab", "desktop_budget", "game3d", "desktop", "ultra", 60)
        self.assertEqual(60, budget["target_fps"])
        self.assertGreater(budget["frame_time_ms"], 16.0)
        self.assertIn("Heuristic", budget["limitations"])
        self.assertTrue((self.projects / "graphics-lab" / budget["file"]).is_file())

    def test_blob_autotile_has_47_valid_masks_and_manifest(self):
        result = self.wb.generate_2d_blob_autotile("graphics-lab", "blob_47", "ice", 24, 71)
        self.assertEqual(47, result["variant_count"])
        root = self.projects / "graphics-lab"
        manifest = json.loads((root / result["manifest"]).read_text(encoding="utf-8"))
        self.assertEqual(47, manifest["variant_count"])
        self.assertIn("A diagonal is valid only", manifest["diagonal_rule"])
        self.assertTrue((root / result["texture"]).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

    def test_style_bible_is_written_as_json_and_markdown(self):
        result = self.wb.generate_graphics_style_bible("graphics-lab", "art_direction", "hybrid", "grounded_realism", "action", "unreal5", "desktop")
        root = self.projects / "graphics-lab"
        self.assertTrue((root / result["files"]["json"]).is_file())
        self.assertTrue((root / result["files"]["markdown"]).is_file())
        data = json.loads((root / result["files"]["json"]).read_text(encoding="utf-8"))
        self.assertIn("palette", data)
        self.assertGreaterEqual(len(data["quality_gates"]), 6)

    def test_conservative_obj_repair_preserves_source_and_inspection(self):
        source = self.projects / "graphics-lab" / "assets" / "3d" / "repair_me.obj"
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text("o test\nv 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 0\nf 1 2 3\nf 4 2 3\nf 1 1 2\n", encoding="utf-8")
        original = source.read_bytes()
        result = self.wb.repair_3d_obj_mesh("graphics-lab", "assets/3d/repair_me.obj", 0.0001)
        self.assertEqual(original, source.read_bytes())
        self.assertTrue(result["original_preserved"])
        self.assertGreaterEqual(result["welded_vertices"], 1)
        self.assertGreaterEqual(result["removed_degenerate_triangles"], 1)
        inspected = self.wb.inspect_3d_mesh("graphics-lab", result["output"])
        self.assertEqual("passed_with_warnings", inspected["status"])
        self.assertGreater(inspected["boundary_edges"], 0)

    def test_obj_repair_preserves_uv_normals_materials_and_polygon_faces(self):
        source = self.projects / "graphics-lab" / "assets" / "3d" / "preserve_me.obj"
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text("\n".join([
            "mtllib materials.mtl",
            "o textured_prop",
            "v 0 0 0", "v 1 0 0", "v 1 1 0", "v 0 0 0", "v 0 1 0",
            "v 0 0 1", "v 1 0 1", "v 1 1 1", "v 0 1 1",
            "vt 0 0", "vt 1 0", "vt 1 1", "vt 0.25 0.25",
            "vn 0 0 1",
            "usemtl painted_metal",
            "s 1",
            "f 1/1/1 2/2/1 3/3/1",
            "f 4/4/1 2/2/1 5/3/1",  # shared position, distinct UV seam remains
            "f 1/1/1 1/4/1 2/2/1",  # collapses after weld
            "g rear_panel",
            "f -4/-4/-1 -3/-3/-1 -2/-2/-1 -1/-1/-1",  # separate quad, negative OBJ indices
            "",
        ]), encoding="utf-8")
        original = source.read_bytes()
        result = self.wb.repair_3d_obj_mesh("graphics-lab", "assets/3d/preserve_me.obj", 0.0001)
        self.assertEqual(original, source.read_bytes())
        output = self.projects / "graphics-lab" / result["output"]
        text = output.read_text(encoding="utf-8")
        self.assertIn("mtllib materials.mtl", text)
        self.assertIn("usemtl painted_metal", text)
        self.assertIn("g rear_panel", text)
        self.assertEqual(4, text.count("vt "))
        self.assertEqual(1, text.count("vn "))
        self.assertIn("1/1/1", text)
        self.assertIn("/4/1", text)
        self.assertTrue(result["original_preserved"])
        self.assertEqual(4, result["preserved_uv_records"])
        self.assertEqual(1, result["preserved_normal_records"])
        self.assertGreaterEqual(result["quality_delta"]["degenerate_triangles_removed"], 1)
        self.assertEqual("needs_attention", result["post_write_verification"]["status"])
        self.assertGreater(result["post_write_verification"]["inconsistent_winding_edges"], 0)
        inspected = self.wb.inspect_3d_mesh("graphics-lab", result["output"])
        self.assertEqual("needs_attention", inspected["status"])

    def test_tiled_map_package_has_importable_layers_and_collision_objects(self):
        result = self.wb.generate_2d_tiled_map_package("graphics-lab", "tiled_forest", 48, 24, "forest", 16, 89, "easy")
        root = self.projects / "graphics-lab"
        data = json.loads((root / result["tilemap"]).read_text(encoding="utf-8"))
        names = {layer["name"] for layer in data["layers"]}
        self.assertEqual({"Ground", "Decoration", "Collision", "Gameplay"}, names)
        collision_layer = next(layer for layer in data["layers"] if layer["name"] == "Collision")
        gameplay_layer = next(layer for layer in data["layers"] if layer["name"] == "Gameplay")
        self.assertGreater(len(collision_layer["objects"]), 0)
        self.assertTrue(any(item["type"] == "spawn" for item in gameplay_layer["objects"]))
        self.assertTrue(any(item["type"] == "exit" for item in gameplay_layer["objects"]))
        self.assertTrue((root / result["preview"]).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(result["collision_rectangle_count"], 0)
        audit = self.wb.audit_2d_level_playability("graphics-lab", result["manifest"])
        self.assertEqual("nodo.graphics.2d-playability-audit.v1", audit["schema"])
        self.assertIsNotNone(audit["exit_surface"])
        self.assertTrue(audit["exit_reachable_heuristic"])

    def test_uv_projection_creates_preview_and_new_obj_without_changing_source(self):
        prop = self.wb.generate_3d_prop_forge("graphics-lab", "uv_crate", "sci_fi_crate", "standard", 22)
        root = self.projects / "graphics-lab"
        source = root / prop["files"]["obj"]
        original = source.read_bytes()
        result = self.wb.generate_3d_uv_projection("graphics-lab", "crate_uv", prop["files"]["obj"], "box", 1.0, 256)
        self.assertEqual(original, source.read_bytes())
        out = (root / result["output"]).read_text(encoding="utf-8")
        self.assertIn("vt ", out)
        self.assertIn("f ", out)
        self.assertTrue((root / result["uv_preview"]).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(result["uv_coordinate_count"], 0)

    def test_graphics_release_gate_reports_evidence_not_shipping_approval(self):
        self.wb.generate_graphics_style_bible("graphics-lab", "release_style", "game2d", "pixel_art", "platformer", "godot4", "desktop")
        self.wb.generate_graphics_pipeline_plan("graphics-lab", "release_plan", "game2d", "A side-scrolling platform game with readable pixel art.", "godot4")
        self.wb.generate_2d_tiled_map_package("graphics-lab", "release_map", 40, 20, "dungeon", 16, 5, "normal")
        self.wb.generate_2d_sprite_sheet("graphics-lab", "release_hero", "hero", 48, "pixel_art", 13, False)
        level = self.wb.generate_2d_level_layout("graphics-lab", "release_playability", 40, 20, "dungeon", 16, 6)
        self.wb.audit_2d_level_playability("graphics-lab", level["files"]["manifest"])
        (self.projects / "graphics-lab" / "project.godot").write_text("; Godot project marker for release-gate fixture\n", encoding="utf-8")
        report = self.wb.graphics_release_gate("graphics-lab", "game2d", "godot4", "desktop")
        self.assertEqual("ready_for_engine_review", report["status"])
        self.assertEqual(report["total_checks"], report["passed_checks"])
        self.assertIn("not shipping approval", report["limitations"].lower())

    def test_sprite_supersampling_and_pixel_art_resolution_are_explicit(self):
        smooth = self.wb.generate_2d_sprite_sheet("graphics-lab", "smooth_sprite", "hero", 64, "stylized", 42, True)
        pixel = self.wb.generate_2d_sprite_sheet("graphics-lab", "pixel_sprite", "robot", 64, "pixel_art", 42, True)
        self.assertEqual(2, smooth["rendering"]["supersampling"])
        self.assertTrue(smooth["rendering"]["antialiasing"])
        self.assertEqual(1, pixel["rendering"]["supersampling"])
        self.assertFalse(pixel["rendering"]["antialiasing"])
        smooth_manifest = json.loads((self.projects / "graphics-lab" / smooth["manifest"]).read_text(encoding="utf-8"))
        self.assertTrue(smooth_manifest["rendering"]["normal_map_matches_exported_alpha"])
        self.assertEqual([384, 256], smooth_manifest["sheet_size"])

    def test_custom_model_supports_curved_tube_geometry(self):
        parts = [
            {"name": "Core", "primitive": "sphere", "position": [0, 0, 0], "scale": [0.45, 0.45, 0.45], "color": [0.18, 0.42, 0.72]},
            {"name": "Cable", "primitive": "tube", "position": [0, 0, 0], "scale": [1, 1, 1],
             "points": [[0, 0, 0], [0.35, 0.3, 0.05], [0.7, 0.18, 0.24], [0.9, 0.42, 0.3]], "radius": 0.04,
             "color": [0.92, 0.42, 0.08]},
        ]
        result = self.wb.generate_3d_model("graphics-lab", "CableBot", "custom", parts=parts, quality="balanced", animation="none")
        inspection = self.wb.inspect_3d_mesh("graphics-lab", result["file"])
        self.assertEqual("passed", inspection["status"])
        self.assertGreater(inspection["triangles"], 100)
        from nodo_edge.scene_studio import _read_glb
        document, _binary = _read_glb(self.projects / "graphics-lab" / result["file"])
        node_names = {node["name"] for node in document["nodes"]}
        self.assertIn("Cable", node_names)

    def test_graphics_release_gate_checks_real_asset_structure(self):
        self.wb.generate_2d_tiled_map_package("graphics-lab", "integrity_map", 32, 16, "forest", 16, 19, "normal")
        self.wb.generate_2d_sprite_sheet("graphics-lab", "integrity_sprite", "wizard", 64, "stylized", 20, True)
        self.wb.generate_3d_model("graphics-lab", "integrity_robot", "robot", "stylized", "idle", quality="draft")
        self.wb.generate_material_pack("graphics-lab", "integrity_metal", "metal", 128, 21)
        gate = self.wb.graphics_release_gate("graphics-lab", "hybrid", "generic", "desktop")
        checks = {item["code"]: item for item in gate["checks"]}
        for code in ("2d_tilemap_integrity", "2d_sprite_integrity", "3d_mesh_integrity", "pbr_integrity"):
            self.assertTrue(checks[code]["passed"], checks[code]["detail"])
        self.assertEqual(1, gate["inventory"]["valid_tilemaps"])
        self.assertEqual(1, gate["inventory"]["valid_sprite_manifests"])
        self.assertEqual(1, gate["inventory"]["valid_mesh_files"])
        self.assertEqual(1, gate["inventory"]["valid_pbr_manifests"])


if __name__ == "__main__":
    unittest.main()
