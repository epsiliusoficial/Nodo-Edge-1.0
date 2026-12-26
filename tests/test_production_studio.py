import json
import zipfile
from pathlib import Path

import pytest

from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.security import Policy
from nodo_edge.tools import TOOL_DEFINITIONS


def _project(tmp_path: Path, project_type: str = "game3d") -> DevelopmentWorkbench:
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("studio_demo", project_type, "Production Studio test fixture")
    return wb


def test_animation_pipeline_builds_valid_godot_spriteframes(tmp_path):
    wb = _project(tmp_path, "game2d")
    sprite = wb.generate_2d_sprite_sheet("studio_demo", "hero_sheet", "hero", 48, "stylized", 7, True)
    result = wb.production_2d_animation_generate(
        "studio_demo", "hero_anim", sprite["files"]["spritesheet"], 48, 48,
        [{"name": "idle", "start_frame": 0, "frame_count": 4, "fps": 8, "loop": True},
         {"name": "run", "start_frame": 4, "frame_count": 6, "fps": 12, "loop": True, "easing": "ease_in_out"}],
        "godot4", 10,
    )
    assert result["animation_count"] == 2
    project = wb._project("studio_demo")
    manifest = json.loads((project / result["manifest"]).read_text(encoding="utf-8"))
    assert manifest["total_frames"] >= 10
    script = (project / result["godot_script"]).read_text(encoding="utf-8")
    assert "SpriteFrames.new()" in script and "AtlasTexture.new()" in script


def test_animation_pipeline_rejects_frame_overflow(tmp_path):
    wb = _project(tmp_path, "game2d")
    sprite = wb.generate_2d_sprite_sheet("studio_demo", "hero_sheet", "hero", 48, "stylized", 7, True)
    with pytest.raises(WorkbenchError):
        wb.production_2d_animation_generate("studio_demo", "bad_anim", sprite["files"]["spritesheet"], 48, 48,
            [{"name": "idle", "start_frame": 0, "frame_count": 999}], "generic", 12)


def test_rig_pipeline_exports_blender_and_godot_starters(tmp_path):
    wb = _project(tmp_path)
    rig = wb.generate_3d_rig_blueprint("studio_demo", "hero_rig", "humanoid", "standard")
    result = wb.production_3d_rig_export("studio_demo", "hero_rig_pipeline", rig["file"], ["blender", "godot4"])
    project = wb._project("studio_demo")
    assert result["bone_count"] > 10
    assert (project / "assets/3d/hero_rig_pipeline/rig_pipeline/create_blender_armature.py").is_file()
    assert (project / "assets/3d/hero_rig_pipeline/rig_pipeline/godot_skeleton_builder.gd").is_file()
    assert result["weights_generated"] is False


def test_lighting_and_material_suite_generate_files(tmp_path):
    wb = _project(tmp_path)
    light = wb.production_lighting_plan("studio_demo", "sunset_setup", "sunset", "godot4", "high")
    mats = wb.production_material_suite("studio_demo", "forest_surface_suite", ["grass", "rock", "wood"], 128, 9)
    project = wb._project("studio_demo")
    assert (project / light["manifest"]).is_file()
    assert (project / mats["manifest"]).is_file()
    assert mats["material_count"] == 3


def test_dialogue_graph_and_cinematic_delivery(tmp_path):
    wb = _project(tmp_path)
    wb.storyboard_generate("studio_demo", "forest_story", "Forest Signal", "A cartographer follows a mysterious signal through an ancient forest.", "hybrid", "cinematic_realism", "adventure", 30, 4, False)
    dialogue = wb.story_dialogue_graph_generate("studio_demo", "forest_story", "start", [
        {"id": "start", "speaker": "Mara", "text": "Did you hear that?", "choices": [{"text": "Follow the sound", "target": "follow"}]},
        {"id": "follow", "speaker": "Narrator", "text": "The trees open into a clearing."},
    ], "en-US")
    delivery = wb.cinematic_delivery_generate("studio_demo", "forest_story", "blender", "1920x1080", 24, 48000)
    project = wb._project("studio_demo")
    assert dialogue["node_count"] == 2
    assert (project / dialogue["subtitles"]).is_file()
    assert delivery["shot_count"] == 4
    assert delivery["rendered_video"] is False
    assert (project / delivery["edl"]).is_file()


def test_mod_staging_rejects_zip_path_traversal(tmp_path):
    wb = _project(tmp_path)
    mod_root = wb._project("studio_demo") / "mods" / "_unsafe"
    mod_root.mkdir(parents=True)
    archive = wb._project("studio_demo") / "mods" / "unsafe.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.txt", "bad")
    with pytest.raises(WorkbenchError):
        wb.mod_safe_install_stage("studio_demo", "mods/unsafe.zip", "generic")


def test_3d_production_blueprint_has_phased_acceptance(tmp_path):
    wb = _project(tmp_path)
    result = wb.production_3d_blueprint("studio_demo", "frontier", "A stylized-realistic open world forest outpost with hero props and modular buildings.", "unreal5", "desktop", "cinematic")
    project = wb._project("studio_demo")
    data = json.loads((project / result["manifest"]).read_text(encoding="utf-8"))
    assert len(data["phases"]) == 8
    assert any("skin_weights" in phase["outputs"] for phase in data["phases"])
    assert (project / result["prompt"]).is_file()


def test_2d_atlas_layout_creates_deterministic_multi_page_manifest(tmp_path):
    wb = _project(tmp_path, "game2d")
    result = wb.production_2d_atlas_layout("studio_demo", "hero_atlas", [
        {"id": "hero", "width": 128, "height": 128},
        {"id": "tree", "width": 100, "height": 200},
        {"id": "icon", "width": 32, "height": 32},
    ], 256, 4)
    project = wb._project("studio_demo")
    manifest = json.loads((project / result["manifest"]).read_text(encoding="utf-8"))
    assert result["item_count"] == 3
    assert manifest["page_count"] >= 1
    assert manifest["packing"].startswith("deterministic shelf")
    assert manifest["limitations"].startswith("Produces placement metadata")


def test_sprite_sheet_audit_checks_grid_and_expected_frames(tmp_path):
    wb = _project(tmp_path, "game2d")
    sprite = wb.generate_2d_sprite_sheet("studio_demo", "hero_sheet", "hero", 48, "stylized", 7, True)
    result = wb.production_2d_sprite_audit("studio_demo", sprite["files"]["spritesheet"], 48, 48, expected_frames=24)
    assert result["frame_count"] == 24
    with pytest.raises(WorkbenchError):
        wb.production_2d_sprite_audit("studio_demo", sprite["files"]["spritesheet"], 48, 48, expected_frames=8)


def test_animation_godot_script_has_unique_atlas_variables(tmp_path):
    wb = _project(tmp_path, "game2d")
    sprite = wb.generate_2d_sprite_sheet("studio_demo", "hero_sheet", "hero", 48, "stylized", 7, True)
    result = wb.production_2d_animation_generate("studio_demo", "hero_anim", sprite["files"]["spritesheet"], 48, 48,
        [{"name": "idle", "start_frame": 0, "frame_count": 4, "fps": 8, "loop": True}], "godot4", 8)
    project = wb._project("studio_demo")
    script = (project / result["godot_script"]).read_text(encoding="utf-8")
    assert "var atlas_0_0" in script and "var atlas_0_3" in script
    assert script.count("var atlas_") == 4


