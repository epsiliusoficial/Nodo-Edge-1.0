"""Real local asset-generation tests.

These tests call NODO's actual procedural generators in fresh temporary project
folders, then reopen the written PNG/GLB artifacts and render the GLB locally.
They do not use fixture assets, mocked generators, external engines or claim AAA art.
"""
from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

from nodo_edge.graphics_lab import generate_2d_atlas, generate_2d_sprite_sheet
from nodo_edge.scene_studio import generate_model, inspect_asset, load_asset_mesh, render_asset, _read_glb, _character_parts


def _png_dimensions(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert len(data) > 45 and data[-8:-4] == b"IEND"
    width, height = struct.unpack(">II", data[16:24])
    offset = 8
    saw_iend = False
    while offset + 12 <= len(data):
        length = struct.unpack(">I", data[offset:offset + 4])[0]
        kind = data[offset + 4:offset + 8]
        chunk_end = offset + 12 + length
        assert chunk_end <= len(data)
        chunk_data = data[offset + 8:offset + 8 + length]
        declared_crc = struct.unpack(">I", data[offset + 8 + length:chunk_end])[0]
        assert zlib.crc32(kind + chunk_data) & 0xFFFFFFFF == declared_crc
        offset = chunk_end
        if kind == b"IEND":
            saw_iend = True
            break
    assert saw_iend and offset == len(data)
    return width, height


def test_real_2d_spritesheet_and_atlas_are_written_and_reopened(tmp_path: Path):
    project = tmp_path / "real-2d-project"
    project.mkdir()

    sprites = generate_2d_sprite_sheet(
        project, "e2e_robot", character_type="robot", frame_size=48,
        style="stylized", seed=20261212, include_normal_map=True,
    )
    sprite_path = project / sprites["files"]["spritesheet"]
    normal_path = project / sprites["files"]["normal_map"]
    manifest_path = project / sprites["manifest"]

    assert sprites["created"] is True
    assert sprite_path.is_file() and normal_path.is_file() and manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert _png_dimensions(sprite_path) == tuple(manifest["sheet_size"])
    assert _png_dimensions(normal_path) == tuple(manifest["sheet_size"])
    assert len(manifest["frames"]) == 17
    assert sum(item["frames"] for item in manifest["animations"].values()) == 17

    atlas = generate_2d_atlas(project, "e2e_tiles", theme="nature", tile_size=16, seed=99)
    atlas_png = project / atlas["texture"]
    atlas_manifest = project / atlas["manifest"]
    assert atlas_png.is_file() and atlas_manifest.is_file()
    atlas_data = json.loads(atlas_manifest.read_text(encoding="utf-8"))
    assert _png_dimensions(atlas_png) == tuple(atlas_data["atlas_size"])
    assert len(atlas_data["tiles"]) == atlas["tile_count"]


def test_real_3d_model_glb_is_written_reopened_inspected_and_rendered(tmp_path: Path):
    project = tmp_path / "real-3d-project"
    project.mkdir()

    hero = generate_model(
        project, "e2e-project", "NODO_Dog_Hero", archetype="mascot_dog",
        style="stylized", animation="walk", quality="hero",
    )
    model_path = project / hero["file"]
    preview_path = project / hero["preview_file"]
    analysis_path = project / hero["analysis_file"]

    assert model_path.is_file() and model_path.stat().st_size > 1024
    assert preview_path.is_file() and preview_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert analysis_path.is_file() and analysis_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert hero["geometry_profile"]["organic_surface_resolution"] == 68
    assert hero["geometry_profile"]["animation_pivots"]["count"] == 8

    inspected = inspect_asset(model_path)
    assert inspected["vertices"] > 60_000
    assert inspected["triangles"] > 110_000
    assert inspected["materials"] > 0
    assert inspected["animation_count"] == 1
    assert inspected["invalid_normal_vectors"] == 0
    assert inspected["missing_uv_primitives"] == 0
    assert inspected["boundary_edges"] == 0
    assert inspected["nonmanifold_edges"] == 0
    assert inspected["degenerate_triangles"] == 0

    # Verify the GLB contains real transform parents at the dog joints, not only
    # rotations around each mesh's own midpoint. The preview loader evaluates the
    # same exported hierarchy and animation clip.
    document, _binary = _read_glb(model_path)
    node_indices = {node.get("name"): index for index, node in enumerate(document["nodes"])}
    joint_index = node_indices["Front_leg_1_Joint"]
    joint_node = document["nodes"][joint_index]
    assert len(joint_node.get("children", [])) == 1
    child_index = joint_node["children"][0]
    assert document["nodes"][child_index]["name"] == "Front_leg_1"
    assert child_index not in document["scenes"][0]["nodes"]
    raw_animation_targets = [channel["target"]["node"] for channel in document["animations"][0]["channels"]]
    animation_targets = set(raw_animation_targets)
    assert joint_index in animation_targets
    assert len(raw_animation_targets) == len(animation_targets)

    def component_center(animation_time: float):
        vertices, faces, _normals = load_asset_mesh(model_path, animation_time)
        selected = {index for face in faces if face[4] == "Front_leg_1" for index in face[:3]}
        assert selected
        return tuple(sum(vertices[index][axis] for index in selected) / len(selected) for axis in range(3))

    pose_a = component_center(0.2)
    pose_b = component_center(1.8)
    assert sum((pose_a[axis] - pose_b[axis]) ** 2 for axis in range(3)) ** 0.5 > 0.04

    rerender = render_asset(model_path, overlays={"wireframe": False, "normals": False}, width=320, height=320)
    assert rerender["image_base64"]
    assert rerender["width"] == 320 and rerender["height"] == 320


def test_sprite_seed_changes_visual_but_remains_reproducible(tmp_path: Path):
    project = tmp_path / "seeded-sprites"
    project.mkdir()
    first = generate_2d_sprite_sheet(project, "seed_a", character_type="fox", frame_size=48, style="stylized", seed=1337)
    repeat = generate_2d_sprite_sheet(project, "seed_b", character_type="fox", frame_size=48, style="stylized", seed=1337)
    variant = generate_2d_sprite_sheet(project, "seed_c", character_type="fox", frame_size=48, style="stylized", seed=20261212)
    first_png = (project / first["files"]["spritesheet"]).read_bytes()
    repeat_png = (project / repeat["files"]["spritesheet"]).read_bytes()
    variant_png = (project / variant["files"]["spritesheet"]).read_bytes()
    assert first_png == repeat_png
    assert first_png != variant_png
    manifest = json.loads((project / first["manifest"]).read_text(encoding="utf-8"))
    assert manifest["rendering"]["seeded_palette_variation"] is True
    assert manifest["motion_profile"]["run"]
    assert manifest["motion_profile"]["attack"]
    frames = manifest["frames"]
    assert {item["clip"] for item in frames} == {"idle", "run", "jump", "attack"}



def test_predefined_character_families_define_joint_pivots():
    expected_minimums = {
        "mascot_dog": 8,
        "cat": 8,
        "bird": 4,
        "humanoid": 10,
        "robot": 6,
        "dragon": 4,
    }
    for archetype, minimum in expected_minimums.items():
        parts = _character_parts(archetype, "stylized")
        pivots = [part["pivot"] for part in parts if part.get("pivot") is not None]
        assert len(pivots) >= minimum, archetype
        assert all(len(pivot) == 3 and all(isinstance(value, (int, float)) for value in pivot) for pivot in pivots)
