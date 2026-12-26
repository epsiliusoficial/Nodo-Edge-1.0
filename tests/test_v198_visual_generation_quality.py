from __future__ import annotations

import json
from pathlib import Path

import pytest

from nodo_edge.graphics_lab import _rgba_pixel, generate_2d_sprite_sheet
from nodo_edge.scene_studio import _fuse_organic_parts


def test_rgba_pixel_accepts_rgb_without_shrinking_canvas():
    canvas = bytearray(4 * 3 * 2)
    original_size = len(canvas)
    _rgba_pixel(canvas, 3, 2, 1, 1, (12, 34, 56))
    assert len(canvas) == original_size
    offset = (1 * 3 + 1) * 4
    assert tuple(canvas[offset:offset + 4]) == (12, 34, 56, 255)


def test_rgba_pixel_clamps_channels_and_rejects_invalid_color():
    canvas = bytearray(4)
    _rgba_pixel(canvas, 1, 1, 0, 0, (-10, 300, 42, 128))
    assert tuple(canvas) == (0, 255, 42, 128)
    with pytest.raises(Exception, match="RGB.*RGBA"):
        _rgba_pixel(canvas, 1, 1, 0, 0, (1, 2))


@pytest.mark.parametrize("archetype", ["hero", "robot", "slime", "fox", "wizard", "skeleton"])
def test_all_2d_archetypes_generate_intact_distinct_rgba_sheets(tmp_path: Path, archetype: str):
    project = tmp_path / archetype
    project.mkdir()
    result = generate_2d_sprite_sheet(project, f"asset_{archetype}", archetype, 48, "stylized", 42, True)
    sprite = project / result["files"]["spritesheet"]
    normal = project / result["files"]["normal_map"]
    manifest = json.loads((project / result["manifest"]).read_text())
    assert sprite.is_file() and normal.is_file()
    assert sprite.stat().st_size > 1000
    assert len(manifest["frames"]) == 17
    assert all(frame["opaque_pixel_count"] > 0 for frame in manifest["frames"])


def test_sdf_mesher_returns_finite_geometry_with_near_surface_samples(tmp_path: Path):
    parts = [
        {"name": "body", "primitive": "sphere", "role": "body", "position": (0, 0, 0), "scale": (.7, .5, .6), "color": (.4, .5, .6), "metallic": 0, "roughness": .5},
        {"name": "head", "primitive": "sphere", "role": "head", "position": (0, .55, .25), "scale": (.35, .35, .35), "color": (.6, .5, .4), "metallic": 0, "roughness": .5},
    ]
    vertices, normals, groups, materials = _fuse_organic_parts(parts, resolution=18, smooth=.12)
    assert vertices and normals and materials
    assert len(vertices) == len(normals)
    assert all(all(abs(component) < 10_000 for component in vertex) for vertex in vertices)
    assert all(abs(sum(component * component for component in normal) - 1.0) < 1e-5 for normal in normals)
    assert sum(len(group) for group in groups) > 1000
