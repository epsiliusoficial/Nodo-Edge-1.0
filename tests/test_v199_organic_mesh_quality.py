from __future__ import annotations

from collections import Counter
from pathlib import Path

from nodo_edge.scene_studio import (
    _character_parts,
    _cross,
    _dot,
    _ellipsoid_sdf,
    _ellipsoid_sdf_gradient,
    _fuse_organic_parts,
    _organic_limb_mesh,
    _read_glb,
    generate_model,
    render_asset,
)


def _body_head_parts():
    return [
        {
            "name": "body", "primitive": "sphere", "role": "body",
            "position": (0, 0, 0), "scale": (.7, .5, .6),
            "color": (.4, .5, .6), "metallic": 0, "roughness": .5,
        },
        {
            "name": "head", "primitive": "sphere", "role": "head",
            "position": (0, .55, .25), "scale": (.35, .35, .35),
            "color": (.6, .5, .4), "metallic": 0, "roughness": .5,
        },
    ]


def test_sdf_repair_improves_slivers_without_removing_faces_or_opening_mesh():
    vertices, normals, groups, materials = _fuse_organic_parts(
        _body_head_parts(), resolution=18, smooth=.12,
    )
    report = _fuse_organic_parts.last_report
    quality = report["mesh_quality"]
    assert quality["vertex_count"] == len(vertices) == len(normals)
    assert quality["triangle_count"] == sum(len(group) for group in groups) == 5780
    assert report["quality_edge_flips"] > 0
    assert report["relaxed_vertices"] > 0
    assert quality["quality_p05"] >= .40
    assert quality["triangles_below_0_10"] <= 3
    assert quality["triangles_below_0_25"] <= 20
    assert quality["boundary_edge_count"] == 0
    assert quality["nonmanifold_edge_count"] == 0
    assert report["orientation"]["orientation_conflicts"] == 0
    assert report["orientation"]["face_components"] == 1
    assert all(abs(sum(value * value for value in normal) - 1) < 1e-5 for normal in normals)
    assert materials


def test_superellipsoid_sdf_gradient_matches_finite_difference():
    point = (.17, .23, .31)
    center = (.02, -.04, .03)
    radii = (.6, .8, .5)
    epsilon = 1e-6
    for exponent in (2.0, 2.15, 2.3, 3.0):
        gradient = _ellipsoid_sdf_gradient(point, center, radii, exponent)
        finite_difference = tuple(
            (
                _ellipsoid_sdf(tuple(point[k] + (epsilon if k == axis else 0) for k in range(3)), center, radii, exponent)
                - _ellipsoid_sdf(tuple(point[k] - (epsilon if k == axis else 0) for k in range(3)), center, radii, exponent)
            ) / (2 * epsilon)
            for axis in range(3)
        )
        assert max(abs(gradient[axis] - finite_difference[axis]) for axis in range(3)) < 1e-6


def test_tapered_organic_limb_is_closed_and_has_no_degenerate_or_inward_faces():
    vertices, normals, uvs, indices = _organic_limb_mesh(
        segments=24, rings=20, scale=(.12, .42, .11), bend=(.02, .04),
    )
    faces = [tuple(indices[index:index + 3]) for index in range(0, len(indices), 3)]
    edge_uses: Counter[tuple[int, int]] = Counter()
    for a, b, c in faces:
        for left, right in ((a, b), (b, c), (c, a)):
            edge_uses[tuple(sorted((left, right)))] += 1
        face_normal = _cross(
            tuple(vertices[b][axis] - vertices[a][axis] for axis in range(3)),
            tuple(vertices[c][axis] - vertices[a][axis] for axis in range(3)),
        )
        target_normal = tuple(normals[a][axis] + normals[b][axis] + normals[c][axis] for axis in range(3))
        assert _dot(face_normal, face_normal) > 1e-16
        assert _dot(face_normal, target_normal) > 0
    assert sum(count == 1 for count in edge_uses.values()) == 0
    assert sum(count > 2 for count in edge_uses.values()) == 0
    assert len(uvs) == len(vertices) == len(normals)


def test_character_archetypes_include_geometry_based_anatomy_and_face_details():
    dog = _character_parts("mascot_dog", "semi_realistic")
    dog_by_name = {part["name"]: part for part in dog}
    assert dog_by_name["Front_leg_-1"]["primitive"] == "organic_limb"
    assert dog_by_name["Ear_-1"]["primitive"] == "organic_limb"
    assert dog_by_name["Body"]["sdf_exponent"] > 2.0
    assert any(name.startswith("Muzzle_Whisker_") for name in dog_by_name)
    assert any(name.startswith("Cheek_Fur_Ridge_") for name in dog_by_name)

    dragon = _character_parts("dragon", "semi_realistic")
    dragon_names = {part["name"] for part in dragon}
    assert "Brow_Ridge" in dragon_names
    assert any(name.startswith("Dorsal_Spine_") for name in dragon_names)
    assert any(name.startswith("Claw_") for name in dragon_names)


def test_generated_character_exports_sampled_walk_animation_and_quality_report(tmp_path: Path):
    result = generate_model(
        tmp_path, "v199-test", "TestDog", "mascot_dog",
        style="stylized", animation="walk", quality="draft",
    )
    glb_path = tmp_path / result["file"]
    doc, _binary = _read_glb(glb_path)
    assert glb_path.is_file() and glb_path.stat().st_size > 100_000
    profile = result["geometry_profile"]
    assert profile["organic_quality_edge_flips"] > 0
    assert profile["organic_relaxed_vertices"] > 0
    assert profile["organic_mesh_quality"]["boundary_edge_count"] == 0
    assert "tapered curved organic meshes" in profile["limb_geometry"]
    assert result["parts"] > 41
    animation = doc["animations"][0]
    assert animation["name"] == "walk"
    key_counts = [doc["accessors"][sampler["input"]]["count"] for sampler in animation["samplers"]]
    assert key_counts and max(key_counts) == 9
    assert all(count in (3, 9) for count in key_counts)
    assert result["preview_path"] and (tmp_path / result["preview_path"]).is_file()
    assert result["analysis_path"] and (tmp_path / result["analysis_path"]).is_file()


def test_hero_preview_budget_accepts_bounded_dense_face_limit():
    vertices = [(0.0, 0.0, 0.0), (1.0, 0.0, 0.0), (0.0, 1.0, 0.0)]
    faces = [(0, 1, 2, (0.7, 0.7, 0.7))]
    normals = [(0.0, 0.0, 1.0)] * 3
    result = render_asset(
        Path("unused.glb"),
        overlays={"wireframe": False, "normals": False, "bounds": False, "vertices": False, "collisions": False, "axes": False},
        width=768, height=768,
        _mesh_data=(vertices, faces, normals),
        _preview_face_limit=300_000,
    )
    assert result["preview_triangle_limit"] == 300_000
    assert result["preview_triangles_rendered"] == 1
