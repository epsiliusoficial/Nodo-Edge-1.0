from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from nodo_edge.dev_workbench import DevelopmentWorkbench
from nodo_edge.scene_studio import SceneStudioError, inspect_asset, load_asset_mesh


def _write_glb(path: Path, mode: int, indices: list[int], index_component: int = 5123) -> None:
    # Four non-coplanar points make both the strip and fan triangulation visible.
    positions = b"".join(struct.pack("<3f", *vertex) for vertex in (
        (0.0, 0.0, 0.0), (1.0, 0.0, 0.0), (0.0, 1.0, 0.0), (0.0, 0.0, 1.0),
    ))
    position_view = {"buffer": 0, "byteOffset": 0, "byteLength": len(positions), "target": 34962}
    index_offset = len(positions)
    index_format = {5121: "<B", 5123: "<H", 5125: "<I"}[index_component]
    index_bytes = b"".join(struct.pack(index_format, item) for item in indices)
    binary = positions + index_bytes
    document = {
        "asset": {"version": "2.0"},
        "buffers": [{"byteLength": len(binary)}],
        "bufferViews": [position_view, {"buffer": 0, "byteOffset": index_offset, "byteLength": len(index_bytes), "target": 34963}],
        "accessors": [
            {"bufferView": 0, "componentType": 5126, "count": 4, "type": "VEC3", "min": [0, 0, 0], "max": [1, 1, 1]},
            {"bufferView": 1, "componentType": index_component, "count": len(indices), "type": "SCALAR"},
        ],
        "meshes": [{"name": "ModeTest", "primitives": [{"attributes": {"POSITION": 0}, "indices": 1, "mode": mode}]}],
        "nodes": [{"name": "ModeTestNode", "mesh": 0}],
        "scenes": [{"nodes": [0]}],
        "scene": 0,
    }
    json_chunk = json.dumps(document, separators=(",", ":")).encode("utf-8")
    json_chunk += b" " * ((4 - len(json_chunk) % 4) % 4)
    binary += b"\x00" * ((4 - len(binary) % 4) % 4)
    total = 12 + 8 + len(json_chunk) + 8 + len(binary)
    data = bytearray(struct.pack("<III", 0x46546C67, 2, total))
    data.extend(struct.pack("<II", len(json_chunk), 0x4E4F534A))
    data.extend(json_chunk)
    data.extend(struct.pack("<II", len(binary), 0x004E4942))
    data.extend(binary)
    path.write_bytes(data)


def _write_obj(path: Path, faces: str, extras: str = "") -> None:
    path.write_text(
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 1\n" + extras + faces,
        encoding="utf-8",
    )


def test_closed_tetra_topology_has_expected_euler_and_genus_zero(tmp_path: Path):
    path = tmp_path / "tetra.obj"
    _write_obj(path, "f 1 3 2\nf 1 2 4\nf 2 3 4\nf 3 1 4\n")
    report = inspect_asset(path)

    assert report["connected_components"] == 1
    assert report["boundary_edges"] == 0
    assert report["nonmanifold_edges"] == 0
    assert report["inconsistent_winding_edges"] == 0
    assert report["duplicated_triangles"] == 0
    assert report["euler_characteristic"] == 2
    assert report["genus_estimate"] == 0
    assert report["isolated_vertices"] == 0


def test_boundary_loop_duplicate_faces_and_winding_are_separated(tmp_path: Path):
    path = tmp_path / "bad_tetra.obj"
    # Removing one face from a closed tetrahedron leaves one simple boundary loop.
    _write_obj(path, "f 1 3 2\nf 1 2 4\nf 2 3 4\n")
    report = inspect_asset(path)
    assert report["boundary_edges"] == 3
    assert report["boundary_closed_loops"] == 1
    assert report["boundary_open_chains"] == 0
    assert report["genus_estimate"] is None

    # A second file checks duplicate triangles and inconsistent edge winding.
    duplicated = tmp_path / "duplicates.obj"
    _write_obj(duplicated, "f 1 3 2\nf 1 4 2\nf 2 3 4\nf 3 1 4\nf 1 3 2\n")
    duplicate_report = inspect_asset(duplicated)
    assert duplicate_report["duplicated_triangles"] == 1
    assert duplicate_report["inconsistent_winding_edges"] > 0


def test_disconnected_shells_and_isolated_vertices_are_reported(tmp_path: Path):
    path = tmp_path / "two_shells.obj"
    vertices = "v 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 1\nv 4 0 0\nv 5 0 0\nv 4 1 0\nv 4 0 1\nv 9 9 9\n"
    faces = "f 1 3 2\nf 1 2 4\nf 2 3 4\nf 3 1 4\nf 5 7 6\nf 5 6 8\nf 6 7 8\nf 7 5 8\n"
    path.write_text(vertices + faces, encoding="utf-8")
    report = inspect_asset(path)

    assert report["connected_components"] == 2
    assert report["isolated_vertices"] == 1
    assert report["genus_estimate"] is None
    assert report["euler_characteristic"] == 4


def test_quality_audit_exposes_actionable_topology_findings(tmp_path: Path):
    workbench = DevelopmentWorkbench(tmp_path / "projects")
    try:
        workbench.create_project("qa", "3d-scene", "Mesh QA")
        project = tmp_path / "projects" / "qa"
        path = project / "bad.obj"
        _write_obj(path, "f 1 3 2\nf 1 4 2\nf 2 3 4\nf 3 1 4\nf 1 3 2\n")
        audit = workbench.model_quality_audit("qa", "bad.obj")
        codes = {item["code"] for item in audit["findings"]}
        assert "duplicated_triangles" in codes
        assert "inconsistent_winding_edges" in codes
        assert audit["metrics"]["euler_characteristic"] is not None
    finally:
        workbench.shutdown_previews()


@pytest.mark.parametrize(
    ("mode", "indices", "expected_faces"),
    [
        (4, [0, 1, 2, 0, 2, 3], 2),
        (5, [0, 1, 2, 3], 2),
        (6, [0, 1, 2, 3], 2),
    ],
)
def test_gltf_surface_primitive_modes_are_triangulated_correctly(tmp_path: Path, mode: int, indices: list[int], expected_faces: int):
    path = tmp_path / f"mode_{mode}.glb"
    _write_glb(path, mode, indices)
    vertices, faces, _normals = load_asset_mesh(path)

    assert len(vertices) == 4
    assert len(faces) == expected_faces
    assert all(len(set(face[:3])) == 3 for face in faces)
    inspected = inspect_asset(path)
    assert inspected["triangle_strip_primitives"] == (1 if mode == 5 else 0)
    assert inspected["triangle_fan_primitives"] == (1 if mode == 6 else 0)


def test_gltf_line_primitive_is_not_misread_as_triangles(tmp_path: Path):
    path = tmp_path / "lines.glb"
    _write_glb(path, 1, [0, 1, 2, 3])
    with pytest.raises(SceneStudioError, match="no supported triangle geometry"):
        load_asset_mesh(path)


def test_gltf_accepts_unsigned_byte_indices(tmp_path: Path):
    path = tmp_path / "byte_indices.glb"
    _write_glb(path, 6, [0, 1, 2, 3], index_component=5121)
    _vertices, faces, _normals = load_asset_mesh(path)
    assert len(faces) == 2


def test_gltf_triangle_strip_skips_degenerate_restart_like_triangles(tmp_path: Path):
    path = tmp_path / "degenerate_strip.glb"
    _write_glb(path, 5, [0, 1, 1, 2, 3])
    _vertices, faces, _normals = load_asset_mesh(path)
    assert len(faces) == 1


def test_gltf_rejects_out_of_range_surface_indices(tmp_path: Path):
    path = tmp_path / "invalid_index.glb"
    _write_glb(path, 4, [0, 1, 99])
    with pytest.raises(SceneStudioError, match="invalid vertex index"):
        load_asset_mesh(path)
