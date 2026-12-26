from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest

from nodo_edge.scene_studio import (
    SceneStudioError,
    _accessor_values,
    _sample_gltf_weights_sampler,
    audit_asset_animations,
    load_asset_mesh,
)


def _pack_glb(path: Path, document: dict, binary: bytes) -> None:
    document["buffers"] = [{"byteLength": len(binary)}]
    json_bytes = json.dumps(document, separators=(",", ":")).encode("utf-8")
    json_bytes += b" " * ((4 - len(json_bytes) % 4) % 4)
    binary += b"\0" * ((4 - len(binary) % 4) % 4)
    total = 12 + 8 + len(json_bytes) + 8 + len(binary)
    path.write_bytes(
        struct.pack("<III", 0x46546C67, 2, total)
        + struct.pack("<II", len(json_bytes), 0x4E4F534A) + json_bytes
        + struct.pack("<II", len(binary), 0x004E4942) + binary
    )


class _GLBBuilder:
    def __init__(self):
        self.binary = bytearray()
        self.buffer_views = []
        self.accessors = []

    def accessor(self, values: bytes, component_type: int, count: int, kind: str, normalized: bool = False) -> int:
        while len(self.binary) % 4:
            self.binary.append(0)
        offset = len(self.binary)
        self.binary.extend(values)
        view_index = len(self.buffer_views)
        self.buffer_views.append({"buffer": 0, "byteOffset": offset, "byteLength": len(values)})
        accessor = {"bufferView": view_index, "componentType": component_type, "count": count, "type": kind}
        if normalized:
            accessor["normalized"] = True
        self.accessors.append(accessor)
        return len(self.accessors) - 1

    def finish(self, path: Path, document: dict) -> None:
        document["bufferViews"] = self.buffer_views
        document["accessors"] = self.accessors
        _pack_glb(path, document, bytes(self.binary))


def _write_morph_glb(path: Path, interpolation: str = "LINEAR") -> None:
    builder = _GLBBuilder()
    positions = builder.accessor(b"".join(struct.pack("<3f", *v) for v in ((0, 0, 0), (1, 0, 0), (0, 1, 0))), 5126, 3, "VEC3")
    deltas = builder.accessor(b"".join(struct.pack("<3f", *v) for v in ((0, 0, 0), (0, 0, 2), (0, 0, 0))), 5126, 3, "VEC3")
    times = builder.accessor(struct.pack("<2f", 0.0, 1.0), 5126, 2, "SCALAR")
    if interpolation == "CUBICSPLINE":
        output_values = (0.0, 0.0, 2.0, 0.0, 1.0, 0.0)
    else:
        output_values = (0.0, 1.0)
    weights = builder.accessor(struct.pack("<" + "f" * len(output_values), *output_values), 5126, len(output_values), "SCALAR")
    document = {
        "asset": {"version": "2.0"},
        "meshes": [{"weights": [0.0], "primitives": [{"attributes": {"POSITION": positions}, "targets": [{"POSITION": deltas}]}]}],
        "nodes": [{"name": "Face", "mesh": 0}], "scenes": [{"nodes": [0]}], "scene": 0,
        "animations": [{"name": f"Morph_{interpolation}", "samplers": [{"input": times, "output": weights, "interpolation": interpolation}],
                        "channels": [{"sampler": 0, "target": {"node": 0, "path": "weights"}}]}],
    }
    builder.finish(path, document)


def _write_skinned_glb(path: Path) -> None:
    builder = _GLBBuilder()
    positions = builder.accessor(b"".join(struct.pack("<3f", *v) for v in ((0, 0, 0), (1, 0, 0), (0, 1, 0))), 5126, 3, "VEC3")
    joints = builder.accessor(bytes((0, 0, 0, 0) * 3), 5121, 3, "VEC4")
    # Normalized unsigned-byte weights exercise the glTF integer-weight path.
    weights = builder.accessor(bytes((255, 0, 0, 0) * 3), 5121, 3, "VEC4", normalized=True)
    inverse_bind = builder.accessor(struct.pack("<16f", 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1), 5126, 1, "MAT4")
    times = builder.accessor(struct.pack("<2f", 0.0, 2.0), 5126, 2, "SCALAR")
    translations = builder.accessor(struct.pack("<6f", 0, 0, 0, 2, 0, 0), 5126, 2, "VEC3")
    document = {
        "asset": {"version": "2.0"},
        "meshes": [{"primitives": [{"attributes": {"POSITION": positions, "JOINTS_0": joints, "WEIGHTS_0": weights}}]}],
        "nodes": [{"name": "Body", "mesh": 0, "skin": 0}, {"name": "RootJoint"}],
        "skins": [{"joints": [1], "inverseBindMatrices": inverse_bind}],
        "scenes": [{"nodes": [0, 1]}], "scene": 0,
        "animations": [{"name": "SkinMove", "samplers": [{"input": times, "output": translations, "interpolation": "LINEAR"}],
                        "channels": [{"sampler": 0, "target": {"node": 1, "path": "translation"}}]}],
    }
    builder.finish(path, document)


def test_glb_morph_weight_linear_animation_deforms_actual_vertices(tmp_path: Path):
    path = tmp_path / "morph.glb"
    _write_morph_glb(path, "LINEAR")
    vertices, faces, _normals = load_asset_mesh(path, 0.5, 0)
    assert len(faces) == 1
    assert max(vertex[2] for vertex in vertices) == pytest.approx(1.0, abs=1e-6)
    original_digest = hashlib.sha256(path.read_bytes()).hexdigest()
    report = audit_asset_animations(path, sample_count=5)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == original_digest
    clip = report["clips"][0]
    assert report["status"] == "passed"
    assert clip["supported_weight_channels"] == 1
    assert clip["channels"][0]["morph_target_count"] == 1
    assert clip["bounds_changed"] is True


def test_glb_morph_weight_cubic_spline_uses_hermite_tangents(tmp_path: Path):
    path = tmp_path / "morph_cubic.glb"
    _write_morph_glb(path, "CUBICSPLINE")
    vertices, _faces, _normals = load_asset_mesh(path, 0.5, 0)
    # Cubic weight at midpoint is 0.75; target moves this vertex by 2 units.
    assert max(vertex[2] for vertex in vertices) == pytest.approx(1.5, abs=1e-5)


def test_glb_skinned_mesh_uses_joint_matrices_and_normalized_integer_weights(tmp_path: Path):
    path = tmp_path / "skin.glb"
    _write_skinned_glb(path)
    vertices, faces, normals = load_asset_mesh(path, 1.0, 0)
    assert len(faces) == 1
    assert min(vertex[0] for vertex in vertices) == pytest.approx(1.0, abs=1e-6)
    assert max(vertex[0] for vertex in vertices) == pytest.approx(2.0, abs=1e-6)
    assert len(normals) == len(vertices)
    report = audit_asset_animations(path, sample_count=5)
    assert report["deformation_support"]["skin_count"] == 1
    assert report["deformation_support"]["skinned_mesh_nodes"] == 1
    assert report["bind_pose_deformation_probe"]["status"] == "passed"
    assert report["clips"][0]["supported_transform_channels"] == 1
    assert report["clips"][0]["bounds_changed"] is True


def test_mat4_accessor_decodes_sixteen_components(tmp_path: Path):
    path = tmp_path / "skin.glb"
    _write_skinned_glb(path)
    from nodo_edge.scene_studio import _read_glb
    doc, binary = _read_glb(path)
    accessor_index = next(index for index, item in enumerate(doc["accessors"]) if item["type"] == "MAT4")
    value = _accessor_values(doc, binary, accessor_index)
    assert len(value) == 1
    assert value[0] == pytest.approx((1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1))


def test_morph_weight_sampler_rejects_incorrect_target_output_count(tmp_path: Path):
    path = tmp_path / "morph.glb"
    _write_morph_glb(path, "LINEAR")
    from nodo_edge.scene_studio import _read_glb
    doc, binary = _read_glb(path)
    sampler = doc["animations"][0]["samplers"][0]
    with pytest.raises(SceneStudioError, match="output count mismatch"):
        _sample_gltf_weights_sampler(doc, binary, sampler, 0.5, 2)


def _write_eight_influence_glb(path: Path) -> None:
    builder = _GLBBuilder()
    positions = builder.accessor(b"".join(struct.pack("<3f", *v) for v in ((0, 0, 0), (1, 0, 0), (0, 1, 0))), 5126, 3, "VEC3")
    joints_0 = builder.accessor(bytes((0, 0, 0, 0) * 3), 5121, 3, "VEC4")
    weights_0 = builder.accessor(b"".join(struct.pack("<4f", 0.5, 0, 0, 0) for _ in range(3)), 5126, 3, "VEC4")
    joints_1 = builder.accessor(b"".join(struct.pack("<4H", 1, 0, 0, 0) for _ in range(3)), 5123, 3, "VEC4")
    weights_1 = builder.accessor(b"".join(struct.pack("<4f", 0.5, 0, 0, 0) for _ in range(3)), 5126, 3, "VEC4")
    identity = struct.pack("<16f", 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1)
    inverse_bind = builder.accessor(identity * 2, 5126, 2, "MAT4")
    times = builder.accessor(struct.pack("<2f", 0, 2), 5126, 2, "SCALAR")
    joint_a = builder.accessor(struct.pack("<6f", 0, 0, 0, 2, 0, 0), 5126, 2, "VEC3")
    joint_b = builder.accessor(struct.pack("<6f", 0, 0, 0, 6, 0, 0), 5126, 2, "VEC3")
    document = {
        "asset": {"version": "2.0"},
        "meshes": [{"primitives": [{"attributes": {
            "POSITION": positions, "JOINTS_0": joints_0, "WEIGHTS_0": weights_0,
            "JOINTS_1": joints_1, "WEIGHTS_1": weights_1,
        }}]}],
        "nodes": [{"name": "Body", "mesh": 0, "skin": 0}, {"name": "JointA"}, {"name": "JointB"}],
        "skins": [{"joints": [1, 2], "inverseBindMatrices": inverse_bind}],
        "scenes": [{"nodes": [0, 1, 2]}], "scene": 0,
        "animations": [{"name": "TwoJointBlend", "samplers": [
            {"input": times, "output": joint_a}, {"input": times, "output": joint_b},
        ], "channels": [
            {"sampler": 0, "target": {"node": 1, "path": "translation"}},
            {"sampler": 1, "target": {"node": 2, "path": "translation"}},
        ]}],
    }
    builder.finish(path, document)


def test_glb_skinning_blends_up_to_eight_influences_across_both_attribute_sets(tmp_path: Path):
    path = tmp_path / "eight_influences.glb"
    _write_eight_influence_glb(path)
    vertices, _faces, _normals = load_asset_mesh(path, 1.0, 0)
    assert min(vertex[0] for vertex in vertices) == pytest.approx(2.0, abs=1e-6)
    assert max(vertex[0] for vertex in vertices) == pytest.approx(3.0, abs=1e-6)


def test_animation_audit_reports_pose_to_pose_bounds_continuity_without_false_failure(tmp_path):
    from nodo_edge.scene_studio import audit_asset_animations
    from nodo_edge.capability_benchmarks import _write_gltf_skin_morph_fixture

    asset = tmp_path / "continuity.glb"
    _write_gltf_skin_morph_fixture(asset)
    report = audit_asset_animations(asset, sample_count=5)
    clip = report["clips"][0]
    continuity = clip["pose_continuity"]
    assert report["status"] == "passed"
    assert continuity["sampled_transition_count"] == 4
    assert len(continuity["transitions"]) == 4
    assert all(item["to_time_seconds"] > item["from_time_seconds"] for item in continuity["transitions"])
    assert "movimientos rápidos pueden ser intencionales" in continuity["interpretation"]
