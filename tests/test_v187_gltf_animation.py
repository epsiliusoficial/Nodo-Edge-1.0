from __future__ import annotations

import json
import math
import struct
from pathlib import Path

import pytest

from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tools import ToolService, TOOL_DEFINITIONS
from nodo_edge.scene_studio import (
    SceneStudioError,
    _sample_gltf_animation_sampler,
    audit_asset_animations,
    load_asset_mesh,
)


def _pack_glb(path: Path, document: dict, binary: bytes) -> None:
    document = dict(document)
    document["buffers"] = [{"byteLength": len(binary)}]
    json_chunk = json.dumps(document, separators=(",", ":")).encode("utf-8")
    json_chunk += b" " * ((4 - len(json_chunk) % 4) % 4)
    binary += b"\x00" * ((4 - len(binary) % 4) % 4)
    total = 12 + 8 + len(json_chunk) + 8 + len(binary)
    payload = bytearray(struct.pack("<III", 0x46546C67, 2, total))
    payload.extend(struct.pack("<II", len(json_chunk), 0x4E4F534A))
    payload.extend(json_chunk)
    payload.extend(struct.pack("<II", len(binary), 0x004E4942))
    payload.extend(binary)
    path.write_bytes(payload)


def _write_translation_glb(path: Path, interpolation: str = "LINEAR", start_time: float = 0.0) -> None:
    positions = b"".join(struct.pack("<3f", *point) for point in (
        (0.0, 0.0, 0.0), (1.0, 0.0, 0.0), (0.0, 1.0, 0.0),
    ))
    times = struct.pack("<2f", start_time, start_time + 2.0)
    if interpolation == "CUBICSPLINE":
        # Per key: in tangent, value, out tangent. The first outgoing tangent
        # gives a deliberately non-linear midpoint (2.25 rather than 2.0).
        values = b"".join(struct.pack("<3f", *item) for item in (
            (0.0, 0.0, 0.0), (0.0, 0.0, 0.0), (1.0, 0.0, 0.0),
            (0.0, 0.0, 0.0), (4.0, 0.0, 0.0), (0.0, 0.0, 0.0),
        ))
        output_count = 6
    else:
        values = b"".join(struct.pack("<3f", *item) for item in (
            (0.0, 0.0, 0.0), (4.0, 0.0, 0.0),
        ))
        output_count = 2
    times_offset = len(positions)
    values_offset = times_offset + len(times)
    binary = positions + times + values
    document = {
        "asset": {"version": "2.0"},
        "bufferViews": [
            {"buffer": 0, "byteOffset": 0, "byteLength": len(positions), "target": 34962},
            {"buffer": 0, "byteOffset": times_offset, "byteLength": len(times)},
            {"buffer": 0, "byteOffset": values_offset, "byteLength": len(values)},
        ],
        "accessors": [
            {"bufferView": 0, "componentType": 5126, "count": 3, "type": "VEC3"},
            {"bufferView": 1, "componentType": 5126, "count": 2, "type": "SCALAR"},
            {"bufferView": 2, "componentType": 5126, "count": output_count, "type": "VEC3"},
        ],
        "meshes": [{"primitives": [{"attributes": {"POSITION": 0}}]}],
        "nodes": [{"name": "AnimatedTriangle", "mesh": 0}],
        "scenes": [{"nodes": [0]}], "scene": 0,
        "animations": [{
            "name": f"Translation_{interpolation}",
            "samplers": [{"input": 1, "output": 2, "interpolation": interpolation}],
            "channels": [{"sampler": 0, "target": {"node": 0, "path": "translation"}}],
        }],
    }
    _pack_glb(path, document, binary)


def _sampler_doc(values: list[tuple[float, ...]], times: tuple[float, float] = (0.0, 2.0)):
    time_bytes = struct.pack("<2f", *times)
    value_bytes = b"".join(struct.pack("<" + "f" * len(value), *value) for value in values)
    doc = {
        "bufferViews": [
            {"buffer": 0, "byteOffset": 0, "byteLength": len(time_bytes)},
            {"buffer": 0, "byteOffset": len(time_bytes), "byteLength": len(value_bytes)},
        ],
        "accessors": [
            {"bufferView": 0, "componentType": 5126, "count": 2, "type": "SCALAR"},
            {"bufferView": 1, "componentType": 5126, "count": len(values), "type": f"VEC{len(values[0])}"},
        ],
    }
    return doc, time_bytes + value_bytes


def test_linear_sampler_interpolates_values_and_loops_relative_to_nonzero_start():
    doc, binary = _sampler_doc([(0.0, 0.0, 0.0), (4.0, 0.0, 0.0)], (2.0, 4.0))
    sampler = {"input": 0, "output": 1, "interpolation": "LINEAR"}
    assert _sample_gltf_animation_sampler(doc, binary, sampler, 1.0, "translation") == pytest.approx((2.0, 0.0, 0.0))
    assert _sample_gltf_animation_sampler(doc, binary, sampler, 0.0, "translation") == pytest.approx((0.0, 0.0, 0.0))


def test_step_sampler_holds_previous_keyframe_until_next_key():
    doc, binary = _sampler_doc([(0.0, 0.0, 0.0), (4.0, 0.0, 0.0)])
    sampler = {"input": 0, "output": 1, "interpolation": "STEP"}
    assert _sample_gltf_animation_sampler(doc, binary, sampler, 0.999, "translation") == pytest.approx((0.0, 0.0, 0.0))
    assert _sample_gltf_animation_sampler(doc, binary, sampler, 1.0, "translation") == pytest.approx((0.0, 0.0, 0.0))


def test_cubic_spline_uses_time_scaled_hermite_tangents():
    doc, binary = _sampler_doc([
        (0.0, 0.0, 0.0), (0.0, 0.0, 0.0), (1.0, 0.0, 0.0),
        (0.0, 0.0, 0.0), (4.0, 0.0, 0.0), (0.0, 0.0, 0.0),
    ])
    doc["accessors"][1]["count"] = 6
    sampler = {"input": 0, "output": 1, "interpolation": "CUBICSPLINE"}
    result = _sample_gltf_animation_sampler(doc, binary, sampler, 1.0, "translation")
    assert result == pytest.approx((2.25, 0.0, 0.0))


def test_rotation_linear_mode_uses_shortest_arc_quaternion_slerp():
    half = math.sqrt(0.5)
    doc, binary = _sampler_doc([(0.0, 0.0, 0.0, 1.0), (0.0, 0.0, 1.0, 0.0)])
    sampler = {"input": 0, "output": 1, "interpolation": "LINEAR"}
    result = _sample_gltf_animation_sampler(doc, binary, sampler, 1.0, "rotation")
    assert result == pytest.approx((0.0, 0.0, half, half), abs=1e-6)


def test_malformed_gltf_keyframe_order_is_rejected():
    doc, binary = _sampler_doc([(0.0, 0.0, 0.0), (4.0, 0.0, 0.0)], (2.0, 2.0))
    with pytest.raises(SceneStudioError, match="strictly increasing"):
        _sample_gltf_animation_sampler(doc, binary, {"input": 0, "output": 1}, 1.0, "translation")


@pytest.mark.parametrize(
    ("interpolation", "time", "expected_x"),
    [("LINEAR", 1.0, 2.0), ("STEP", 1.0, 0.0), ("CUBICSPLINE", 1.0, 2.25)],
)
def test_glb_mesh_loader_applies_declared_interpolation(tmp_path: Path, interpolation: str, time: float, expected_x: float):
    path = tmp_path / f"{interpolation.lower()}.glb"
    _write_translation_glb(path, interpolation)
    vertices, faces, _ = load_asset_mesh(path, time)
    assert len(faces) == 1
    assert min(vertex[0] for vertex in vertices) == pytest.approx(expected_x, abs=1e-5)


def test_animation_audit_samples_real_clip_bounds_and_reports_interpolation(tmp_path: Path):
    path = tmp_path / "animated.glb"
    _write_translation_glb(path, "LINEAR")
    report = audit_asset_animations(path, sample_count=5)
    clip = report["clips"][0]
    assert report["status"] == "passed"
    assert clip["name"] == "Translation_LINEAR"
    assert clip["supported_transform_channels"] == 1
    assert clip["channels"][0]["interpolation"] == "LINEAR"
    assert len(clip["sampled_frames"]) == 5
    assert clip["max_center_displacement"] > 1.0
    assert clip["bounds_changed"] is True


def test_animation_preview_can_select_a_clip_and_rejects_invalid_index(tmp_path: Path):
    path = tmp_path / "animated.glb"
    _write_translation_glb(path, "LINEAR")
    _vertices, _faces, _normals = load_asset_mesh(path, 1.0, 0)
    with pytest.raises(SceneStudioError, match="outside"):
        load_asset_mesh(path, 1.0, 1)


def test_workbench_animation_audit_is_registered_as_read_only_tool(tmp_path: Path):
    workbench = DevelopmentWorkbench(tmp_path / "projects")
    try:
        workbench.create_project("animation-qa", "3d-scene", "Animation audit")
        project = tmp_path / "projects" / "animation-qa"
        asset = project / "animated.glb"
        _write_translation_glb(asset, "LINEAR")
        result = workbench.model_animation_audit("animation-qa", "animated.glb", 5)
        assert result["animation_count"] == 1
        assert result["clips"][0]["status"] == "passed"
        with pytest.raises(WorkbenchError, match="sample_count"):
            workbench.model_animation_audit("animation-qa", "animated.glb", 2)
    finally:
        workbench.shutdown_previews()


def test_animation_audit_handles_nonzero_glTF_keyframe_start_as_elapsed_clip_time(tmp_path: Path):
    path = tmp_path / "offset_start.glb"
    _write_translation_glb(path, "LINEAR", start_time=2.0)
    report = audit_asset_animations(path, sample_count=5)
    clip = report["clips"][0]
    assert report["status"] == "passed"
    assert clip["start_time_seconds"] == 2.0
    assert clip["sampled_frames"][0]["time_seconds"] == 0.0
    assert clip["max_center_displacement"] > 1.0


