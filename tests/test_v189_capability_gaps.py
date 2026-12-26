from __future__ import annotations

import json
import struct
import sys
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from nodo_edge.capability_gap_resolver import DOMAINS, GAPS, assess_gaps, catalog_summary
from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.security import Policy
from nodo_edge.tools import TOOL_DEFINITIONS
from nodo_edge.tool_contracts import audit_tool_registry


def _write_png_rgba(path: Path, width: int, height: int, pixels: list[tuple[int, int, int, int]]) -> None:
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for pixel in pixels[y * width:(y + 1) * width]:
            raw.extend(bytes(pixel))
    def chunk(tag: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">2I5B", width, height, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(bytes(raw))) + chunk(b"IEND", b""))


class _GLB:
    def __init__(self):
        self.binary = bytearray()
        self.views = []
        self.accessors = []

    def accessor(self, data: bytes, ctype: int, count: int, kind: str, normalized: bool = False) -> int:
        while len(self.binary) % 4:
            self.binary.append(0)
        offset = len(self.binary)
        self.binary.extend(data)
        view = len(self.views)
        self.views.append({"buffer": 0, "byteOffset": offset, "byteLength": len(data)})
        item = {"bufferView": view, "componentType": ctype, "count": count, "type": kind}
        if normalized:
            item["normalized"] = True
        self.accessors.append(item)
        return len(self.accessors) - 1

    def write(self, path: Path, document: dict):
        document["bufferViews"] = self.views
        document["accessors"] = self.accessors
        document["buffers"] = [{"byteLength": len(self.binary)}]
        json_bytes = json.dumps(document, separators=(",", ":")).encode()
        json_bytes += b" " * ((4 - len(json_bytes) % 4) % 4)
        binary = bytes(self.binary)
        binary += b"\0" * ((4 - len(binary) % 4) % 4)
        total = 12 + 8 + len(json_bytes) + 8 + len(binary)
        path.write_bytes(struct.pack("<III", 0x46546C67, 2, total) + struct.pack("<II", len(json_bytes), 0x4E4F534A) + json_bytes + struct.pack("<II", len(binary), 0x004E4942) + binary)


def _write_bad_weight_glb(path: Path):
    b = _GLB()
    positions = b.accessor(b"".join(struct.pack("<3f", *v) for v in ((0, 0, 0), (1, 0, 0), (0, 1, 0))), 5126, 3, "VEC3")
    joints = b.accessor(bytes((0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0)), 5121, 3, "VEC4")
    weights = b.accessor(b"".join(struct.pack("<4f", *v) for v in ((0.2, 0.2, 0, 0), (1, 0, 0, 0), (0, 0, 0, 0))), 5126, 3, "VEC4")
    identity = struct.pack("<16f", 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1)
    inverse_bind = b.accessor(identity, 5126, 1, "MAT4")
    document = {
        "asset": {"version": "2.0"},
        "meshes": [{"primitives": [{"attributes": {"POSITION": positions, "JOINTS_0": joints, "WEIGHTS_0": weights}}]}],
        "nodes": [{"name": "Body", "mesh": 0, "skin": 0}, {"name": "RootJoint"}],
        "skins": [{"joints": [1], "skeleton": 1, "inverseBindMatrices": inverse_bind}],
        "scenes": [{"nodes": [0, 1]}], "scene": 0,
    }
    b.write(path, document)


def test_image_asset_audit_measures_real_png_alpha_and_bounds(tmp_path: Path):
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("imageqa", "2d-art", "image audit")
    project = wb._project("imageqa")
    pixels = [(0, 0, 0, 0)] * 32
    for y in range(1, 3):
        for x in range(2, 6):
            pixels[y * 8 + x] = (240, 120, 80, 255)
    _write_png_rgba(project / "sprite.png", 8, 4, pixels)
    report = wb.image_asset_audit("imageqa", "sprite.png", 8, 4, True)
    assert report["status"] == "passed"
    assert report["encoding"]["alpha_present"] is True
    assert report["pixel_metrics"]["visible_bounds"] == [2, 1, 5, 2]
    assert report["pixel_metrics"]["opaque_pixels"] == 8
    assert report["read_only"] is True


def test_image_audit_reports_target_mismatch_without_mutating_source(tmp_path: Path):
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("imageqa", "2d-art", "image audit")
    project = wb._project("imageqa")
    source = project / "asset.png"
    _write_png_rgba(source, 4, 4, [(10, 20, 30, 255)] * 16)
    before = source.read_bytes()
    report = wb.image_asset_audit("imageqa", "asset.png", expected_width=8, expected_height=4)
    assert report["status"] == "passed_with_warnings"
    assert any(item["code"] == "image_width_mismatch" for item in report["findings"])
    assert source.read_bytes() == before


def test_image_audit_rejects_non_png_and_bad_target_arguments(tmp_path: Path):
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("imageqa", "2d-art", "image audit")
    project = wb._project("imageqa")
    (project / "image.jpg").write_bytes(b"not a png")
    with pytest.raises(WorkbenchError, match="PNG"):
        wb.image_asset_audit("imageqa", "image.jpg")
    _write_png_rgba(project / "image.png", 2, 2, [(0, 0, 0, 255)] * 4)
    with pytest.raises(WorkbenchError, match="expected_width"):
        wb.image_asset_audit("imageqa", "image.png", expected_width=True)


def test_rig_audit_detects_bad_joint_references_zero_weights_and_weight_sums(tmp_path: Path):
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("rigqa", "3d-scene", "rig audit")
    project = wb._project("rigqa")
    _write_bad_weight_glb(project / "bad.glb")
    report = wb.model_rig_audit("rigqa", "bad.glb")
    codes = {item["code"] for item in report["findings"]}
    assert report["schema"] == "nodo.gltf-rig-audit.v1"
    assert report["status"] == "needs_attention"
    assert "vertex_joint_index_out_of_range" in codes
    assert "zero_weight_vertices" in codes
    assert "non_normalized_vertex_weights" in codes
    assert report["summary"]["bad_joint_references"] == 1
    assert report["summary"]["zero_weight_vertices"] == 1
    assert report["summary"]["non_normalized_weight_vertices"] == 1


def test_rig_audit_is_glb_only_and_non_destructive(tmp_path: Path):
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("rigqa", "3d-scene", "rig audit")
    project = wb._project("rigqa")
    _write_bad_weight_glb(project / "bad.glb")
    before = (project / "bad.glb").read_bytes()
    report = wb.model_rig_audit("rigqa", "bad.glb")
    assert report["path"] == "bad.glb"
    assert (project / "bad.glb").read_bytes() == before
    (project / "not.obj").write_text("o test\n", encoding="utf-8")
    with pytest.raises(WorkbenchError, match=r"\.glb"):
        wb.model_rig_audit("rigqa", "not.obj")


def test_capability_gap_catalog_covers_all_domains_and_47_issue_patterns():
    catalog = catalog_summary()
    assert catalog["gap_count"] == len(GAPS) == 47
    assert {item["id"] for item in catalog["domains"]} == set(DOMAINS)
    assert all(item["gap_count"] > 0 for item in catalog["domains"])


def test_every_gap_maps_only_to_real_registered_tools():
    names = {item["name"] for item in TOOL_DEFINITIONS}
    missing = {tool for gap in GAPS for key in ("diagnostic_tools", "repair_tools", "verification_tools") for tool in gap[key]} - names
    assert not missing
    report = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES)
    assert report["healthy"] is True


def test_gap_assessment_rejects_unknown_domain_and_symptom():
    names = {item["name"] for item in TOOL_DEFINITIONS}
    with pytest.raises(ValueError, match="domain"):
        assess_gaps("imaginary", None, names)
    with pytest.raises(ValueError, match="Unknown symptom"):
        assess_gaps("3d", ["code_syntax_errors"], names)


