from __future__ import annotations

import importlib.util
import json
import math
from pathlib import Path

import pytest

from nodo_edge import blender_bridge
from nodo_edge.blender_bridge import BlenderBridgeError


ADDON_PATH = Path(__file__).resolve().parents[1] / "integrations" / "blender" / "nodo_edge_bridge.py"


def _load_addon_module():
    spec = importlib.util.spec_from_file_location("nodo_edge_blender_addon_contract", ADDON_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_configure_bridge_writes_private_token_and_workspace_root(tmp_path, monkeypatch):
    config_dir = tmp_path / "private_config"
    projects = tmp_path / "projects"
    projects.mkdir()
    monkeypatch.setenv("NODO_CONFIG_DIR", str(config_dir))

    result = blender_bridge.configure_bridge(18765, False, projects)
    stored = json.loads((config_dir / "blender_bridge.json").read_text(encoding="utf-8"))

    assert result["configured"] is True
    assert result["token_exposed"] is False
    assert "token" not in result
    assert len(stored["token"]) >= 40
    assert stored["allowed_project_root"] == str(projects.resolve())
    assert result["host"] == "127.0.0.1"


def test_configure_bridge_rejects_bad_port_or_missing_workspace(tmp_path):
    with pytest.raises(BlenderBridgeError):
        blender_bridge.configure_bridge(True, False, tmp_path)
    with pytest.raises(BlenderBridgeError):
        blender_bridge.configure_bridge(8765, False, tmp_path / "missing")


def test_validate_commands_accepts_mesh_pbr_and_review_batch():
    commands = [
        {"op": "create_material", "name": "Skin", "base_color": [0.7, 0.3, 0.2, 1.0], "roughness": 0.45},
        {"op": "load_pbr_textures", "material_name": "Skin", "base_color_path": "assets/textures/skin_base.png", "normal_path": "assets/textures/skin_normal.png"},
        {"op": "create_mesh", "name": "HeadShell", "vertices": [[0, 0, 0], [1, 0, 0], [0, 1, 0]], "faces": [[0, 1, 2]], "material_names": ["Skin"], "face_materials": [0]},
        {"op": "render_review", "views": ["front", "side", "three_quarter"], "resolution": 1024, "samples": 64},
    ]
    result = blender_bridge.validate_commands(commands)
    assert len(result) == 4
    assert result[1]["normal_strength"] == 1.0


def test_validate_commands_rejects_code_paths_and_nonfinite_geometry():
    with pytest.raises(BlenderBridgeError, match="not supported"):
        blender_bridge.validate_commands([{"op": "python_exec", "code": "import os"}])
    with pytest.raises(BlenderBridgeError, match="cannot escape"):
        blender_bridge.validate_commands([{"op": "load_pbr_textures", "material_name": "M", "normal_path": "../../secret.png"}])
    with pytest.raises(BlenderBridgeError):
        blender_bridge.validate_commands([{"op": "create_mesh", "name": "bad", "vertices": [[0, 0, 0], [1, 0, 0], [float("nan"), 1, 0]], "faces": [[0, 1, 2]]}])


def test_addon_server_revalidates_payload_and_restricts_output_to_workspace(tmp_path, monkeypatch):
    addon = _load_addon_module()
    config_dir = tmp_path / "cfg"
    projects = tmp_path / "projects"
    project = projects / "character_lab"
    project.mkdir(parents=True)
    monkeypatch.setenv("NODO_CONFIG_DIR", str(config_dir))
    blender_bridge.configure_bridge(18766, False, projects)

    payload = {
        "project_root": str(project),
        "asset_name": "bridge_smoke",
        "commands": [{"op": "create_mesh", "name": "Triangle", "vertices": [[0, 0, 0], [1, 0, 0], [0, 1, 0]], "faces": [[0, 1, 2]]}],
    }
    addon._validate_payload(payload)
    safe_root, output_dir = addon._safe_output(str(project), "bridge_smoke")
    assert safe_root == project.resolve()
    assert output_dir == (project / "assets" / "blender" / "bridge_smoke").resolve()

    with pytest.raises(ValueError):
        addon._validate_payload({**payload, "commands": [{"op": "exec", "source": "..."}]})
    with pytest.raises(RuntimeError, match="outside the configured NODO workspace"):
        addon._safe_output(str(tmp_path), "bridge_smoke")


def test_addon_does_not_expose_python_or_shell_execution(tmp_path):
    import ast

    tree = ast.parse(ADDON_PATH.read_text(encoding="utf-8"))
    forbidden = {"eval", "exec", "compile", "system", "popen", "Popen", "run", "call"}
    calls = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not (calls & forbidden)
    text = ADDON_PATH.read_text(encoding="utf-8")
    assert 'ThreadingHTTPServer(("127.0.0.1"' in text
    assert "hmac.compare_digest" in text
    assert "_validate_payload(payload)" in text


def test_workbench_configures_bridge_for_its_exact_workspace(tmp_path, monkeypatch):
    from nodo_edge.dev_workbench import DevelopmentWorkbench

    projects = tmp_path / "projects"
    projects.mkdir()
    config_dir = tmp_path / "nodo_config"
    monkeypatch.setenv("NODO_CONFIG_DIR", str(config_dir))
    workbench = DevelopmentWorkbench(projects)
    result = workbench.configure_blender_bridge(18767, False)
    saved = json.loads((config_dir / "blender_bridge.json").read_text(encoding="utf-8"))
    assert result["allowed_project_root"] == str(projects.resolve())
    assert saved["allowed_project_root"] == str(projects.resolve())
    assert workbench.blender_bridge_status()["configured"] is True
    assert workbench.blender_bridge_status()["reachable"] is False


def test_blender_and_nodo_choose_the_same_default_config_path(monkeypatch):
    addon = _load_addon_module()
    monkeypatch.delenv("NODO_CONFIG_DIR", raising=False)
    monkeypatch.delenv("NODO_HOME_DIR", raising=False)
    assert addon._config_path() == blender_bridge.bridge_config_path()


def test_blender_review_embeds_a_real_bounded_preview_image(tmp_path):
    import base64
    from nodo_edge.dev_workbench import DevelopmentWorkbench

    projects = tmp_path / "projects"
    projects.mkdir()
    workbench = DevelopmentWorkbench(projects)
    workbench.create_project("review_lab", "3d-scene", "Blender review embedding test")
    relative = "assets/blender/hero/front.png"
    preview = projects / "review_lab" / relative
    preview.parent.mkdir(parents=True)
    image_bytes = b"\x89PNG\r\n\x1a\nunit-test-preview"
    preview.write_bytes(image_bytes)
    workbench.blender_scene_apply = lambda project_id, asset_name, commands: {
        "outputs": [{"path": relative, "view": "front", "bytes": len(image_bytes)}],
        "results": [{"op": "render_review", "views": [{"path": relative, "view": "front"}]}],
    }
    result = workbench.blender_asset_review("review_lab", "hero")
    assert result["preview_embedded"] is True
    assert base64.b64decode(result["screenshot_base64"]) == image_bytes
    assert result["artistic_quality_status"] == "requires_human_or_model_visual_review"


_LOFT_COMMAND = {
    "op": "create_loft_mesh",
    "name": "OrganicTorso",
    "radial_segments": 24,
    "subdivisions": 3,
    "cap_ends": True,
    "smooth": True,
    "rings": [
        {"center": [0.0, 0.0, 0.0], "radius_a": 0.30, "radius_b": 0.24},
        {"center": [0.0, 0.0, 0.5], "radius_a": 0.42, "radius_b": 0.32},
        {"center": [0.05, 0.0, 1.0], "radius_a": 0.34, "radius_b": 0.28, "twist_degrees": 5.0},
        {"center": [0.08, 0.0, 1.5], "radius_a": 0.18, "radius_b": 0.17},
    ],
}


def test_loft_mesh_is_validated_and_builds_closed_continuous_surface():
    from collections import Counter

    addon = _load_addon_module()
    validated = blender_bridge.validate_commands([_LOFT_COMMAND])[0]
    vertices, faces = addon._loft_mesh_data(validated)

    assert len(vertices) == ((len(_LOFT_COMMAND["rings"])-1)*3+1)*24 + 2
    assert len(faces) == ((len(_LOFT_COMMAND["rings"])-1)*3)*24 + 48
    assert all(math.isfinite(value) for vertex in vertices for value in vertex)
    assert all(len(set(face)) == len(face) and all(0 <= index < len(vertices) for index in face) for face in faces)

    edge_uses = Counter()
    for face in faces:
        for index, start in enumerate(face):
            end = face[(index+1) % len(face)]
            edge_uses[tuple(sorted((start, end)))] += 1
    assert edge_uses and set(edge_uses.values()) == {2}, "Capped loft must be a closed two-manifold surface."

    # Quad strip panels triangulated for a non-zero area check.
    def cross(a, b):
        return (a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0])
    def sub(a, b):
        return tuple(a[i]-b[i] for i in range(3))
    for face in faces:
        for corner in range(1, len(face)-1):
            a, b, c = vertices[face[0]], vertices[face[corner]], vertices[face[corner+1]]
            normal = cross(sub(b, a), sub(c, a))
            assert sum(v*v for v in normal) > 1e-14


def test_loft_mesh_server_revalidation_and_invalid_specs():
    addon = _load_addon_module()
    payload = {"project_root": "/tmp/project", "asset_name": "test_asset", "commands": [_LOFT_COMMAND]}
    addon._validate_payload(payload)

    bad_path = {**_LOFT_COMMAND, "rings": [{"center": [0, 0, 0], "radius_a": .2, "radius_b": .2}] * 3}
    with pytest.raises(BlenderBridgeError, match="non-zero path"):
        blender_bridge.validate_commands([bad_path])

    bad_radius = {**_LOFT_COMMAND, "rings": [dict(ring, radius_a=0) for ring in _LOFT_COMMAND["rings"]]}
    with pytest.raises(BlenderBridgeError):
        blender_bridge.validate_commands([bad_radius])

    with pytest.raises(ValueError, match="non-zero path"):
        addon._validate_payload({**payload, "commands": [bad_path]})
