"""Local, allowlisted bridge from NODO agents to a running Blender instance.

The bridge never executes Python supplied by an agent. Agents send bounded JSON
commands (meshes, curves, materials, modifiers, rigs, renders and exports) to a
Blender add-on bound strictly to 127.0.0.1 and protected by a local bearer token.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

BRIDGE_VERSION = "1.2.0"
DEFAULT_PORT = 8765
MAX_COMMANDS = 128
MAX_REQUEST_BYTES = 2 * 1024 * 1024
MAX_VERTICES_PER_MESH = 120_000
MAX_FACES_PER_MESH = 180_000
MAX_CURVE_POINTS = 4096
MAX_BONES = 128

class BlenderBridgeError(ValueError):
    pass


def bridge_config_path() -> Path:
    configured = os.environ.get("NODO_CONFIG_DIR", "").strip()
    if configured:
        base = Path(configured).expanduser()
    else:
        from .config import private_home_dir
        base = private_home_dir()
    return base / "blender_bridge.json"


def configure_bridge(port: Any = DEFAULT_PORT, rotate_token: Any = False, allowed_project_root: Any = None) -> dict[str, Any]:
    if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise BlenderBridgeError("port must be an integer between 1024 and 65535.")
    if not isinstance(rotate_token, bool):
        raise BlenderBridgeError("rotate_token must be boolean.")
    if not isinstance(allowed_project_root, (str, os.PathLike)):
        raise BlenderBridgeError("allowed_project_root must be the configured NODO projects directory.")
    requested_root = Path(allowed_project_root).expanduser()
    if requested_root.is_symlink():
        raise BlenderBridgeError("The configured NODO projects directory cannot be a symlink.")
    allowed_root = requested_root.resolve()
    if not allowed_root.is_dir():
        raise BlenderBridgeError("The configured NODO projects directory must already exist.")
    path = bridge_config_path()
    if path.is_symlink():
        raise BlenderBridgeError("The Blender bridge config cannot be a symlink.")
    from .config import secure_private_directory, secure_private_file
    secure_private_directory(path.parent)
    existing: dict[str, Any] = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            existing = {}
    reusable_token = existing.get("token")
    reuse_existing = not rotate_token and isinstance(reusable_token, str) and len(reusable_token) >= 40
    token = reusable_token if reuse_existing else secrets.token_urlsafe(48)
    payload = {
        "schema": "nodo.blender-bridge-config.v1",
        "host": "127.0.0.1",
        "port": port,
        "allowed_project_root": str(allowed_root),
        "token": token,
        "bridge_version": BRIDGE_VERSION,
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    secure_private_file(path)
    return {
        "configured": True,
        "host": "127.0.0.1",
        "port": port,
        "allowed_project_root": str(allowed_root),
        "config_path": str(path),
        "token_created_or_rotated": not reuse_existing,
        "token_exposed": False,
        "next_step": "Install and enable integrations/blender/nodo_edge_bridge.py in Blender, then call dev_blender_bridge_status.",
        "security": "Loopback only; bearer token stored in the user's private NODO config directory; no remote bind and no agent-supplied Python execution.",
    }


def _read_config() -> dict[str, Any]:
    path = bridge_config_path()
    if not path.is_file():
        raise BlenderBridgeError("Blender bridge is not configured. Call dev_blender_bridge_configure first.")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BlenderBridgeError(f"Cannot read Blender bridge configuration: {exc}") from exc
    if config.get("schema") != "nodo.blender-bridge-config.v1" or config.get("host") != "127.0.0.1":
        raise BlenderBridgeError("Blender bridge configuration is invalid or does not use loopback.")
    allowed_root = config.get("allowed_project_root")
    if not isinstance(allowed_root, str) or not Path(allowed_root).is_absolute():
        raise BlenderBridgeError("Blender bridge allowed project root is invalid.")
    port, token = config.get("port"), config.get("token")
    if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise BlenderBridgeError("Blender bridge port is invalid.")
    if not isinstance(token, str) or len(token) < 40:
        raise BlenderBridgeError("Blender bridge token is missing or too short.")
    return config


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _request(method: str, route: str, payload: dict[str, Any] | None = None, timeout: float = 120.0) -> dict[str, Any]:
    config = _read_config()
    if route not in {"/health", "/v1/execute"}:
        raise BlenderBridgeError("Unsupported Blender bridge route.")
    url = f"http://127.0.0.1:{config['port']}{route}"
    data = None if payload is None else json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if data is not None and len(data) > MAX_REQUEST_BYTES:
        raise BlenderBridgeError(f"Blender command payload exceeds {MAX_REQUEST_BYTES} bytes.")
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {config['token']}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Host": f"127.0.0.1:{config['port']}",
            "Connection": "close",
        },
    )
    try:
        opener = urllib.request.build_opener(_NoRedirectHandler)
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_REQUEST_BYTES + 1)
            if len(raw) > MAX_REQUEST_BYTES:
                raise BlenderBridgeError("Blender bridge response exceeded the safety limit.")
            result = json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read(4096).decode("utf-8", errors="replace")
        raise BlenderBridgeError(f"Blender bridge HTTP {exc.code}: {detail[:900]}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise BlenderBridgeError(f"Blender bridge is unreachable at 127.0.0.1:{config['port']}: {exc}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BlenderBridgeError("Blender bridge returned invalid JSON.") from exc
    if not isinstance(result, dict):
        raise BlenderBridgeError("Blender bridge returned an unexpected response shape.")
    if result.get("ok") is False:
        raise BlenderBridgeError(str(result.get("error", "Blender command failed"))[:1200])
    return result


def bridge_status() -> dict[str, Any]:
    try:
        config = _read_config()
    except BlenderBridgeError as exc:
        return {"configured": False, "reachable": False, "error": str(exc), "token_exposed": False}
    try:
        result = _request("GET", "/health", timeout=3.0)
        return {
            "configured": True,
            "reachable": bool(result.get("ok")),
            "host": "127.0.0.1",
            "port": config["port"],
            "bridge_version": result.get("bridge_version"),
            "blender_version": result.get("blender_version"),
            "scene_objects": result.get("scene_objects"),
            "supported_operations": result.get("supported_operations", []),
            "token_exposed": False,
        }
    except BlenderBridgeError as exc:
        return {"configured": True, "reachable": False, "host": "127.0.0.1", "port": config["port"], "error": str(exc), "token_exposed": False}


_OP_KEYS: dict[str, set[str]] = {
    "reset_collection": {"op"},
    "create_material": {"op", "name", "base_color", "metallic", "roughness", "alpha", "subsurface", "coat", "emission_color", "emission_strength"},
    "load_pbr_textures": {"op", "material_name", "base_color_path", "normal_path", "roughness_path", "metallic_path", "displacement_path", "normal_strength", "displacement_strength"},
    "create_mesh": {"op", "name", "vertices", "faces", "material_names", "face_materials", "smooth"},
    "create_loft_mesh": {"op", "name", "rings", "radial_segments", "subdivisions", "cap_ends", "smooth", "material_name"},
    "create_curve": {"op", "name", "points", "bevel_depth", "resolution", "cyclic", "material_name"},
    "apply_modifier": {"op", "object_name", "modifier", "properties"},
    "shade_smooth": {"op", "object_name", "smooth"},
    "uv_unwrap": {"op", "object_name", "method", "margin"},
    "set_object_transform": {"op", "object_name", "location", "rotation_degrees", "scale"},
    "create_armature": {"op", "name", "bones"},
    "bind_weights": {"op", "object_name", "armature_name", "weights", "normalize"},
    "render_review": {"op", "views", "resolution", "samples"},
    "audit_collection": {"op"},
    "export_glb": {"op", "filename", "animations"},
}


def _finite_number(value: Any, label: str, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) or not low <= float(value) <= high:
        raise BlenderBridgeError(f"{label} must be finite and between {low} and {high}.")
    return float(value)


def _vec(value: Any, label: str, low: float = -10000, high: float = 10000) -> list[float]:
    if not isinstance(value, (list, tuple)) or len(value) != 3:
        raise BlenderBridgeError(f"{label} must be a 3-number array.")
    return [_finite_number(item, f"{label}[{index}]", low, high) for index, item in enumerate(value)]


def validate_commands(commands: Any) -> list[dict[str, Any]]:
    if not isinstance(commands, list) or not 1 <= len(commands) <= MAX_COMMANDS:
        raise BlenderBridgeError(f"commands must contain 1-{MAX_COMMANDS} operations.")
    total_vertices = total_faces = 0
    cleaned: list[dict[str, Any]] = []
    for index, command in enumerate(commands):
        if not isinstance(command, dict):
            raise BlenderBridgeError(f"commands[{index}] must be an object.")
        op = command.get("op")
        if op not in _OP_KEYS:
            raise BlenderBridgeError(f"commands[{index}].op is not supported.")
        extras = set(command) - _OP_KEYS[op]
        if extras:
            raise BlenderBridgeError(f"commands[{index}] has unsupported fields: {', '.join(sorted(extras))}.")
        item = dict(command)
        if op in {"create_material", "create_mesh", "create_curve", "create_armature"}:
            name = item.get("name")
            if not isinstance(name, str) or not name.strip() or len(name) > 80 or "\x00" in name:
                raise BlenderBridgeError(f"commands[{index}].name must contain 1-80 safe characters.")
        if op == "create_material":
            color = item.get("base_color", [0.8, 0.8, 0.8, 1.0])
            if not isinstance(color, (list, tuple)) or len(color) not in {3, 4}:
                raise BlenderBridgeError("create_material.base_color must have 3 or 4 channels.")
            item["base_color"] = [_finite_number(x, "base_color", 0, 1) for x in color]
            for field, default, high in (("metallic", 0.0, 1.0), ("roughness", .5, 1.0), ("alpha", 1.0, 1.0), ("subsurface", 0.0, 1.0), ("coat", 0.0, 1.0), ("emission_strength", 0.0, 20.0)):
                item[field] = _finite_number(item.get(field, default), field, 0, high)
            if "emission_color" in item:
                item["emission_color"] = _vec(item["emission_color"], "emission_color", 0, 1)
        elif op == "load_pbr_textures":
            material_name = item.get("material_name")
            if not isinstance(material_name, str) or not material_name.strip() or len(material_name) > 80:
                raise BlenderBridgeError("load_pbr_textures.material_name is invalid.")
            for field in ("base_color_path", "normal_path", "roughness_path", "metallic_path", "displacement_path"):
                value = item.get(field)
                if value is not None:
                    if not isinstance(value, str) or not value.strip() or len(value) > 240 or "\\" in value or "\x00" in value:
                        raise BlenderBridgeError(f"load_pbr_textures.{field} must be a safe project-relative POSIX path.")
                    candidate = Path(value)
                    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
                        raise BlenderBridgeError(f"load_pbr_textures.{field} cannot escape the project.")
            if not any(item.get(field) for field in ("base_color_path", "normal_path", "roughness_path", "metallic_path", "displacement_path")):
                raise BlenderBridgeError("At least one PBR map path is required.")
            item["normal_strength"] = _finite_number(item.get("normal_strength", 1.0), "normal_strength", 0, 3)
            item["displacement_strength"] = _finite_number(item.get("displacement_strength", 0.02), "displacement_strength", 0, 0.5)
        elif op == "create_loft_mesh":
            rings = item.get("rings")
            if not isinstance(rings, list) or not 3 <= len(rings) <= 48:
                raise BlenderBridgeError("create_loft_mesh.rings must contain 3-48 cross-section controls.")
            checked_rings = []
            for ring_index, ring in enumerate(rings):
                if not isinstance(ring, dict) or set(ring) - {"center", "radius_a", "radius_b", "twist_degrees"}:
                    raise BlenderBridgeError(f"rings[{ring_index}] contains invalid properties.")
                center = _vec(ring.get("center"), f"rings[{ring_index}].center", -1000, 1000)
                radius_a = _finite_number(ring.get("radius_a"), f"rings[{ring_index}].radius_a", .002, 100)
                radius_b = _finite_number(ring.get("radius_b"), f"rings[{ring_index}].radius_b", .002, 100)
                twist = _finite_number(ring.get("twist_degrees", 0), f"rings[{ring_index}].twist_degrees", -1800, 1800)
                checked_rings.append({"center": center, "radius_a": radius_a, "radius_b": radius_b, "twist_degrees": twist})
            item["rings"] = checked_rings
            radial_segments = item.get("radial_segments", 32)
            subdivisions = item.get("subdivisions", 4)
            if isinstance(radial_segments, bool) or not isinstance(radial_segments, int) or not 8 <= radial_segments <= 96:
                raise BlenderBridgeError("create_loft_mesh.radial_segments must be an integer from 8 to 96.")
            if isinstance(subdivisions, bool) or not isinstance(subdivisions, int) or not 1 <= subdivisions <= 8:
                raise BlenderBridgeError("create_loft_mesh.subdivisions must be an integer from 1 to 8.")
            item["radial_segments"] = radial_segments
            item["subdivisions"] = subdivisions
            if not isinstance(item.get("cap_ends", True), bool) or not isinstance(item.get("smooth", True), bool):
                raise BlenderBridgeError("create_loft_mesh cap_ends and smooth must be booleans.")
            material_name = item.get("material_name")
            if material_name is not None and (not isinstance(material_name, str) or not material_name.strip() or len(material_name) > 80):
                raise BlenderBridgeError("create_loft_mesh.material_name is invalid.")
            ring_count = (len(checked_rings) - 1) * item["subdivisions"] + 1
            total_vertices += ring_count * item["radial_segments"] + (2 if item.get("cap_ends", True) else 0)
            total_faces += (ring_count - 1) * item["radial_segments"] + (2 * item["radial_segments"] if item.get("cap_ends", True) else 0)
            centers = [ring["center"] for ring in checked_rings]
            if all(sum((centers[i][axis] - centers[0][axis]) ** 2 for axis in range(3)) <= 1e-12 for i in range(1, len(centers))):
                raise BlenderBridgeError("create_loft_mesh ring centers must define a non-zero path.")
        elif op == "create_mesh":
            vertices, faces = item.get("vertices"), item.get("faces")
            if not isinstance(vertices, list) or not 3 <= len(vertices) <= MAX_VERTICES_PER_MESH:
                raise BlenderBridgeError(f"create_mesh.vertices must contain 3-{MAX_VERTICES_PER_MESH} points.")
            if not isinstance(faces, list) or not 1 <= len(faces) <= MAX_FACES_PER_MESH:
                raise BlenderBridgeError(f"create_mesh.faces must contain 1-{MAX_FACES_PER_MESH} polygons.")
            item["vertices"] = [_vec(vertex, f"vertices[{vertex_index}]") for vertex_index, vertex in enumerate(vertices)]
            checked_faces = []
            for face_index, face in enumerate(faces):
                if not isinstance(face, (list, tuple)) or not 3 <= len(face) <= 16:
                    raise BlenderBridgeError(f"faces[{face_index}] must contain 3-16 vertex indices.")
                ids = []
                for vertex_id in face:
                    if isinstance(vertex_id, bool) or not isinstance(vertex_id, int) or not 0 <= vertex_id < len(vertices):
                        raise BlenderBridgeError(f"faces[{face_index}] contains an invalid vertex index.")
                    ids.append(vertex_id)
                if len(set(ids)) != len(ids):
                    raise BlenderBridgeError(f"faces[{face_index}] contains duplicate vertex indices.")
                checked_faces.append(ids)
            item["faces"] = checked_faces
            material_names = item.get("material_names", [])
            if not isinstance(material_names, list) or len(material_names) > 32 or any(not isinstance(x, str) or not x or len(x) > 80 for x in material_names):
                raise BlenderBridgeError("create_mesh.material_names must contain up to 32 safe names.")
            face_mats = item.get("face_materials", [])
            if face_mats and (not isinstance(face_mats, list) or len(face_mats) != len(faces) or any(isinstance(x, bool) or not isinstance(x, int) or not 0 <= x < max(1, len(material_names)) for x in face_mats)):
                raise BlenderBridgeError("create_mesh.face_materials must map every face to a declared material slot.")
            if "smooth" in item and not isinstance(item["smooth"], bool):
                raise BlenderBridgeError("create_mesh.smooth must be boolean.")
            total_vertices += len(vertices); total_faces += len(faces)
        elif op == "create_curve":
            points = item.get("points")
            if not isinstance(points, list) or not 2 <= len(points) <= MAX_CURVE_POINTS:
                raise BlenderBridgeError(f"create_curve.points must contain 2-{MAX_CURVE_POINTS} points.")
            item["points"] = [_vec(point, f"points[{point_index}]") for point_index, point in enumerate(points)]
            item["bevel_depth"] = _finite_number(item.get("bevel_depth", .01), "bevel_depth", .0001, 2.0)
            item["resolution"] = int(_finite_number(item.get("resolution", 8), "resolution", 1, 24))
            if not isinstance(item.get("cyclic", False), bool):
                raise BlenderBridgeError("create_curve.cyclic must be boolean.")
            if item.get("material_name") is not None and (not isinstance(item["material_name"], str) or len(item["material_name"]) > 80):
                raise BlenderBridgeError("create_curve.material_name is invalid.")
        elif op == "apply_modifier":
            if not isinstance(item.get("object_name"), str) or not item["object_name"] or len(item["object_name"]) > 80:
                raise BlenderBridgeError("apply_modifier.object_name is invalid.")
            if item.get("modifier") not in {"SUBSURF", "BEVEL", "SOLIDIFY", "MIRROR", "WEIGHTED_NORMAL", "REMESH", "DECIMATE", "SMOOTH"}:
                raise BlenderBridgeError("apply_modifier.modifier is not allowlisted.")
            props = item.get("properties", {})
            modifier_keys = {
                "SUBSURF": {"levels", "render_levels", "subdivision_type"},
                "BEVEL": {"width", "segments", "limit_method", "angle_limit"},
                "SOLIDIFY": {"thickness", "offset", "use_even_offset"},
                "MIRROR": {"use_axis", "use_clip", "use_mirror_merge"},
                "WEIGHTED_NORMAL": {"keep_sharp", "weight", "thresh"},
                "REMESH": {"mode", "voxel_size", "octree_depth", "use_smooth_shade"},
                "DECIMATE": {"ratio", "use_collapse_triangulate"},
                "SMOOTH": {"factor", "iterations"},
            }[item["modifier"]]
            if not isinstance(props, dict) or len(props) > 16 or set(props) - modifier_keys:
                raise BlenderBridgeError("apply_modifier.properties contains unsupported settings.")
            if item["modifier"] == "SUBSURF":
                for key in ("levels", "render_levels"):
                    if key in props and (isinstance(props[key], bool) or not isinstance(props[key], int) or not 0 <= props[key] <= 4):
                        raise BlenderBridgeError(f"SUBSURF.{key} must be 0-4.")
            if item["modifier"] == "BEVEL":
                if "width" in props: _finite_number(props["width"], "BEVEL.width", .0001, 1.0)
                if "segments" in props and (isinstance(props["segments"], bool) or not isinstance(props["segments"], int) or not 1 <= props["segments"] <= 12):
                    raise BlenderBridgeError("BEVEL.segments must be 1-12.")
            if item["modifier"] == "DECIMATE" and "ratio" in props: _finite_number(props["ratio"], "DECIMATE.ratio", .02, 1.0)
            if item["modifier"] == "REMESH" and "voxel_size" in props: _finite_number(props["voxel_size"], "REMESH.voxel_size", .001, .5)
            if item["modifier"] == "SMOOTH" and "factor" in props: _finite_number(props["factor"], "SMOOTH.factor", 0, 1)
            item["properties"] = props
        elif op == "shade_smooth":
            if not isinstance(item.get("object_name"), str) or not isinstance(item.get("smooth", True), bool):
                raise BlenderBridgeError("shade_smooth requires object_name and boolean smooth.")
        elif op == "uv_unwrap":
            if not isinstance(item.get("object_name"), str) or item.get("method", "SMART") not in {"SMART", "ANGLE"}:
                raise BlenderBridgeError("uv_unwrap requires object_name and method SMART or ANGLE.")
            item["margin"] = _finite_number(item.get("margin", .02), "uv_unwrap.margin", 0, .2)
        elif op == "set_object_transform":
            if not isinstance(item.get("object_name"), str): raise BlenderBridgeError("set_object_transform requires object_name.")
            for field in ("location", "rotation_degrees", "scale"):
                if field in item: item[field] = _vec(item[field], field)
        elif op == "create_armature":
            bones = item.get("bones")
            if not isinstance(bones, list) or not 1 <= len(bones) <= MAX_BONES:
                raise BlenderBridgeError(f"create_armature.bones must contain 1-{MAX_BONES} items.")
            names = set()
            clean_bones = []
            for bone_index, bone in enumerate(bones):
                if not isinstance(bone, dict) or set(bone) - {"name", "head", "tail", "parent", "deform"}:
                    raise BlenderBridgeError(f"bones[{bone_index}] has invalid fields.")
                bone_name = bone.get("name")
                if not isinstance(bone_name, str) or not bone_name or len(bone_name) > 64 or bone_name in names:
                    raise BlenderBridgeError(f"bones[{bone_index}].name must be unique and 1-64 chars.")
                names.add(bone_name)
                clean_bone = {"name": bone_name, "head": _vec(bone.get("head"), "bone.head"), "tail": _vec(bone.get("tail"), "bone.tail"), "parent": bone.get("parent"), "deform": bool(bone.get("deform", True))}
                if clean_bone["parent"] is not None and clean_bone["parent"] == bone_name:
                    raise BlenderBridgeError("A bone cannot parent itself.")
                clean_bones.append(clean_bone)
            if any(bone["parent"] is not None and bone["parent"] not in names for bone in clean_bones):
                raise BlenderBridgeError("Every bone parent must refer to a bone in the same armature.")
            item["bones"] = clean_bones
        elif op == "bind_weights":
            weights = item.get("weights")
            if not isinstance(item.get("object_name"), str) or not isinstance(item.get("armature_name"), str):
                raise BlenderBridgeError("bind_weights requires object_name and armature_name.")
            if not isinstance(weights, list) or not 1 <= len(weights) <= MAX_VERTICES_PER_MESH:
                raise BlenderBridgeError("bind_weights.weights must contain 1-120000 vertex weight maps.")
            checked_weights = []
            for weight_map in weights:
                if not isinstance(weight_map, dict) or len(weight_map) > 8:
                    raise BlenderBridgeError("Each vertex can have at most eight bone influences.")
                checked_weights.append({str(name): _finite_number(value, "bone weight", 0, 1) for name, value in weight_map.items()})
            item["weights"] = checked_weights
        elif op == "render_review":
            views = item.get("views", ["front", "side", "back", "three_quarter"])
            if not isinstance(views, list) or not 1 <= len(views) <= 6 or any(view not in {"front", "side", "back", "top", "three_quarter", "opposite_three_quarter"} for view in views):
                raise BlenderBridgeError("render_review.views contains unsupported camera names.")
            item["views"] = views
            item["resolution"] = int(_finite_number(item.get("resolution", 1024), "resolution", 256, 2048))
            item["samples"] = int(_finite_number(item.get("samples", 64), "samples", 8, 256))
        elif op == "export_glb":
            filename = item.get("filename", "character.glb")
            if not isinstance(filename, str) or not filename.lower().endswith(".glb") or len(filename) > 96 or Path(filename).name != filename or filename in {".", ".."}:
                raise BlenderBridgeError("export_glb.filename must be a simple .glb filename.")
            item["filename"] = filename
            if not isinstance(item.get("animations", True), bool):
                raise BlenderBridgeError("export_glb.animations must be boolean.")
        cleaned.append(item)
    if total_vertices > MAX_VERTICES_PER_MESH or total_faces > MAX_FACES_PER_MESH:
        raise BlenderBridgeError("The combined geometry batch exceeds the 120k-vertex / 180k-face budget.")
    return cleaned


def run_commands(project_root: Path, asset_name: Any, commands: Any) -> dict[str, Any]:
    if not isinstance(asset_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}", asset_name) or asset_name in {".", ".."}:
        raise BlenderBridgeError("asset_name must be a safe 1-48 character slug.")
    project_root = Path(project_root).resolve()
    if not project_root.is_dir():
        raise BlenderBridgeError("Project directory does not exist.")
    checked = validate_commands(commands)
    result = _request("POST", "/v1/execute", {
        "project_root": str(project_root),
        "asset_name": asset_name,
        "commands": checked,
    }, timeout=180.0)
    outputs = result.get("outputs", [])
    for output in outputs:
        if isinstance(output, dict) and isinstance(output.get("path"), str):
            candidate = (project_root / output["path"]).resolve()
            if project_root not in candidate.parents and candidate != project_root:
                raise BlenderBridgeError("Blender bridge returned a path outside the current project.")
            if candidate.is_file():
                output["sha256"] = hashlib.sha256(candidate.read_bytes()).hexdigest()
                output["bytes"] = candidate.stat().st_size
    return {"ok": True, "asset_name": asset_name, "command_count": len(checked), **result}
