"""NODO Studio: safe, file-backed scene graph and engine exchange helpers.

The core remains engine-neutral. Engine adapters are scripts executed by the
corresponding editor (Godot/Blender/Unreal); NODO never launches arbitrary
project scripts itself.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from pathlib import Path
from typing import Any

from .config import secure_private_directory, secure_private_file

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
_NODE_TYPES = {"group", "node2d", "sprite2d", "collision2d", "node3d", "mesh3d", "light3d", "camera3d", "audio", "marker"}
_ALLOWED_NODE_KEYS = {"id", "name", "type", "parent_id", "position", "rotation", "scale", "asset_ref", "material_ref", "visible", "tags", "metadata"}
_MAX_NODES = 512
_MAX_SCENE_BYTES = 2 * 1024 * 1024


class StudioError(ValueError):
    pass


def _id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise StudioError(f"{label} must use 1-48 letters, digits, underscore or hyphen.")
    return value


def _json_bytes(payload: Any) -> bytes:
    try:
        raw = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise StudioError("Scene contains non-JSON or non-finite values.") from exc
    if len(raw) > _MAX_SCENE_BYTES:
        raise StudioError("Scene manifest exceeds 2 MiB.")
    return raw


def _project(root: Path, project_id: Any) -> Path:
    safe = _id(project_id, "project_id")
    base = root.resolve()
    path = root / safe
    if path.is_symlink():
        raise StudioError("Project directory cannot be a symlink.")
    resolved = path.resolve(strict=True)
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise StudioError("Project escapes the configured workspace.") from exc
    if not resolved.is_dir():
        raise StudioError("Project was not found.")
    return resolved


def _relative_file(project: Path, relative: Any, *, must_exist: bool = True) -> Path:
    if not isinstance(relative, str) or not relative.strip() or len(relative) > 240 or "\\" in relative or "\x00" in relative:
        raise StudioError("Path must be a normalized relative POSIX path.")
    rel = Path(relative)
    if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise StudioError("Only normalized relative paths inside the project are allowed.")
    current = project
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise StudioError("Symbolic links are not allowed in Studio project paths.")
    resolved = current.resolve(strict=must_exist)
    try:
        resolved.relative_to(project)
    except ValueError as exc:
        raise StudioError("Path escapes the project directory.") from exc
    if must_exist and not resolved.is_file():
        raise StudioError("Requested project asset is not a regular file.")
    return resolved


def _vec(value: Any, name: str, default: list[float]) -> list[float]:
    if value is None:
        return default[:]
    if not isinstance(value, (list, tuple)) or len(value) != 3:
        raise StudioError(f"{name} must be an array of exactly three finite numbers.")
    out = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, (int, float)) or not math.isfinite(float(item)):
            raise StudioError(f"{name} must contain finite numbers only.")
        if abs(float(item)) > 1_000_000:
            raise StudioError(f"{name} values must be within +/-1,000,000.")
        out.append(float(item))
    return out


def _validate_node(node: Any, project: Path) -> dict[str, Any]:
    if not isinstance(node, dict):
        raise StudioError("Each scene node must be an object.")
    extra = set(node) - _ALLOWED_NODE_KEYS
    if extra:
        raise StudioError(f"Unsupported node fields: {', '.join(sorted(extra))}.")
    nid = _id(node.get("id"), "node.id")
    ntype = node.get("type", "node3d")
    if ntype not in _NODE_TYPES:
        raise StudioError(f"Unsupported node type: {ntype}.")
    name = node.get("name", nid)
    if not isinstance(name, str) or not 1 <= len(name) <= 120:
        raise StudioError("node.name must contain 1-120 characters.")
    parent = node.get("parent_id")
    if parent is not None:
        parent = _id(parent, "node.parent_id")
    asset_ref = node.get("asset_ref")
    if asset_ref is not None:
        _relative_file(project, asset_ref, must_exist=True)
    material_ref = node.get("material_ref")
    if material_ref is not None:
        _relative_file(project, material_ref, must_exist=True)
    visible = node.get("visible", True)
    if not isinstance(visible, bool):
        raise StudioError("node.visible must be boolean.")
    tags = node.get("tags", [])
    if not isinstance(tags, list) or len(tags) > 32 or any(not isinstance(t, str) or len(t) > 48 for t in tags):
        raise StudioError("node.tags must be an array of up to 32 short strings.")
    metadata = node.get("metadata", {})
    if not isinstance(metadata, dict):
        raise StudioError("node.metadata must be an object no larger than 4 KiB.")
    try:
        metadata_size = len(json.dumps(metadata, ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise StudioError("node.metadata must contain finite JSON values only.") from exc
    if metadata_size > 4096:
        raise StudioError("node.metadata must be an object no larger than 4 KiB.")
    return {
        "id": nid, "name": name, "type": ntype, "parent_id": parent,
        "position": _vec(node.get("position"), "node.position", [0.0, 0.0, 0.0]),
        "rotation": _vec(node.get("rotation"), "node.rotation", [0.0, 0.0, 0.0]),
        "scale": _vec(node.get("scale"), "node.scale", [1.0, 1.0, 1.0]),
        "asset_ref": asset_ref, "material_ref": material_ref, "visible": visible,
        "tags": tags, "metadata": metadata,
    }


def _validate_scene(scene: Any, project: Path) -> dict[str, Any]:
    if not isinstance(scene, dict) or scene.get("schema") != "nodo.studio.scene.v1":
        raise StudioError("Invalid NODO Studio scene schema.")
    if scene.get("dimension") not in {"2d", "3d"}:
        raise StudioError("Scene dimension must be 2d or 3d.")
    version = scene.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise StudioError("Scene version must be a positive integer.")
    nodes = scene.get("nodes")
    if not isinstance(nodes, list) or len(nodes) > _MAX_NODES:
        raise StudioError(f"Scene must contain at most {_MAX_NODES} nodes.")
    cleaned = [_validate_node(item, project) for item in nodes]
    ids = [node["id"] for node in cleaned]
    if len(ids) != len(set(ids)):
        raise StudioError("Scene contains duplicate node IDs.")
    idset = set(ids)
    for node in cleaned:
        if node["parent_id"] is not None and node["parent_id"] not in idset:
            raise StudioError(f"Node {node['id']} references missing parent {node['parent_id']}.")
    parents = {node["id"]: node["parent_id"] for node in cleaned}
    for node_id in ids:
        seen: set[str] = set()
        current = node_id
        while current is not None:
            if current in seen:
                raise StudioError(f"Scene graph cycle detected at node {current}.")
            seen.add(current)
            current = parents.get(current)
    title = scene.get("title", "NODO Scene")
    if not isinstance(title, str) or not 1 <= len(title) <= 120:
        raise StudioError("Scene title must contain 1-120 characters.")
    engine = scene.get("engine", "generic")
    if engine not in {"generic", "godot4", "blender", "unreal5", "unity_urp", "threejs"}:
        raise StudioError("Unsupported target engine.")
    metadata = scene.get("metadata", {})
    if not isinstance(metadata, dict):
        raise StudioError("scene.metadata must be an object.")
    try:
        metadata_size = len(json.dumps(metadata, ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise StudioError("scene.metadata must contain finite JSON values only.") from exc
    if metadata_size > 16 * 1024:
        raise StudioError("scene.metadata exceeds 16 KiB.")
    return {"schema": "nodo.studio.scene.v1", "scene_id": _id(scene.get("scene_id"), "scene_id"), "title": title,
            "dimension": scene["dimension"], "engine": engine, "version": version, "nodes": cleaned,
            "created_at": scene.get("created_at"), "updated_at": scene.get("updated_at"),
            "metadata": metadata}


def create_scene(root: Path, project_id: Any, scene_id: Any, title: Any, dimension: Any = "3d", engine: Any = "generic") -> dict[str, Any]:
    project = _project(root, project_id)
    safe_scene = _id(scene_id, "scene_id")
    if not isinstance(title, str) or not 1 <= len(title) <= 120:
        raise StudioError("title must contain 1-120 characters.")
    if dimension not in {"2d", "3d"} or engine not in {"generic", "godot4", "blender", "unreal5", "unity_urp", "threejs"}:
        raise StudioError("Unsupported dimension or engine.")
    folder = project / "studio" / "scenes"
    secure_private_directory(folder)
    target = folder / f"{safe_scene}.nodo-scene.json"
    if target.exists():
        raise StudioError("Scene already exists; choose a new scene_id.")
    now = time.time()
    from datetime import datetime, timezone
    stamp = datetime.fromtimestamp(now, timezone.utc).isoformat()
    payload = {"schema": "nodo.studio.scene.v1", "scene_id": safe_scene, "title": title, "dimension": dimension,
               "engine": engine, "version": 1, "nodes": [{"id": "root", "name": title, "type": "group" if dimension == "2d" else "node3d",
               "parent_id": None, "position": [0, 0, 0], "rotation": [0, 0, 0], "scale": [1, 1, 1], "visible": True, "tags": ["root"], "metadata": {}}],
               "created_at": stamp, "updated_at": stamp, "metadata": {"coordinate_system": "Y-up", "rotation_unit": "degrees", "units": "meters" if dimension == "3d" else "tiles"}}
    target.write_bytes(_json_bytes(_validate_scene(payload, project)))
    secure_private_file(target)
    return {"scene_id": safe_scene, "scene_path": target.relative_to(project).as_posix(), "version": 1, "node_count": 1, "created": True}


def read_scene(root: Path, project_id: Any, scene_path: Any) -> dict[str, Any]:
    project = _project(root, project_id)
    path = _relative_file(project, scene_path, must_exist=True)
    if path.stat().st_size > _MAX_SCENE_BYTES:
        raise StudioError("Scene manifest exceeds 2 MiB.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise StudioError("Scene manifest is not valid UTF-8 JSON.") from exc
    return _validate_scene(payload, project)


def edit_scene(root: Path, project_id: Any, scene_path: Any, expected_version: Any, operations: Any) -> dict[str, Any]:
    project = _project(root, project_id)
    path = _relative_file(project, scene_path, must_exist=True)
    scene = read_scene(root, project_id, scene_path)
    if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version != scene["version"]:
        raise StudioError(f"Version conflict: expected {scene['version']}, received {expected_version}.")
    if not isinstance(operations, list) or not 1 <= len(operations) <= 64:
        raise StudioError("operations must contain 1-64 scene edits.")
    nodes = {node["id"]: node for node in scene["nodes"]}
    for op in operations:
        if not isinstance(op, dict) or op.get("op") not in {"add", "update", "remove"}:
            raise StudioError("Each operation must be add, update or remove.")
        action = op["op"]
        allowed_operation_keys = {"add": {"op", "node"}, "update": {"op", "id", "patch"}, "remove": {"op", "id"}}[action]
        if set(op) - allowed_operation_keys:
            raise StudioError(f"Operation {action} contains unsupported fields.")
        if action == "add":
            node = _validate_node(op.get("node"), project)
            if node["id"] in nodes:
                raise StudioError(f"Node {node['id']} already exists.")
            nodes[node["id"]] = node
        elif action == "update":
            node_id = _id(op.get("id"), "operation.id")
            if node_id not in nodes:
                raise StudioError(f"Node {node_id} does not exist.")
            patch = op.get("patch")
            if not isinstance(patch, dict) or set(patch) - (_ALLOWED_NODE_KEYS - {"id"}):
                raise StudioError("Update patch contains unsupported fields.")
            candidate = dict(nodes[node_id]); candidate.update(patch); candidate["id"] = node_id
            nodes[node_id] = _validate_node(candidate, project)
        else:
            node_id = _id(op.get("id"), "operation.id")
            if node_id == "root":
                raise StudioError("The scene root cannot be removed.")
            if node_id not in nodes:
                raise StudioError(f"Node {node_id} does not exist.")
            descendants = {node_id}
            changed = True
            while changed:
                changed = False
                for item in nodes.values():
                    if item["parent_id"] in descendants and item["id"] not in descendants:
                        descendants.add(item["id"]); changed = True
            for item_id in descendants:
                nodes.pop(item_id, None)
    from datetime import datetime, timezone
    updated = dict(scene)
    updated["nodes"] = list(nodes.values())
    updated["version"] += 1
    updated["updated_at"] = datetime.now(timezone.utc).isoformat()
    updated = _validate_scene(updated, project)
    history = project / ".nodo-studio" / "history"
    secure_private_directory(history)
    hist_file = history / f"{scene['scene_id']}.v{scene['version']}.json"
    if not hist_file.exists():
        hist_file.write_bytes(_json_bytes(scene)); secure_private_file(hist_file)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_bytes(_json_bytes(updated)); secure_private_file(temp)
    temp.replace(path)
    return {"scene_id": scene["scene_id"], "scene_path": str(scene_path), "previous_version": scene["version"], "version": updated["version"], "node_count": len(updated["nodes"]), "operations_applied": len(operations), "history_snapshot": hist_file.relative_to(project).as_posix()}


def validate_scene(root: Path, project_id: Any, scene_path: Any) -> dict[str, Any]:
    scene = read_scene(root, project_id, scene_path)
    by_type: dict[str, int] = {}
    for node in scene["nodes"]:
        by_type[node["type"]] = by_type.get(node["type"], 0) + 1
    warnings = []
    if not any(n["type"] in {"camera3d", "node2d"} for n in scene["nodes"]):
        warnings.append("Scene has no explicit camera/view node.")
    if scene["dimension"] == "3d" and not any(n["type"] in {"light3d", "mesh3d"} for n in scene["nodes"]):
        warnings.append("3D scene has no mesh or light nodes yet.")
    return {"schema": "nodo.studio.scene-validation.v1", "status": "passed_with_warnings" if warnings else "passed", "scene_id": scene["scene_id"], "version": scene["version"], "node_count": len(scene["nodes"]), "node_types": by_type, "warnings": warnings, "checks": ["json_schema", "unique_ids", "parent_references", "hierarchy_cycles", "transform_finiteness", "asset_path_confinement"]}




def create_asset_variant(root: Path, project_id: Any, asset_id: Any, source_path: Any, variant_type: Any = "material", variant_name: Any = "default", overrides: Any = None) -> dict[str, Any]:
    project = _project(root, project_id)
    source = _relative_file(project, source_path, must_exist=True)
    safe_asset = _id(asset_id, "asset_id")
    safe_variant = _id(variant_name, "variant_name")
    if variant_type not in {"material", "colorway", "lod", "platform", "lighting", "fx"}:
        raise StudioError("variant_type must be material, colorway, lod, platform, lighting or fx.")
    if overrides is None: overrides = {}
    if not isinstance(overrides, dict) or len(overrides) > 24 or len(json.dumps(overrides, ensure_ascii=False)) > 8192:
        raise StudioError("overrides must be an object of at most 8 KiB.")
    allowed = {"base_color", "roughness", "metallic", "emissive", "scale", "target_platform", "quality", "lod_ratio", "light_intensity", "particle_density", "notes"}
    extra = set(overrides) - allowed
    if extra: raise StudioError(f"Unsupported variant override fields: {', '.join(sorted(extra))}.")
    for key in ("roughness", "metallic", "light_intensity", "particle_density", "lod_ratio"):
        if key in overrides and (isinstance(overrides[key], bool) or not isinstance(overrides[key], (int, float)) or not math.isfinite(float(overrides[key]))):
            raise StudioError(f"{key} must be a finite number.")
    out_dir = project / "studio" / "variants" / safe_asset
    secure_private_directory(out_dir)
    out = out_dir / f"{safe_variant}.variant.json"
    if out.exists(): raise StudioError("Variant already exists; choose another variant_name.")
    rel_source = source.relative_to(project).as_posix()
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    payload = {"schema": "nodo.studio.asset-variant.v1", "asset_id": safe_asset, "variant_id": safe_variant,
               "variant_type": variant_type, "source": rel_source, "source_sha256": digest,
               "overrides": overrides, "generated_by": "NODO Studio", "limitations": ["This is a non-destructive variant manifest; it does not bake textures, retopologize meshes or alter the source asset."]}
    out.write_bytes(_json_bytes(payload)); secure_private_file(out)
    return {"created": True, "variant": out.relative_to(project).as_posix(), "source": rel_source, "source_sha256": digest, "variant_type": variant_type, "overrides": overrides}


def scan_engine_project(root: Path, project_id: Any, engine: Any = "auto") -> dict[str, Any]:
    project = _project(root, project_id)
    if engine not in {"auto", "godot4", "blender", "unreal5", "unity_urp", "threejs"}:
        raise StudioError("Unsupported engine.")
    files = []
    counts: dict[str, int] = {}
    for path in project.rglob("*"):
        if not path.is_file() or path.is_symlink(): continue
        try: rel = path.relative_to(project).as_posix()
        except ValueError: continue
        if any(part.startswith(".") for part in Path(rel).parts) or "node_modules" in Path(rel).parts or ".venv" in Path(rel).parts: continue
        suffix = path.suffix.lower() or "[no-extension]"
        counts[suffix] = counts.get(suffix, 0) + 1
        if suffix in {".tscn", ".tres", ".gd", ".blend", ".uproject", ".uasset", ".umap", ".unity", ".prefab", ".glb", ".gltf", ".obj", ".fbx", ".png", ".tmj", ".json"}:
            files.append({"path": rel, "extension": suffix, "size_bytes": path.stat().st_size})
    detected = []
    suffixes = {item["extension"] for item in files}
    if ".godot" in suffixes or ".tscn" in suffixes or (project / "project.godot").exists(): detected.append("godot4")
    if ".blend" in suffixes: detected.append("blender")
    if ".uproject" in suffixes or ".uasset" in suffixes or ".umap" in suffixes: detected.append("unreal5")
    if ".unity" in suffixes or ".prefab" in suffixes: detected.append("unity_urp")
    if (project / "package.json").exists() and any(s in suffixes for s in {".js", ".ts", ".json"}): detected.append("threejs")
    selected = detected if engine == "auto" else [engine]
    limitations = []
    if ".blend" in suffixes: limitations.append(".blend binary data is inventoried, not parsed by NODO; run the generated Blender bridge inside Blender for scene-level data.")
    if any(s in suffixes for s in {".uasset", ".umap"}): limitations.append("Unreal binary packages are inventoried, not decoded; run the Unreal Editor Python bridge for actor transforms.")
    return {"schema": "nodo.studio.engine-scan.v1", "project_id": project.name, "requested_engine": engine, "detected_engines": detected, "selected_engines": selected, "file_count": sum(counts.values()), "extension_counts": counts, "relevant_files": sorted(files, key=lambda x: x["path"])[:1000], "limitations": limitations}











def project_snapshot(root: Path, project_id: Any, max_files: int = 2000) -> dict[str, Any]:
    project=_project(root,project_id); entries=[]; total=0
    for path in sorted(project.rglob("*")):
        if not path.is_file() or path.is_symlink(): continue
        rel=path.relative_to(project).as_posix()
        if any(part.startswith(".") for part in Path(rel).parts) or "node_modules" in Path(rel).parts or ".venv" in Path(rel).parts: continue
        if len(entries)>=max_files: break
        size=path.stat().st_size; total+=size
        if size>64*1024*1024:
            entries.append({"path":rel,"size_bytes":size,"sha256":None,"status":"oversize_skipped"}); continue
        entries.append({"path":rel,"size_bytes":size,"sha256":hashlib.sha256(path.read_bytes()).hexdigest(),"status":"hashed"})
    payload={"schema":"nodo.studio.project-snapshot.v1","project_id":project.name,"file_count":len(entries),"total_bytes":total,"files":entries,"created_at":time.time()}
    out=project/"studio"/"snapshots"; secure_private_directory(out)
    target=out/"latest.snapshot.json"; target.write_bytes(_json_bytes(payload)); secure_private_file(target)
    return {"snapshot":target.relative_to(project).as_posix(),"file_count":len(entries),"total_bytes":total,"sha256":hashlib.sha256(target.read_bytes()).hexdigest(),"truncated":len(entries)>=max_files}
