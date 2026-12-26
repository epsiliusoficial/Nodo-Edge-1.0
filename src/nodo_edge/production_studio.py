"""Production-oriented 2D/3D, mod and cinematic pipeline helpers.

These tools generate editable manifests and engine scripts. They never execute
mod code, install into a game directory, or claim that a starter asset is final
AAA art. All filesystem effects remain inside a NODO project.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import re
import shutil
import struct
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from . import graphics_lab
from . import mod_studio

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
_MAX_DIALOGUE_NODES = 200
_MAX_ARCHIVE_FILES = 2000
_MAX_UNPACKED_BYTES = 256 * 1024 * 1024


class ProductionStudioError(ValueError):
    pass


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ProductionStudioError(f"{field} must use 1-48 letters, digits, underscore or hyphen.")
    return value


def _project(root: Path, project_id: Any) -> Path:
    safe = _identifier(project_id, "project_id")
    base = root.resolve()
    candidate = base / safe
    if candidate.is_symlink() or not candidate.is_dir():
        raise ProductionStudioError("Project does not exist or is not a regular directory.")
    resolved = candidate.resolve(strict=True)
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise ProductionStudioError("Project path escapes NODO_PROJECTS_DIR.") from exc
    return resolved


def _relative(project: Path, raw: Any, *, must_exist: bool = True) -> Path:
    if not isinstance(raw, str) or not raw or len(raw) > 240 or "\\" in raw or "\x00" in raw or ":" in raw:
        raise ProductionStudioError("Use a normalized relative POSIX path up to 240 characters.")
    rel = PurePosixPath(raw)
    if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise ProductionStudioError("Path traversal is not allowed.")
    current = project
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise ProductionStudioError("Symbolic links are not allowed.")
    resolved = current.resolve(strict=must_exist)
    try:
        resolved.relative_to(project)
    except ValueError as exc:
        raise ProductionStudioError("Path escapes the project directory.") from exc
    if must_exist and not resolved.is_file():
        raise ProductionStudioError("Expected a regular file.")
    return resolved


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temp.replace(path)


def _slug(value: Any, field: str = "asset_id") -> str:
    return _identifier(value, field)


def _png_size(path: Path) -> tuple[int, int]:
    with path.open("rb") as fh:
        header = fh.read(24)
    if len(header) != 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
        raise ProductionStudioError("Sprite source must be a valid PNG with an IHDR header.")
    width, height = struct.unpack(">II", header[16:24])
    if not (1 <= width <= 16384 and 1 <= height <= 16384):
        raise ProductionStudioError("PNG dimensions are outside supported limits.")
    return width, height


def generate_2d_animation_pipeline(
    root: Path, project_id: Any, asset_id: Any, sprite_path: Any,
    frame_width: Any, frame_height: Any, animations: Any,
    engine: Any = "godot4", default_fps: Any = 12,
) -> dict[str, Any]:
    project = _project(root, project_id)
    safe_id = _slug(asset_id)
    if engine not in {"godot4", "unity_urp", "generic"}:
        raise ProductionStudioError("engine must be godot4, unity_urp or generic.")
    for value, field in ((frame_width, "frame_width"), (frame_height, "frame_height"), (default_fps, "default_fps")):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ProductionStudioError(f"{field} must be an integer.")
    if not 1 <= frame_width <= 2048 or not 1 <= frame_height <= 2048 or not 1 <= default_fps <= 120:
        raise ProductionStudioError("Frame dimensions or FPS are out of range.")
    source = _relative(project, sprite_path)
    if source.suffix.lower() != ".png":
        raise ProductionStudioError("sprite_path must point to a PNG spritesheet.")
    width, height = _png_size(source)
    if width % frame_width or height % frame_height:
        raise ProductionStudioError("Spritesheet dimensions must be divisible by frame_width/frame_height.")
    columns, rows = width // frame_width, height // frame_height
    total_frames = columns * rows
    if not isinstance(animations, list) or not 1 <= len(animations) <= 24:
        raise ProductionStudioError("animations must contain 1-24 animation definitions.")
    seen: set[str] = set()
    records: list[dict[str, Any]] = []
    for item in animations:
        if not isinstance(item, dict):
            raise ProductionStudioError("Each animation must be an object.")
        name = _identifier(item.get("name"), "animation name")
        if name in seen:
            raise ProductionStudioError(f"Duplicate animation name: {name}.")
        seen.add(name)
        start = item.get("start_frame", 0)
        count = item.get("frame_count")
        fps = item.get("fps", default_fps)
        loop = item.get("loop", True)
        easing = item.get("easing", "linear")
        if isinstance(start, bool) or not isinstance(start, int) or isinstance(count, bool) or not isinstance(count, int) or isinstance(fps, bool) or not isinstance(fps, int):
            raise ProductionStudioError(f"{name}: frame indices and fps must be integers.")
        if start < 0 or count < 1 or start + count > total_frames or not 1 <= fps <= 120:
            raise ProductionStudioError(f"{name}: frame range or fps is invalid for a {total_frames}-frame sheet.")
        if not isinstance(loop, bool) or easing not in {"linear", "ease_in", "ease_out", "ease_in_out", "step"}:
            raise ProductionStudioError(f"{name}: invalid loop/easing setting.")
        frames = []
        for frame in range(start, start + count):
            frames.append({"index": frame, "column": frame % columns, "row": frame // columns,
                           "region": [frame % columns * frame_width, frame // columns * frame_height, frame_width, frame_height],
                           "duration_seconds": round(1.0 / fps, 6)})
        records.append({"name": name, "start_frame": start, "frame_count": count, "fps": fps, "loop": loop, "easing": easing, "frames": frames})
    out = project / "assets" / "2d" / safe_id / "animation_pipeline"
    if out.exists() or out.is_symlink():
        raise ProductionStudioError("Animation pipeline output already exists; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    manifest = {
        "schema": "nodo.animation2d.pipeline.v1", "asset_id": safe_id,
        "sprite_path": PurePosixPath(sprite_path).as_posix(), "sprite_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "spritesheet_size": [width, height], "frame_size": [frame_width, frame_height],
        "grid": [columns, rows], "total_frames": total_frames, "engine_target": engine,
        "animations": records,
        "state_machine": {"states": sorted(seen), "default_state": records[0]["name"], "transition_policy": "explicit caller-controlled transitions; no implicit state changes"},
        "limitations": "Animation manifest and engine starter code only. It does not create polished character art, skeletal deformation, motion capture or in-engine proof.",
    }
    _write_json(out / "animation_pipeline.json", manifest)
    godot_lines = [
        "# Generated by NODO Production Studio; review before use.",
        "extends RefCounted", "",
        "static func build_sprite_frames() -> SpriteFrames:",
        f"\tvar texture: Texture2D = load({json.dumps('res://' + PurePosixPath(sprite_path).as_posix())})",
        "\tvar frames := SpriteFrames.new()",
    ]
    for anim_index, anim in enumerate(records):
        godot_lines += [f"\tframes.add_animation({json.dumps(anim['name'])})", f"\tframes.set_animation_speed({json.dumps(anim['name'])}, {anim['fps']}.0)", f"\tframes.set_animation_loop({json.dumps(anim['name'])}, {str(anim['loop']).lower()})"]
        for frame_index, frame in enumerate(anim["frames"]):
            x, y, w, h = frame["region"]
            atlas_var = f"atlas_{anim_index}_{frame_index}"
            godot_lines += [f"\tvar {atlas_var} := AtlasTexture.new()", f"\t{atlas_var}.atlas = texture", f"\t{atlas_var}.region = Rect2({x}, {y}, {w}, {h})", f"\tframes.add_frame({json.dumps(anim['name'])}, {atlas_var}, {frame['duration_seconds']})"]
    godot_lines += ["\treturn frames", ""]
    script_path = None
    if engine == "godot4":
        (out / "godot_spriteframes_builder.gd").write_text("\n".join(godot_lines), encoding="utf-8")
        script_path = (out / "godot_spriteframes_builder.gd").relative_to(project).as_posix()
    (out / "unity_animation_plan.json").write_text(json.dumps({"schema": "nodo.unity2d.animation-plan.v1", "source": manifest["sprite_path"], "animations": records, "manual_import_required": True}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "frame_count": total_frames, "animation_count": len(records), "animations": [x["name"] for x in records], "manifest": (out / "animation_pipeline.json").relative_to(project).as_posix(), "godot_script": script_path, "limitations": manifest["limitations"]}


def generate_3d_rig_pipeline_export(root: Path, project_id: Any, asset_id: Any, rig_blueprint_path: Any, targets: Any = None) -> dict[str, Any]:
    project = _project(root, project_id)
    safe_id = _slug(asset_id)
    blueprint_path = _relative(project, rig_blueprint_path)
    try:
        blueprint = json.loads(blueprint_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProductionStudioError("Rig blueprint must be valid UTF-8 JSON.") from exc
    if blueprint.get("schema") != "nodo.graphics.rig-blueprint.v1":
        raise ProductionStudioError("Unsupported rig blueprint schema.")
    bones = blueprint.get("skeleton", {}).get("bones")
    if not isinstance(bones, list) or not 1 <= len(bones) <= 128:
        raise ProductionStudioError("Rig blueprint must contain 1-128 bones.")
    names = {b.get("name") for b in bones if isinstance(b, dict)}
    if len(names) != len(bones) or None in names:
        raise ProductionStudioError("Rig contains duplicate or invalid bone names.")
    for bone in bones:
        parent = bone.get("parent")
        if parent is not None and parent not in names:
            raise ProductionStudioError(f"Missing parent bone: {parent}.")
    if targets is None:
        targets = ["blender", "godot4"]
    if not isinstance(targets, list) or not targets or any(t not in {"blender", "godot4"} for t in targets) or len(set(targets)) != len(targets):
        raise ProductionStudioError("targets must be a unique non-empty subset of blender/godot4.")
    out = project / "assets" / "3d" / safe_id / "rig_pipeline"
    if out.exists() or out.is_symlink():
        raise ProductionStudioError("Rig pipeline output already exists.")
    out.mkdir(parents=True, exist_ok=False)
    positions: dict[str, tuple[float, float, float]] = {"root": (0, 0, 0), "pelvis": (0, 0, 0.9), "spine_01": (0, 0, 1.05), "spine_02": (0, 0, 1.2), "chest": (0, 0, 1.4), "neck": (0, 0, 1.58), "head": (0, 0, 1.78), "thigh_l": (-.16, 0, .86), "thigh_r": (.16, 0, .86), "shin_l": (-.16, .02, .45), "shin_r": (.16, .02, .45), "foot_l": (-.16, .12, .08), "foot_r": (.16, .12, .08), "clavicle_l": (-.2, 0, 1.42), "clavicle_r": (.2, 0, 1.42), "upper_arm_l": (-.4, 0, 1.36), "upper_arm_r": (.4, 0, 1.36), "forearm_l": (-.62, 0, 1.12), "forearm_r": (.62, 0, 1.12), "hand_l": (-.78, 0, .98), "hand_r": (.78, 0, .98)}
    blender_bones = []
    for index, bone in enumerate(bones):
        name = bone["name"]
        head = positions.get(name, (0.0, index * 0.015, 1.0 + index * .02))
        tail = (head[0], head[1], head[2] + (0.1 if name == "root" else 0.08))
        blender_bones.append({"name": name, "parent": bone.get("parent"), "head": list(head), "tail": list(tail), "deform": bool(bone.get("deform", True))})
    rig_data = {"schema": "nodo.rig-pipeline-export.v1", "asset_id": safe_id, "source_blueprint": PurePosixPath(rig_blueprint_path).as_posix(), "bones": blender_bones, "targets": targets, "weights_generated": False, "bind_pose_fitted": False, "limitations": "Creates a starter skeleton only. No skin weights, vertex groups, mesh fitting, IK, constraints or production animation curves are generated. Fit and validate in Blender or the target engine."}
    _write_json(out / "rig_pipeline.json", rig_data)
    if "blender" in targets:
        script = ["# Generated NODO rig starter. Run inside Blender after review.", "import bpy", "from mathutils import Vector", "", "bpy.ops.object.select_all(action='DESELECT')", "bpy.ops.object.armature_add(enter_editmode=True, location=(0, 0, 0))", f"arm = bpy.context.object\narm.name = {json.dumps(safe_id + '_Armature')}", "edit = arm.data.edit_bones", "created = {}"]
        for bone in blender_bones:
            script += [f"b = edit.new({json.dumps(bone['name'])})", f"b.head = Vector({tuple(bone['head'])!r})", f"b.tail = Vector({tuple(bone['tail'])!r})"]
            if bone["parent"]:
                script += [f"b.parent = created[{json.dumps(bone['parent'])}]"]
            script += [f"b.use_deform = {str(bone['deform'])}", f"created[{json.dumps(bone['name'])}] = b"]
        script += ["bpy.ops.object.mode_set(mode='OBJECT')", "arm.show_in_front = True", "print('NODO rig starter created; bind mesh and paint weights manually.')", ""]
        (out / "create_blender_armature.py").write_text("\n".join(script), encoding="utf-8")
    if "godot4" in targets:
        gd = ["# Generated NODO Skeleton3D starter. Review axes and bone rest poses in Godot.", "extends Skeleton3D", "", "func build_skeleton() -> void:"]
        for bone in blender_bones:
            gd.append(f"\tvar idx_{bone['name']} := get_bone_count()")
            gd.append(f"\tadd_bone({json.dumps(bone['name'])})")
            if bone["parent"]:
                gd.append(f"\tset_bone_parent(idx_{bone['name']}, find_bone({json.dumps(bone['parent'])}))")
        gd += ["", "# Bind meshes, retarget animations and validate rest transforms separately.", ""]
        (out / "godot_skeleton_builder.gd").write_text("\n".join(gd), encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "bone_count": len(bones), "targets": targets, "manifest": (out / "rig_pipeline.json").relative_to(project).as_posix(), "blender_script": "create_blender_armature.py" if "blender" in targets else None, "godot_script": "godot_skeleton_builder.gd" if "godot4" in targets else None, "weights_generated": False, "limitations": rig_data["limitations"]}


def generate_scene_lighting_plan(root: Path, project_id: Any, asset_id: Any, environment: Any = "daylight", engine: Any = "godot4", quality: Any = "high") -> dict[str, Any]:
    project = _project(root, project_id)
    safe_id = _slug(asset_id)
    presets = {
        "daylight": {"key": (1.0, .94, .82), "fill": (.45, .58, .75), "rim": (1.0, .88, .66), "exposure": 0.0},
        "sunset": {"key": (1.0, .48, .22), "fill": (.25, .38, .62), "rim": (1.0, .68, .37), "exposure": .2},
        "night": {"key": (.18, .27, .62), "fill": (.08, .14, .3), "rim": (.24, .45, .9), "exposure": .8},
        "horror": {"key": (.45, .58, .76), "fill": (.05, .07, .12), "rim": (.75, .82, 1.0), "exposure": .35},
        "sci_fi": {"key": (.08, .78, 1.0), "fill": (.24, .14, .8), "rim": (.45, 1.0, .92), "exposure": .1},
        "studio": {"key": (1.0, .96, .9), "fill": (.55, .62, .75), "rim": (1.0, 1.0, 1.0), "exposure": 0.0},
        "interior": {"key": (1.0, .78, .52), "fill": (.24, .3, .42), "rim": (.75, .68, .5), "exposure": .15},
    }
    if environment not in presets or engine not in {"godot4", "unity_urp", "unreal5", "blender", "generic"} or quality not in {"low", "medium", "high", "cinematic"}:
        raise ProductionStudioError("Unsupported environment, engine or quality preset.")
    out = project / "docs" / "lighting" / safe_id
    if out.exists() or out.is_symlink():
        raise ProductionStudioError("Lighting plan already exists; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    p = presets[environment]
    quality_scale = {"low": .65, "medium": .82, "high": 1.0, "cinematic": 1.25}[quality]
    lights = [
        {"name": "Key", "type": "directional", "color_linear": p["key"], "intensity_relative": round(1.0 * quality_scale, 3), "role": "primary form and shadow"},
        {"name": "Fill", "type": "area_or_directional", "color_linear": p["fill"], "intensity_relative": round(.34 * quality_scale, 3), "role": "shadow detail; avoid flattening contrast"},
        {"name": "Rim", "type": "area_or_directional", "color_linear": p["rim"], "intensity_relative": round(.5 * quality_scale, 3), "role": "silhouette separation"},
    ]
    data = {"schema": "nodo.scene-lighting-plan.v1", "asset_id": safe_id, "environment": environment, "engine": engine, "quality": quality, "lights": lights, "world": {"color_linear": p["fill"], "energy_relative": .18 if environment in {"night", "horror"} else .42}, "post": {"exposure_ev": p["exposure"], "bloom": environment in {"sci_fi", "studio"}, "volumetric_fog": environment in {"horror", "night", "sci_fi"}}, "validation": ["Check light units and exposure in the target engine.", "Compare shadow direction with the camera and story continuity.", "Profile shadow-map and volumetric cost on target hardware."], "limitations": "Relative lighting recipe, not a physically calibrated light-meter result or rendered scene."}
    _write_json(out / "lighting_plan.json", data)
    godot = ["# Generated lighting starter for Godot 4; review environment units.", "extends Node3D", "", "func build_lighting() -> void:"]
    for light in lights:
        color = light["color_linear"]
        if light["type"] == "directional":
            godot += ["\tvar light := DirectionalLight3D.new()", f"\tlight.name = {json.dumps(light['name'])}", f"\tlight.light_color = Color({color[0]}, {color[1]}, {color[2]})", f"\tlight.light_energy = {light['intensity_relative']}", "\tadd_child(light)"]
        else:
            godot += ["\tvar light := OmniLight3D.new()", f"\tlight.name = {json.dumps(light['name'])}", f"\tlight.light_color = Color({color[0]}, {color[1]}, {color[2]})", f"\tlight.light_energy = {light['intensity_relative']}", "\tadd_child(light)"]
    (out / "godot_lighting_starter.gd").write_text("\n".join(godot) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "environment": environment, "engine": engine, "light_count": len(lights), "manifest": (out / "lighting_plan.json").relative_to(project).as_posix(), "godot_script": (out / "godot_lighting_starter.gd").relative_to(project).as_posix(), "limitations": data["limitations"]}


def generate_material_suite(root: Path, project_id: Any, suite_id: Any, material_types: Any, resolution: Any = 512, seed: Any = 1337) -> dict[str, Any]:
    project = _project(root, project_id)
    safe_suite = _slug(suite_id, "suite_id")
    supported = set(graphics_lab.MATERIALS)
    if not isinstance(material_types, list) or not 1 <= len(material_types) <= 6 or len(set(material_types)) != len(material_types) or any(m not in supported for m in material_types):
        raise ProductionStudioError("material_types must contain 1-6 unique supported types.")
    if isinstance(resolution, bool) or resolution not in {128, 256, 512, 1024}:
        raise ProductionStudioError("resolution must be 128, 256, 512 or 1024.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31 - 1:
        raise ProductionStudioError("seed must be an integer in the supported range.")
    ids = [f"{safe_suite}_{m}" for m in material_types]
    for ident in ids:
        if (project / "assets" / "materials" / ident).exists():
            raise ProductionStudioError(f"Material output already exists: {ident}.")
    generated: list[dict[str, Any]] = []
    try:
        for idx, (ident, kind) in enumerate(zip(ids, material_types)):
            generated.append(graphics_lab.generate_material_pack(project, ident, kind, resolution, (seed + idx * 7919) % (2**31)))
    except Exception:
        for item in generated:
            shutil.rmtree(project / "assets" / "materials" / item["asset_id"], ignore_errors=True)
        raise
    manifest = {"schema": "nodo.material-suite.v1", "suite_id": safe_suite, "resolution": resolution, "materials": [{"asset_id": item["asset_id"], "material_type": item["material_type"], "manifest": f"assets/materials/{item['asset_id']}/material.json"} for item in generated], "limitations": "Procedural tileable starter maps. Validate texel density, normal-map convention, material response and compression in the target engine."}
    out = project / "assets" / "materials" / f"{safe_suite}_suite.json"
    _write_json(out, manifest)
    return {"created": True, "suite_id": safe_suite, "material_count": len(generated), "materials": manifest["materials"], "manifest": out.relative_to(project).as_posix(), "limitations": manifest["limitations"]}


def generate_story_dialogue_graph(root: Path, project_id: Any, story_id: Any, root_node_id: Any, nodes: Any, language: Any = "es-AR") -> dict[str, Any]:
    project = _project(root, project_id)
    safe_story = _identifier(story_id, "story_id")
    base = project / "stories" / safe_story
    if base.is_symlink() or not base.is_dir():
        raise ProductionStudioError("Generate the storyboard before adding its dialogue graph.")
    root_id = _identifier(root_node_id, "root_node_id")
    if not isinstance(language, str) or not re.fullmatch(r"[a-z]{2}(-[A-Z]{2})?", language):
        raise ProductionStudioError("language must look like es-AR or en-US.")
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= _MAX_DIALOGUE_NODES:
        raise ProductionStudioError("nodes must contain 1-200 dialogue nodes.")
    ids: set[str] = set()
    clean: list[dict[str, Any]] = []
    for node in nodes:
        if not isinstance(node, dict):
            raise ProductionStudioError("Dialogue nodes must be objects.")
        node_id = _identifier(node.get("id"), "dialogue node id")
        speaker = node.get("speaker", "Narrator")
        line = node.get("text")
        if node_id in ids:
            raise ProductionStudioError(f"Duplicate dialogue node id: {node_id}.")
        if not isinstance(speaker, str) or not 1 <= len(speaker.strip()) <= 60 or not isinstance(line, str) or not 1 <= len(line.strip()) <= 1200:
            raise ProductionStudioError(f"Dialogue node {node_id} has invalid speaker or text.")
        choices = node.get("choices", [])
        if not isinstance(choices, list) or len(choices) > 12:
            raise ProductionStudioError(f"Dialogue node {node_id} has invalid choices.")
        clean.append({"id": node_id, "speaker": speaker.strip(), "text": line.strip(), "choices": choices})
        ids.add(node_id)
    if root_id not in ids:
        raise ProductionStudioError("root_node_id is not in nodes.")
    for node in clean:
        safe_choices = []
        for choice in node["choices"]:
            if not isinstance(choice, dict) or not isinstance(choice.get("text"), str) or not 1 <= len(choice["text"].strip()) <= 300:
                raise ProductionStudioError(f"Invalid dialogue choice in {node['id']}.")
            target = choice.get("target")
            if not isinstance(target, str) or target not in ids:
                raise ProductionStudioError(f"Choice in {node['id']} points to a missing node.")
            safe_choices.append({"text": choice["text"].strip(), "target": target})
        node["choices"] = safe_choices
    by_id = {n["id"]: n for n in clean}
    reachable: set[str] = set()
    queue = [root_id]
    while queue:
        current = queue.pop(0)
        if current in reachable:
            continue
        reachable.add(current)
        queue.extend(c["target"] for c in by_id[current]["choices"] if c["target"] not in reachable)
    unreachable = sorted(ids - reachable)
    output = base / "dialogue"
    if output.exists() or output.is_symlink():
        raise ProductionStudioError("Dialogue graph already exists for this story.")
    output.mkdir(parents=True, exist_ok=False)
    data = {"schema": "nodo.story-dialogue.v1", "story_id": safe_story, "language": language, "root_node_id": root_id, "nodes": clean, "reachable_node_count": len(reachable), "unreachable_nodes": unreachable, "limitations": "Dialogue graph and subtitle/cue export; no voice synthesis or lip-sync is generated."}
    _write_json(output / "dialogue_graph.json", data)
    now = 0.0
    srt_parts: list[str] = []
    cues: list[list[str]] = [["cue_id", "node_id", "speaker", "text", "start_seconds", "duration_seconds"]]
    md = [f"# Dialogue — {safe_story}", f"Language: `{language}`", ""]
    for idx, node in enumerate(clean, 1):
        duration = max(1.2, min(12.0, len(node["text"]) / 14.0))
        start = now
        end = start + duration
        def stamp(t: float) -> str:
            millis = int(round(t * 1000))
            h, rem = divmod(millis, 3_600_000); m, rem = divmod(rem, 60_000); s, ms = divmod(rem, 1000)
            return f"{h:02d}:{m:02d}:{s:02d},{ms:03d}"
        srt_parts += [str(idx), f"{stamp(start)} --> {stamp(end)}", f"{node['speaker']}: {node['text']}", ""]
        cues.append([f"voice_{idx:03d}", node["id"], node["speaker"], node["text"], f"{start:.3f}", f"{duration:.3f}"])
        md.append(f"**{node['speaker']}**: {node['text']}")
        for choice in node["choices"]:
            md.append(f"- [{choice['text']}] → `{choice['target']}`")
        md.append("")
        now = end + .25
    (output / "subtitles.srt").write_text("\n".join(srt_parts), encoding="utf-8")
    (output / "dialogue.md").write_text("\n".join(md), encoding="utf-8")
    with (output / "voice_cues.csv").open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh); writer.writerows(cues)
    return {"created": True, "story_id": safe_story, "node_count": len(clean), "reachable_node_count": len(reachable), "unreachable_nodes": unreachable, "dialogue": f"stories/{safe_story}/dialogue/dialogue_graph.json", "subtitles": f"stories/{safe_story}/dialogue/subtitles.srt", "voice_cues": f"stories/{safe_story}/dialogue/voice_cues.csv", "duration_estimate_seconds": round(now, 3), "limitations": data["limitations"]}


def generate_cinematic_delivery_package(root: Path, project_id: Any, story_id: Any, engine: Any = "blender", resolution: Any = "1920x1080", fps: Any = 24, audio_sample_rate: Any = 48000) -> dict[str, Any]:
    project = _project(root, project_id)
    safe_story = _identifier(story_id, "story_id")
    story_root = project / "stories" / safe_story
    if story_root.is_symlink() or not story_root.is_dir():
        raise ProductionStudioError("Storyboard does not exist.")
    if engine not in {"blender", "godot4", "unity_urp", "unreal5", "generic"}:
        raise ProductionStudioError("Unsupported cinematic delivery engine.")
    if resolution not in {"1280x720", "1920x1080", "2560x1440", "3840x2160"}:
        raise ProductionStudioError("Unsupported resolution preset.")
    if isinstance(fps, bool) or fps not in {12, 15, 24, 25, 30, 48, 60} or isinstance(audio_sample_rate, bool) or audio_sample_rate not in {44100, 48000, 96000}:
        raise ProductionStudioError("Unsupported fps or audio sample rate.")
    storyboard_path = _relative(project, f"stories/{safe_story}/storyboard/storyboard.json")
    storyboard = json.loads(storyboard_path.read_text(encoding="utf-8"))
    shots = storyboard.get("shots")
    if not isinstance(shots, list) or not 1 <= len(shots) <= 24:
        raise ProductionStudioError("Storyboard shot list is invalid.")
    out = story_root / "delivery"
    if out.exists() or out.is_symlink():
        raise ProductionStudioError("Delivery package already exists.")
    out.mkdir(parents=True, exist_ok=False)
    width, height = (int(x) for x in resolution.split("x"))
    cursor = 0
    edl_rows = [["shot_id", "scene_manifest", "in_frame", "out_frame", "duration_frames", "camera", "transition"]]
    shot_records = []
    for shot in shots:
        duration = max(1, int(round(float(shot.get("duration_seconds", 3.0)) * fps)))
        start, end = cursor, cursor + duration
        scene = f"stories/{safe_story}/scenes/{shot.get('scene_id')}.nodo-scene.json"
        _relative(project, scene)
        edl_rows.append([shot.get("shot_id", "shot"), scene, str(start), str(end), str(duration), str(shot.get("camera", "medium")), str(shot.get("transition", "cut"))])
        shot_records.append({"shot_id": shot.get("shot_id"), "scene": scene, "in_frame": start, "out_frame": end, "duration_frames": duration, "visual_mode": shot.get("visual_mode", storyboard.get("visual_mode")), "render_status": "not_rendered"})
        cursor = end
    with (out / "edit_decision_list.csv").open("w", newline="", encoding="utf-8-sig") as fh:
        csv.writer(fh).writerows(edl_rows)
    dialogue = story_root / "dialogue" / "subtitles.srt"
    data = {"schema": "nodo.cinematic-delivery.v1", "story_id": safe_story, "engine": engine, "resolution": {"width": width, "height": height}, "fps": fps, "audio_sample_rate": audio_sample_rate, "total_frames": cursor, "duration_seconds": round(cursor / fps, 3), "shots": shot_records, "subtitles": f"stories/{safe_story}/dialogue/subtitles.srt" if dialogue.is_file() else None, "audio_policy": "no audio synthesized; import licensed/original voice, music and SFX and sync against voice_cues.csv", "rendered_frames": False, "rendered_video": False, "limitations": "Delivery manifest and EDL only. Rendering, editing, audio mastering and final codec export must be performed by the target engine or editor."}
    _write_json(out / "delivery_manifest.json", data)
    return {"created": True, "story_id": safe_story, "manifest": f"stories/{safe_story}/delivery/delivery_manifest.json", "edl": f"stories/{safe_story}/delivery/edit_decision_list.csv", "shot_count": len(shots), "total_frames": cursor, "duration_seconds": data["duration_seconds"], "rendered_video": False, "limitations": data["limitations"]}


def safe_mod_install_stage(root: Path, project_id: Any, archive_path: Any, target_profile: Any = "generic") -> dict[str, Any]:
    """Safely extract an audited mod into a project-local staging directory only."""
    project = _project(root, project_id)
    archive = _relative(project, archive_path)
    if archive.suffix.lower() not in {".zip", ".mcpack", ".mcaddon"}:
        raise ProductionStudioError("Only ZIP-compatible archives can be staged.")
    audit = mod_studio.audit_mod_package(root, project_id, archive_path, target_profile)
    if audit.get("status") not in {"passed", "passed_with_warnings"}:
        raise ProductionStudioError("Package compatibility audit did not pass; refusing to stage.")
    try:
        with zipfile.ZipFile(archive, "r") as zf:
            infos = zf.infolist()
            if not 1 <= len(infos) <= _MAX_ARCHIVE_FILES:
                raise ProductionStudioError("Archive file count is outside safe limits.")
            total = 0
            names: set[str] = set()
            entries = []
            for info in infos:
                raw = info.filename
                rel = PurePosixPath(raw)
                mode = (info.external_attr >> 16) & 0xFFFF
                if rel.is_absolute() or any(p in {"", ".", ".."} for p in rel.parts) or "\\" in raw or (mode & 0o170000) == 0o120000:
                    raise ProductionStudioError("Archive contains an unsafe path or symbolic link.")
                norm = rel.as_posix()
                if norm in names:
                    raise ProductionStudioError("Archive contains duplicate paths.")
                names.add(norm)
                if info.is_dir():
                    continue
                total += info.file_size
                if total > _MAX_UNPACKED_BYTES or info.file_size > 64 * 1024 * 1024:
                    raise ProductionStudioError("Archive exceeds unpacked size limits.")
                if info.compress_size and info.file_size / info.compress_size > 200:
                    raise ProductionStudioError("Archive entry compression ratio is too high.")
                entries.append({"path": norm, "size_bytes": info.file_size, "sha256": hashlib.sha256(zf.read(info)).hexdigest()})
            safe_name = _identifier(archive.stem.replace(".", "_"), "archive name")
            stage_root = project / "mods" / "_staging"
            stage_root.mkdir(parents=True, exist_ok=True)
            stage = stage_root / safe_name
            if stage.exists() or stage.is_symlink():
                raise ProductionStudioError("Staging destination already exists; remove or rename it manually.")
            stage.mkdir(parents=True, exist_ok=False)
            try:
                for info in infos:
                    if info.is_dir():
                        continue
                    rel = PurePosixPath(info.filename)
                    target = stage.joinpath(*rel.parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    # Exclusive creation prevents overwrite and follows no user-created symlinks in the new tree.
                    with target.open("xb") as fh:
                        fh.write(zf.read(info))
                manifest = {"schema": "nodo.mod-staging.v1", "source_archive": PurePosixPath(archive_path).as_posix(), "target_profile": target_profile, "files": entries, "total_unpacked_bytes": total, "executed": False, "installed_into_game": False, "staged_at": datetime.now(timezone.utc).isoformat()}
                _write_json(stage / "nodo-staging-manifest.json", manifest)
            except Exception:
                shutil.rmtree(stage, ignore_errors=True)
                raise
    except zipfile.BadZipFile as exc:
        raise ProductionStudioError("Archive is not a valid ZIP container.") from exc
    return {"staged": True, "staging_directory": stage.relative_to(project).as_posix(), "file_count": len(entries), "size_bytes": total, "audit_status": audit.get("status"), "executed": False, "installed_into_game": False, "manifest": (stage / "nodo-staging-manifest.json").relative_to(project).as_posix(), "limitations": "Safe project-local staging only. Does not install into or execute inside the target game."}




def generate_3d_production_blueprint(root: Path, project_id: Any, blueprint_id: Any, brief: Any, engine: Any = "unreal5", platform: Any = "desktop", quality: Any = "high") -> dict[str, Any]:
    project = _project(root, project_id)
    safe_id = _slug(blueprint_id, "blueprint_id")
    if not isinstance(brief, str) or not 20 <= len(brief.strip()) <= 4000:
        raise ProductionStudioError("brief must contain 20-4000 characters.")
    if engine not in {"godot4", "unity_urp", "unreal5", "blender", "generic"} or platform not in {"mobile", "desktop", "console"} or quality not in {"low", "medium", "high", "ultra", "cinematic"}:
        raise ProductionStudioError("Invalid engine, platform or quality.")
    out = project / "docs" / "production" / safe_id
    if out.exists() or out.is_symlink():
        raise ProductionStudioError("Production blueprint already exists.")
    out.mkdir(parents=True, exist_ok=False)
    art_direction = {
        "brief": brief.strip(), "engine": engine, "platform": platform, "quality": quality,
        "visual_quality_strategy": ["lock a readable silhouette before microdetail", "use reference boards and consistent proportions", "use modular materials with shared texel density", "validate lighting in target engine", "profile representative camera views", "maintain LOD and memory budgets"],
        "asset_tracks": ["hero_character", "secondary_characters", "modular_environment", "hero_props", "vegetation_or_clutter", "materials", "VFX", "audio", "UI"],
        "acceptance": ["no missing dependencies", "UV coverage and texel density reviewed", "material color spaces validated", "rig hierarchy and deformation tested", "collision proxies tested in engine", "representative GPU/CPU frame capture attached"],
    }
    _write_json(out / "production_blueprint.json", {"schema": "nodo.3d-production-blueprint.v1", "blueprint_id": safe_id, "art_direction": art_direction, "phases": [
        {"phase": "visual_development", "outputs": ["style_bible", "reference_board", "color_script"]},
        {"phase": "blockout", "outputs": ["world_blockout", "camera_composition", "scale_reference"]},
        {"phase": "asset_creation", "outputs": ["hero_assets", "modular_environment", "hero_props"]},
        {"phase": "surface", "outputs": ["UVs", "PBR_materials", "texture_variants"]},
        {"phase": "character", "outputs": ["rig", "skin_weights", "animation_clips", "collision_proxies"]},
        {"phase": "integration", "outputs": ["engine_import_report", "lighting_validation", "shader_validation"]},
        {"phase": "optimization", "outputs": ["LODs", "streaming", "memory_profile", "frame_time_capture"]},
        {"phase": "release", "outputs": ["visual_regression", "asset_manifest", "QA_report"]},
    ], "execution_contract": "Plans and acceptance criteria only. Use individual NODO asset generators, then validate inside the target engine.", "runtime_tested": False})
    # Export a reusable prompt pack to prevent vague, single-shot asset requests.
    prompt = f"""# NODO Production Brief — {safe_id}\n\nBuild a production-ready 3D project from this brief:\n\n{brief.strip()}\n\n## Rules\n- Work in stages; do not replace blockout with final art claims.\n- Preserve scale, silhouettes, pivot conventions and naming.\n- Use modular assets, reusable materials and measured texture budgets.\n- Produce UV, rig, collision and import evidence.\n- Validate every asset in {engine} for {platform}; target quality profile: {quality}.\n- Attach engine screenshots, logs and frame-time measurements before calling the work finished.\n- Do not invent completed renders, skin weights or engine import results.\n"""
    (out / "production_prompt.md").write_text(prompt, encoding="utf-8")
    return {"created": True, "blueprint_id": safe_id, "manifest": (out / "production_blueprint.json").relative_to(project).as_posix(), "prompt": (out / "production_prompt.md").relative_to(project).as_posix(), "phase_count": 8, "engine": engine, "runtime_tested": False}

# Extended production QA: deterministic checks that produce actionable budgets,
# rather than claiming a finished render or engine import.

def generate_2d_atlas_layout(root: Path, project_id: Any, atlas_id: Any, items: Any, page_size: Any = 2048, padding: Any = 2) -> dict[str, Any]:
    project = _project(root, project_id)
    safe_id = _slug(atlas_id, "atlas_id")
    if isinstance(page_size, bool) or not isinstance(page_size, int) or page_size not in {256, 512, 1024, 2048, 4096}:
        raise ProductionStudioError("page_size must be 256, 512, 1024, 2048 or 4096.")
    if isinstance(padding, bool) or not isinstance(padding, int) or not 0 <= padding <= 32:
        raise ProductionStudioError("padding must be an integer from 0 to 32.")
    if not isinstance(items, list) or not 1 <= len(items) <= 256:
        raise ProductionStudioError("items must contain 1-256 rectangle definitions.")
    seen: set[str] = set()
    prepared: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            raise ProductionStudioError("Each atlas item must be an object.")
        item_id = _identifier(item.get("id"), "item id")
        if item_id in seen:
            raise ProductionStudioError(f"Duplicate atlas item id: {item_id}.")
        seen.add(item_id)
        width, height = item.get("width"), item.get("height")
        if any(isinstance(v, bool) or not isinstance(v, int) or v < 1 or v + padding * 2 > page_size for v in (width, height)):
            raise ProductionStudioError(f"{item_id}: width/height must fit inside page_size including padding.")
        source = item.get("source_path")
        source_record = None
        if source is not None:
            src = _relative(project, source)
            source_record = {"path": PurePosixPath(source).as_posix(), "sha256": hashlib.sha256(src.read_bytes()).hexdigest()}
        prepared.append({"id": item_id, "width": width, "height": height, "source": source_record})
    prepared.sort(key=lambda x: (-x["height"], -x["width"], x["id"]))
    pages: list[dict[str, Any]] = []
    for item in prepared:
        w, h = item["width"] + padding * 2, item["height"] + padding * 2
        placed = False
        for page in pages:
            x, y, row_h = page["cursor_x"], page["cursor_y"], page["row_height"]
            if x + w > page_size:
                x, y, row_h = 0, y + row_h, 0
            if y + h <= page_size:
                page["placements"].append({"id": item["id"], "x": x + padding, "y": y + padding, "width": item["width"], "height": item["height"], "padding": padding, "source": item["source"]})
                page["cursor_x"] = x + w
                page["cursor_y"] = y
                page["row_height"] = max(row_h, h)
                placed = True
                break
        if not placed:
            page = {"index": len(pages), "placements": [{"id": item["id"], "x": padding, "y": padding, "width": item["width"], "height": item["height"], "padding": padding, "source": item["source"]}], "cursor_x": w, "cursor_y": 0, "row_height": h}
            pages.append(page)
    for page in pages:
        page.pop("cursor_x", None); page.pop("cursor_y", None); page.pop("row_height", None)
        used = sum(p["width"] * p["height"] for p in page["placements"])
        page["utilization"] = round(used / (page_size * page_size), 4)
    out = project / "assets" / "2d" / safe_id
    out.mkdir(parents=True, exist_ok=True)
    if (out / "atlas_layout.json").exists():
        raise ProductionStudioError("Atlas layout already exists; choose another atlas_id.")
    manifest = {"schema": "nodo.atlas-layout.v1", "atlas_id": safe_id, "page_size": [page_size, page_size], "padding": padding, "item_count": len(prepared), "page_count": len(pages), "packing": "deterministic shelf; no pixel compositing is performed", "pages": pages, "limitations": "Produces placement metadata only. Source images are not resampled, composed or copied into final atlas PNGs."}
    _write_json(out / "atlas_layout.json", manifest)
    return {"created": True, "manifest": (out / "atlas_layout.json").relative_to(project).as_posix(), "item_count": len(prepared), "page_count": len(pages), "page_utilization": [p["utilization"] for p in pages], "limitations": manifest["limitations"]}


def _decode_png_frame_metrics(path: Path, width: int, height: int, frame_width: int, frame_height: int, *, max_pixels: int = 16_000_000) -> dict[str, Any] | None:
    """Decode common non-interlaced 8-bit PNGs and measure each atlas cell.

    The decoder is deliberately stdlib-only and bounded. It verifies PNG chunk
    CRCs, supports PNG filters 0-4 and color types RGB/RGBA/indexed/grayscale,
    and refuses oversized or unsupported inputs instead of risking large memory
    allocations. It never writes or executes asset content.
    """
    if width * height > max_pixels:
        return None
    signature = b"\x89PNG\r\n\x1a\n"
    compressed = bytearray()
    palette: bytes | None = None
    transparency: bytes | None = None
    header: tuple[int, int, int, int, int, int, int] | None = None
    saw_end = False
    with path.open("rb") as handle:
        if handle.read(8) != signature:
            raise ProductionStudioError("PNG signature is invalid.")
        while True:
            raw_len = handle.read(4)
            if not raw_len:
                break
            if len(raw_len) != 4:
                raise ProductionStudioError("PNG chunk length is truncated.")
            length = struct.unpack(">I", raw_len)[0]
            kind = handle.read(4)
            if len(kind) != 4 or length > 128 * 1024 * 1024:
                raise ProductionStudioError("PNG chunk header is invalid or oversized.")
            payload = handle.read(length)
            crc_bytes = handle.read(4)
            if len(payload) != length or len(crc_bytes) != 4:
                raise ProductionStudioError("PNG chunk payload is truncated.")
            expected_crc = struct.unpack(">I", crc_bytes)[0]
            if zlib.crc32(kind + payload) & 0xFFFFFFFF != expected_crc:
                raise ProductionStudioError("PNG chunk CRC validation failed.")
            if kind == b"IHDR":
                if header is not None or length != 13:
                    raise ProductionStudioError("PNG must contain exactly one valid IHDR chunk.")
                header = struct.unpack(">IIBBBBB", payload)
            elif kind == b"PLTE":
                if length == 0 or length % 3 or length > 768:
                    raise ProductionStudioError("PNG palette is invalid.")
                palette = payload
            elif kind == b"tRNS":
                transparency = payload
            elif kind == b"IDAT":
                compressed.extend(payload)
                if len(compressed) > 128 * 1024 * 1024:
                    raise ProductionStudioError("PNG compressed image data exceeds the audit limit.")
            elif kind == b"IEND":
                if length != 0:
                    raise ProductionStudioError("PNG IEND chunk must be empty.")
                saw_end = True
                break
    if header is None or not saw_end:
        raise ProductionStudioError("PNG is missing IHDR or IEND.")
    png_width, png_height, bit_depth, color_type, compression, filtering, interlace = header
    if (png_width, png_height) != (width, height):
        raise ProductionStudioError("PNG dimensions changed while being audited.")
    if bit_depth != 8 or compression != 0 or filtering != 0 or interlace != 0:
        return {"supported": False, "reason": "pixel inspection supports only non-interlaced 8-bit PNGs", "frames": []}
    channels_by_type = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    channels = channels_by_type.get(color_type)
    if channels is None or (color_type == 3 and palette is None):
        return {"supported": False, "reason": "unsupported PNG color type", "frames": []}
    if color_type == 3 and transparency is not None and len(transparency) > len(palette or b"") // 3:
        raise ProductionStudioError("PNG palette transparency table is invalid.")

    row_bytes = width * channels
    expected_raw = height * (row_bytes + 1)
    inflater = zlib.decompressobj()
    raw = inflater.decompress(bytes(compressed), expected_raw + 1)
    if len(raw) > expected_raw or inflater.unconsumed_tail:
        raise ProductionStudioError("PNG expands beyond its declared dimensions.")
    raw += inflater.flush(expected_raw + 1 - len(raw))
    if len(raw) != expected_raw or not inflater.eof or inflater.unused_data:
        raise ProductionStudioError("PNG compressed stream does not match its declared dimensions.")

    columns, rows = width // frame_width, height // frame_height
    frame_count = columns * rows
    stats = [{
        "index": index, "opaque_pixels": 0, "bbox": None, "border_alpha_pixels": 0,
        "sha256": hashlib.sha256(), "color_pixels": 0,
        "sum_x": 0, "sum_y": 0,
    } for index in range(frame_count)]
    previous = bytearray(row_bytes)
    offset = 0

    def paeth(a: int, b: int, c: int) -> int:
        p = a + b - c
        pa, pb, pc = abs(p-a), abs(p-b), abs(p-c)
        return a if pa <= pb and pa <= pc else (b if pb <= pc else c)

    for y in range(height):
        filter_type = raw[offset]
        offset += 1
        scan = bytearray(raw[offset:offset + row_bytes])
        offset += row_bytes
        if filter_type not in {0, 1, 2, 3, 4}:
            raise ProductionStudioError("PNG uses an unknown scanline filter.")
        for i in range(row_bytes):
            left = scan[i - channels] if i >= channels else 0
            above = previous[i]
            upper_left = previous[i - channels] if i >= channels else 0
            if filter_type == 1:
                scan[i] = (scan[i] + left) & 255
            elif filter_type == 2:
                scan[i] = (scan[i] + above) & 255
            elif filter_type == 3:
                scan[i] = (scan[i] + ((left + above) // 2)) & 255
            elif filter_type == 4:
                scan[i] = (scan[i] + paeth(left, above, upper_left)) & 255
        row_index = y // frame_height
        local_y = y % frame_height
        for column in range(columns):
            frame = stats[row_index * columns + column]
            start = column * frame_width * channels
            end = start + frame_width * channels
            frame["sha256"].update(scan[start:end])
            bbox = frame["bbox"]
            for local_x in range(frame_width):
                pixel_offset = start + local_x * channels
                if color_type == 6:
                    alpha = scan[pixel_offset + 3]
                elif color_type == 4:
                    alpha = scan[pixel_offset + 1]
                elif color_type == 3:
                    palette_index = scan[pixel_offset]
                    alpha = transparency[palette_index] if transparency is not None and palette_index < len(transparency) else 255
                else:
                    alpha = 255
                if alpha == 0:
                    continue
                frame["opaque_pixels"] += 1
                frame["color_pixels"] += 1
                frame["sum_x"] += local_x
                frame["sum_y"] += local_y
                if local_x == 0 or local_x == frame_width - 1 or local_y == 0 or local_y == frame_height - 1:
                    frame["border_alpha_pixels"] += 1
                if bbox is None:
                    frame["bbox"] = [local_x, local_y, local_x, local_y]
                else:
                    bbox[0] = min(bbox[0], local_x); bbox[1] = min(bbox[1], local_y)
                    bbox[2] = max(bbox[2], local_x); bbox[3] = max(bbox[3], local_y)
        previous = scan

    frames = []
    for frame in stats:
        opaque = frame["opaque_pixels"]
        bbox = frame["bbox"]
        bbox_width = bbox[2] - bbox[0] + 1 if bbox else 0
        bbox_height = bbox[3] - bbox[1] + 1 if bbox else 0
        bbox_area = bbox_width * bbox_height
        frames.append({
            "index": frame["index"],
            "opaque_pixels": opaque,
            "occupancy_pct": round(100 * opaque / (frame_width * frame_height), 3),
            "bbox": bbox,
            "bbox_size": [bbox_width, bbox_height] if bbox else None,
            "bbox_fill_pct": round(100 * opaque / bbox_area, 3) if bbox_area else 0.0,
            "bbox_aspect_ratio": round(bbox_width / bbox_height, 4) if bbox_height else None,
            "alpha_centroid": [round(frame["sum_x"] / opaque, 3), round(frame["sum_y"] / opaque, 3)] if opaque else None,
            "border_alpha_pixels": frame["border_alpha_pixels"],
            "sha256": frame["sha256"].hexdigest(),
        })
    return {
        "supported": True, "bit_depth": bit_depth, "color_type": color_type,
        "dimensions": [width, height], "frames": frames,
    }


def _sprite_animation_metrics(
    manifest_records: list[Any], measured_frames: dict[int, dict[str, Any]],
    frame_width: int, frame_height: int, columns: int,
) -> dict[str, Any]:
    """Measure animation continuity signals from decoded pixels, never manifest claims alone."""
    clips: dict[str, list[dict[str, Any]]] = {}
    for record in manifest_records:
        if not isinstance(record, dict):
            continue
        clip = record.get("clip")
        frame_number = record.get("frame")
        x, y = record.get("x"), record.get("y")
        if (not isinstance(clip, str) or isinstance(frame_number, bool) or not isinstance(frame_number, int)
                or any(isinstance(value, bool) or not isinstance(value, int) for value in (x, y))):
            continue
        record_index = (y // frame_height) * columns + (x // frame_width)
        normalized = dict(record)
        normalized["_decoded_index"] = record_index
        clips.setdefault(clip, []).append(normalized)

    clip_reports: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    for clip_name, records in sorted(clips.items()):
        ordered = sorted(records, key=lambda item: item.get("frame", -1))
        points: list[dict[str, Any]] = []
        transitions: list[dict[str, Any]] = []
        durations: list[int] = []
        pivots: list[tuple[int, int]] = []
        for record in ordered:
            # The caller derives this index from the manifest grid coordinates.
            index = record.get("_decoded_index")
            measured = measured_frames.get(index) if isinstance(index, int) else None
            if measured is None:
                continue
            center = measured.get("alpha_centroid")
            bbox = measured.get("bbox")
            pivot = record.get("pivot")
            pivot_offset = round(math.hypot(center[0] - pivot[0], center[1] - pivot[1]), 3) if center and isinstance(pivot, list) and len(pivot) == 2 and all(isinstance(value, int) and not isinstance(value, bool) for value in pivot) else None
            points.append({
                "frame": record.get("frame"), "atlas_index": index,
                "centroid": center, "visual_bounds": bbox,
                "opaque_coverage_pct": measured.get("occupancy_pct", 0.0),
                "silhouette_fill_pct": measured.get("bbox_fill_pct", 0.0),
                "pivot_to_centroid_px": pivot_offset,
                "pixel_sha256": measured.get("sha256"),
            })
            duration = record.get("duration_ms")
            if isinstance(duration, (int, float)) and not isinstance(duration, bool) and math.isfinite(float(duration)) and duration > 0:
                durations.append(int(round(duration)))
            pivot = record.get("pivot")
            if isinstance(pivot, list) and len(pivot) == 2 and all(isinstance(value, int) and not isinstance(value, bool) for value in pivot):
                pivots.append((pivot[0], pivot[1]))

        for previous, current in zip(points, points[1:]):
            a, b = previous.get("visual_bounds"), current.get("visual_bounds")
            iou = None
            if a and b:
                ix1, iy1 = max(a[0], b[0]), max(a[1], b[1])
                ix2, iy2 = min(a[2], b[2]), min(a[3], b[3])
                intersection = max(0, ix2 - ix1 + 1) * max(0, iy2 - iy1 + 1)
                area_a = max(0, a[2] - a[0] + 1) * max(0, a[3] - a[1] + 1)
                area_b = max(0, b[2] - b[0] + 1) * max(0, b[3] - b[1] + 1)
                union = area_a + area_b - intersection
                iou = round(intersection / union, 4) if union else 1.0
            ca, cb = previous.get("centroid"), current.get("centroid")
            step = round(math.hypot(cb[0] - ca[0], cb[1] - ca[1]), 3) if ca and cb else None
            coverage_delta = round(abs(float(current.get("opaque_coverage_pct", 0)) - float(previous.get("opaque_coverage_pct", 0))), 3)
            transitions.append({
                "from_frame": previous.get("frame"), "to_frame": current.get("frame"),
                "centroid_step_px": step, "bbox_iou": iou,
                "opaque_coverage_delta_pct": coverage_delta,
                "pixel_identical": previous.get("pixel_sha256") == current.get("pixel_sha256"),
            })

        steps = [item["centroid_step_px"] for item in transitions if item["centroid_step_px"] is not None]
        ious = [item["bbox_iou"] for item in transitions if item["bbox_iou"] is not None]
        coverage = [float(item.get("opaque_coverage_pct", 0)) for item in points]
        duplicate_pairs = sum(1 for item in transitions if item["pixel_identical"])
        total_duration = sum(durations)
        pivot_offsets = [item["pivot_to_centroid_px"] for item in points if item.get("pivot_to_centroid_px") is not None]
        max_step = max(steps, default=0.0)
        min_coverage = min(coverage, default=0.0)
        max_coverage = max(coverage, default=0.0)
        clip_findings: list[str] = []
        if len(points) > 1 and duplicate_pairs == len(transitions):
            clip_findings.append("all_adjacent_frames_pixel_identical")
            all_findings.append({"severity": "info", "code": "animation_clip_static", "clip": clip_name,
                                 "message": "All consecutive decoded frames in this clip are byte-identical at the pixel-row level; confirm this is an intentional hold pose."})
        if max_step > math.hypot(frame_width, frame_height) * 0.65:
            clip_findings.append("large_centroid_jump")
            all_findings.append({"severity": "warning", "code": "animation_centroid_jump", "clip": clip_name,
                                 "message": "The measured visual centroid moves a large distance between consecutive frames; inspect for an unintended pop or a deliberate fast action pose."})
        if min_coverage > 0 and max_coverage / min_coverage > 2.5:
            clip_findings.append("large_opaque_coverage_variation")
            all_findings.append({"severity": "warning", "code": "animation_coverage_variation", "clip": clip_name,
                                 "message": "Opaque pixel coverage varies substantially within this clip; verify that silhouette changes are intentional."})
        pivot_stable = len(set(pivots)) <= 1
        clip_reports.append({
            "clip": clip_name, "frame_count": len(points),
            "duration_total_ms": total_duration,
            "effective_fps": round(1000 * len(points) / total_duration, 3) if total_duration else None,
            "centroid_path": [{"frame": item["frame"], "x": item["centroid"][0], "y": item["centroid"][1]} for item in points if item.get("centroid")],
            "transitions": transitions,
            "mean_centroid_step_px": round(sum(steps) / len(steps), 3) if steps else 0.0,
            "max_centroid_step_px": max_step,
            "mean_pivot_to_centroid_px": round(sum(pivot_offsets) / len(pivot_offsets), 3) if pivot_offsets else None,
            "max_pivot_to_centroid_px": max(pivot_offsets) if pivot_offsets else None,
            "mean_bbox_iou": round(sum(ious) / len(ious), 4) if ious else None,
            "min_bbox_iou": min(ious) if ious else None,
            "opaque_coverage_range_pct": [round(min_coverage, 3), round(max_coverage, 3)] if coverage else None,
            "adjacent_duplicate_pairs": duplicate_pairs,
            "pivot_stable": pivot_stable,
            "findings": clip_findings,
        })
    return {
        "schema": "nodo.sprite-animation-analysis.v1",
        "available": bool(clip_reports), "method": "decoded PNG alpha geometry and pixel hashes; not semantic or artistic motion evaluation",
        "clips": clip_reports, "findings": all_findings,
        "recommended_review": "Inspect flagged transitions in the target engine. These metrics are diagnostic signals; intentional anticipation, squash/stretch, camera-relative motion and hold poses can look unusual numerically.",
    }


def audit_2d_sprite_sheet(root: Path, project_id: Any, sprite_path: Any, frame_width: Any, frame_height: Any, expected_frames: Any = None, target_max_dimension: Any = 4096, manifest_path: Any = None) -> dict[str, Any]:
    project = _project(root, project_id)
    source = _relative(project, sprite_path)
    if source.suffix.lower() != ".png" or source.stat().st_size > 128 * 1024 * 1024:
        raise ProductionStudioError("Sprite sheet must be a PNG no larger than 128 MiB.")
    if any(isinstance(v, bool) or not isinstance(v, int) for v in (frame_width, frame_height, target_max_dimension)):
        raise ProductionStudioError("Frame dimensions and target_max_dimension must be integers.")
    width, height = _png_size(source)
    if frame_width < 1 or frame_height < 1 or target_max_dimension not in {1024, 2048, 4096, 8192}:
        raise ProductionStudioError("Frame dimensions or target_max_dimension are invalid.")
    if width % frame_width or height % frame_height:
        raise ProductionStudioError("Sprite sheet dimensions must be divisible by frame dimensions.")
    columns, rows = width // frame_width, height // frame_height
    total = columns * rows
    if expected_frames is not None and (isinstance(expected_frames, bool) or not isinstance(expected_frames, int) or expected_frames != total):
        raise ProductionStudioError(f"expected_frames does not match the sheet grid; actual frames: {total}.")
    findings: list[dict[str, Any]] = []
    manifest_data: dict[str, Any] | None = None
    manifest_records: list[Any] = []
    declared_indices: list[int] = list(range(total))
    if manifest_path is not None:
        manifest_file = _relative(project, manifest_path)
        if manifest_file.suffix.lower() != ".json" or manifest_file.stat().st_size > 2 * 1024 * 1024:
            raise ProductionStudioError("manifest_path must be a JSON file up to 2 MiB.")
        try:
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProductionStudioError("Sprite animation manifest must be valid UTF-8 JSON.") from exc
        if not isinstance(manifest_data, dict):
            raise ProductionStudioError("Sprite animation manifest root must be an object.")
        manifest_findings: list[str] = []
        if manifest_data.get("frame_size") != [frame_width, frame_height]:
            manifest_findings.append("manifest frame_size does not match requested frame dimensions")
        if manifest_data.get("sheet_size") != [width, height]:
            manifest_findings.append("manifest sheet_size does not match PNG dimensions")
        if manifest_data.get("columns") != columns or manifest_data.get("rows") != rows:
            manifest_findings.append("manifest grid does not match PNG dimensions")
        records = manifest_data.get("frames")
        if not isinstance(records, list) or not records or len(records) > total:
            manifest_findings.append("manifest frames must declare between one frame and the atlas capacity")
            records = []
        manifest_records = records
        active: list[int] = []
        for record in records:
            if not isinstance(record, dict):
                manifest_findings.append("manifest contains a non-object frame record")
                continue
            x, y = record.get("x"), record.get("y")
            fw, fh = record.get("width"), record.get("height")
            if any(isinstance(value, bool) or not isinstance(value, int) for value in (x, y, fw, fh)):
                manifest_findings.append("frame coordinates and dimensions must be integers")
                continue
            if fw != frame_width or fh != frame_height or x < 0 or y < 0 or x % frame_width or y % frame_height or x + fw > width or y + fh > height:
                manifest_findings.append("frame region is outside the PNG or misaligned to the atlas grid")
                continue
            index = (y // frame_height) * columns + (x // frame_width)
            if index in active:
                manifest_findings.append("manifest contains duplicate frame regions")
            else:
                active.append(index)
        declared_indices = active
        clips = manifest_data.get("animations")
        if not isinstance(clips, dict) or not clips:
            manifest_findings.append("manifest animations must be a non-empty object")
            clips = {}
        else:
            try:
                clip_total = sum(int(item["frames"]) for item in clips.values() if isinstance(item, dict))
                if clip_total != len(records):
                    manifest_findings.append("animation clip frame totals do not match frame records")
            except (KeyError, TypeError, ValueError):
                manifest_findings.append("animation clip frame counts are invalid")
        clip_indices: dict[str, list[int]] = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            clip_name = record.get("clip")
            frame_number = record.get("frame")
            if not isinstance(clip_name, str) or clip_name not in clips or isinstance(frame_number, bool) or not isinstance(frame_number, int) or frame_number < 0:
                manifest_findings.append("frame clip/name references are invalid")
            else:
                clip_indices.setdefault(clip_name, []).append(frame_number)
            duration = record.get("duration_ms")
            if isinstance(duration, bool) or not isinstance(duration, (int, float)) or not math.isfinite(float(duration)) or not 10 <= float(duration) <= 10000:
                manifest_findings.append("frame duration_ms must be finite and between 10 and 10000")
            pivot = record.get("pivot")
            if not isinstance(pivot, list) or len(pivot) != 2 or any(isinstance(value, bool) or not isinstance(value, int) for value in pivot) or (isinstance(pivot, list) and len(pivot) == 2 and not (0 <= pivot[0] < frame_width and 0 <= pivot[1] < frame_height)):
                manifest_findings.append("frame pivot must be an integer point inside its cell")
            hitbox = record.get("hitbox")
            if not isinstance(hitbox, dict) or any(isinstance(hitbox.get(key), bool) or not isinstance(hitbox.get(key), int) for key in ("x", "y", "width", "height")):
                manifest_findings.append("frame hitbox must contain integer x/y/width/height")
            elif hitbox["width"] < 1 or hitbox["height"] < 1 or hitbox["x"] < 0 or hitbox["y"] < 0 or hitbox["x"] + hitbox["width"] > frame_width or hitbox["y"] + hitbox["height"] > frame_height:
                manifest_findings.append("frame hitbox extends outside its cell")
        for clip_name, clip in clips.items():
            try:
                expected_clip_frames = int(clip.get("frames", 0))
            except (AttributeError, TypeError, ValueError):
                expected_clip_frames = -1
            if expected_clip_frames < 1 or clip_indices.get(clip_name, []) != list(range(expected_clip_frames)):
                manifest_findings.append(f"clip {clip_name} does not contain a contiguous zero-based frame sequence")
        if manifest_findings:
            findings.append({"severity": "error", "code": "manifest_inconsistent", "message": "; ".join(sorted(set(manifest_findings)))})

    animation_analysis = {"schema": "nodo.sprite-animation-analysis.v1", "available": False,
                          "method": "decoded PNG alpha geometry and pixel hashes; not semantic or artistic motion evaluation",
                          "clips": [], "findings": [],
                          "recommended_review": "Provide a supported non-interlaced 8-bit PNG and an animation manifest to calculate motion signals."}
    try:
        pixel_report = _decode_png_frame_metrics(source, width, height, frame_width, frame_height)
    except (zlib.error, struct.error, ValueError) as exc:
        raise ProductionStudioError(f"PNG pixel data could not be safely decoded: {exc}") from exc
    if pixel_report is None:
        findings.append({"severity": "warning", "code": "pixel_analysis_skipped", "message": "Texture exceeds the 16-megapixel CPU inspection budget; only container and dimensions were checked."})
    elif not pixel_report.get("supported"):
        findings.append({"severity": "warning", "code": "pixel_format_unsupported", "message": str(pixel_report.get("reason", "Pixel format is unsupported."))})
    else:
        frames_by_index = {item["index"]: item for item in pixel_report["frames"]}
        if manifest_data is not None and manifest_records:
            animation_analysis = _sprite_animation_metrics(manifest_records, frames_by_index, frame_width, frame_height, columns)
        empty = [index for index in declared_indices if index not in frames_by_index or frames_by_index[index]["opaque_pixels"] == 0]
        if empty:
            findings.append({"severity": "error", "code": "empty_declared_frames", "message": f"{len(empty)} declared animation frame(s) are fully transparent.", "frame_indices": empty[:32]})
        clipped = [index for index in declared_indices if index in frames_by_index and frames_by_index[index]["border_alpha_pixels"] > 0]
        if clipped:
            findings.append({"severity": "warning", "code": "frame_content_touches_border", "message": f"Visible pixels touch the edge in {len(clipped)} declared frame(s); inspect for unintended clipping.", "frame_indices": clipped[:32]})
        too_sparse = [index for index in declared_indices if index in frames_by_index and 0 < frames_by_index[index]["occupancy_pct"] < 0.25]
        if too_sparse:
            findings.append({"severity": "warning", "code": "very_low_frame_occupancy", "message": f"{len(too_sparse)} frame(s) use less than 0.25% of their cell area; verify scale/pivot.", "frame_indices": too_sparse[:32]})
        adjacent_duplicates = []
        for left, right in zip(declared_indices, declared_indices[1:]):
            if left in frames_by_index and right in frames_by_index and frames_by_index[left]["sha256"] == frames_by_index[right]["sha256"]:
                adjacent_duplicates.append([left, right])
        if adjacent_duplicates:
            findings.append({"severity": "info", "code": "identical_adjacent_frames", "message": f"{len(adjacent_duplicates)} adjacent frame pair(s) are pixel-identical; this can be intentional for holds.", "pairs": adjacent_duplicates[:24]})

    frame_geometry = {"status": "not_checked", "checked_frames": 0, "missing_metrics": 0, "mismatches": 0}
    if pixel_report and pixel_report.get("supported") and manifest_data is not None:
        measured = {item["index"]: item for item in pixel_report.get("frames", [])}
        mismatch_records: list[dict[str, Any]] = []
        missing_metrics = 0
        checked_frames = 0
        for record in manifest_records:
            if not isinstance(record, dict):
                continue
            x, y = record.get("x"), record.get("y")
            if any(isinstance(value, bool) or not isinstance(value, int) for value in (x, y)):
                continue
            index = (y // frame_height) * columns + (x // frame_width)
            actual = measured.get(index)
            if actual is None:
                continue
            expected_fields = {"visual_bounds", "opaque_pixel_count", "opaque_coverage_pct"}
            if not expected_fields.issubset(record):
                missing_metrics += 1
                continue
            checked_frames += 1
            expected_bounds = record.get("visual_bounds")
            expected_count = record.get("opaque_pixel_count")
            expected_coverage = record.get("opaque_coverage_pct")
            valid = (
                expected_bounds == actual.get("bbox")
                and isinstance(expected_count, int) and not isinstance(expected_count, bool)
                and expected_count == actual.get("opaque_pixels")
                and isinstance(expected_coverage, (int, float)) and not isinstance(expected_coverage, bool)
                and math.isfinite(float(expected_coverage))
                and abs(float(expected_coverage) - (100.0 * int(actual.get("opaque_pixels", 0)) / (frame_width * frame_height))) <= 0.0001
            )
            if not valid:
                mismatch_records.append({"frame_index": index, "clip": record.get("clip"), "frame": record.get("frame")})
        frame_geometry = {
            "status": "needs_attention" if mismatch_records else ("passed" if checked_frames else "legacy_manifest_without_metrics"),
            "checked_frames": checked_frames, "missing_metrics": missing_metrics,
            "mismatches": len(mismatch_records), "mismatch_frames": mismatch_records[:32],
        }
        if mismatch_records:
            findings.append({"severity": "error", "code": "frame_geometry_manifest_mismatch", "message": f"Per-frame visual geometry metadata disagrees with the decoded PNG in {len(mismatch_records)} frame(s).", "frame_indices": [item["frame_index"] for item in mismatch_records[:32]]})
        if missing_metrics:
            findings.append({"severity": "info", "code": "frame_geometry_metrics_missing", "message": f"{missing_metrics} declared frame(s) use a legacy manifest without measured visual geometry metadata."})

    normal_map_result = None
    if manifest_data:
        files = manifest_data.get("files")
        normal_path = files.get("normal_map") if isinstance(files, dict) else None
        if normal_path:
            normal_file = _relative(project, normal_path)
            if normal_file.suffix.lower() != ".png":
                findings.append({"severity": "error", "code": "normal_map_not_png", "message": "Normal map must be a PNG."})
            else:
                normal_size = _png_size(normal_file)
                normal_pixels = _decode_png_frame_metrics(normal_file, normal_size[0], normal_size[1], normal_size[0], normal_size[1])
                normal_map_result = {
                    "path": PurePosixPath(normal_path).as_posix(), "dimensions": list(normal_size),
                    "bytes": normal_file.stat().st_size,
                    "pixel_data_validated": bool(normal_pixels and normal_pixels.get("supported")),
                }
                if normal_size != (width, height):
                    findings.append({"severity": "error", "code": "normal_map_dimensions_mismatch", "message": f"Normal map dimensions {normal_size[0]}x{normal_size[1]} do not match sprite sheet {width}x{height}."})
                if normal_pixels is None:
                    findings.append({"severity": "warning", "code": "normal_map_pixel_audit_skipped", "message": "Normal map exceeds the 16-megapixel CPU inspection budget; only dimensions were checked."})
                elif not normal_pixels.get("supported"):
                    findings.append({"severity": "warning", "code": "normal_map_pixel_format_unsupported", "message": str(normal_pixels.get("reason", "Normal-map pixel format is unsupported."))})

    if max(width, height) > target_max_dimension:
        findings.append({"severity": "warning", "code": "texture_dimension_budget", "message": f"Texture {width}x{height} exceeds target max dimension {target_max_dimension}."})
    if total > 512:
        findings.append({"severity": "warning", "code": "frame_count_high", "message": "More than 512 frames; consider splitting state/character atlases."})
    if source.stat().st_size > 32 * 1024 * 1024:
        findings.append({"severity": "warning", "code": "file_size_high", "message": "PNG exceeds 32 MiB; review compression and streaming."})
    findings.extend(animation_analysis.get("findings", []))
    errors = any(item["severity"] == "error" for item in findings)
    warnings = any(item["severity"] == "warning" for item in findings)
    status = "needs_attention" if errors else ("passed_with_warnings" if warnings else "passed")
    return {
        "schema": "nodo.sprite-sheet-audit.v2", "source_path": PurePosixPath(sprite_path).as_posix(),
        "sha256": hashlib.sha256(source.read_bytes()).hexdigest(), "dimensions": [width, height],
        "frame_size": [frame_width, frame_height], "grid": [columns, rows], "frame_count": total,
        "declared_animation_frames": len(declared_indices), "unused_grid_cells": total - len(declared_indices),
        "manifest_path": PurePosixPath(manifest_path).as_posix() if manifest_path else None,
        "normal_map": normal_map_result, "pixel_analysis": pixel_report, "frame_geometry": frame_geometry,
        "animation_analysis": animation_analysis,
        "findings": findings, "status": status,
        "scope": "PNG container, CRC, decoded 8-bit pixel alpha, per-frame bounds/centroid/fill, animation centroid path and frame-to-frame shape signals cross-checked against the atlas manifest and normal-map dimensions; does not judge artistic quality or semantic motion correctness.",
    }


def _read_gltf_document(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) > 256 * 1024 * 1024:
        raise ProductionStudioError("3D asset exceeds 256 MiB audit limit.")
    if path.suffix.lower() == ".gltf":
        try:
            return json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProductionStudioError("GLTF file must be valid UTF-8 JSON.") from exc
    if len(data) < 20 or data[:4] != b"glTF":
        raise ProductionStudioError("GLB header is invalid.")
    version, total_len = struct.unpack_from("<II", data, 4)
    if version != 2 or total_len != len(data):
        raise ProductionStudioError("Only GLB 2.0 with a consistent file length is supported.")
    offset = 12
    json_doc = None
    while offset + 8 <= len(data):
        chunk_len, chunk_type = struct.unpack_from("<II", data, offset)
        offset += 8
        if chunk_len < 0 or offset + chunk_len > len(data):
            raise ProductionStudioError("GLB chunk length is invalid.")
        chunk = data[offset:offset + chunk_len]
        offset += chunk_len
        if chunk_type == 0x4E4F534A:
            try:
                json_doc = json.loads(chunk.decode("utf-8").rstrip(" \t\r\n\x00"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProductionStudioError("GLB JSON chunk is invalid.") from exc
            break
    if not isinstance(json_doc, dict):
        raise ProductionStudioError("GLB has no valid JSON chunk.")
    return json_doc


def audit_3d_asset_budget(root: Path, project_id: Any, asset_path: Any, target_platform: Any = "desktop", max_triangles: Any = None, max_materials: Any = None) -> dict[str, Any]:
    project = _project(root, project_id)
    path = _relative(project, asset_path)
    if target_platform not in {"mobile", "desktop", "console", "cinematic"}:
        raise ProductionStudioError("target_platform must be mobile, desktop, console or cinematic.")
    defaults = {"mobile": (30000, 8), "desktop": (150000, 24), "console": (250000, 32), "cinematic": (1000000, 64)}
    triangle_budget, material_budget = defaults[target_platform]
    for raw, field in ((max_triangles, "max_triangles"), (max_materials, "max_materials")):
        if raw is not None and (isinstance(raw, bool) or not isinstance(raw, int) or raw < 1 or raw > 10_000_000):
            raise ProductionStudioError(f"{field} must be a positive integer within supported limits.")
    triangle_budget = max_triangles or triangle_budget
    material_budget = max_materials or material_budget
    findings: list[dict[str, Any]] = []
    metrics: dict[str, Any]
    if path.suffix.lower() == ".obj":
        vertices = texcoords = normals = faces = triangles = materials = groups = 0
        material_names: set[str] = set()
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("v "): vertices += 1
                elif line.startswith("vt "): texcoords += 1
                elif line.startswith("vn "): normals += 1
                elif line.startswith("f "):
                    faces += 1; triangles += max(0, len(line.split()) - 3)
                elif line.startswith("usemtl "): material_names.add(line.split(maxsplit=1)[1].strip())
                elif line.startswith("g "): groups += 1
        materials = len(material_names)
        metrics = {"format": "OBJ", "vertices": vertices, "faces": faces, "triangles_estimated": triangles, "uv_coordinates": texcoords, "normals": normals, "materials_referenced": materials, "groups": groups, "file_bytes": path.stat().st_size}
    elif path.suffix.lower() in {".glb", ".gltf"}:
        doc = _read_gltf_document(path)
        accessors = doc.get("accessors", [])
        meshes = doc.get("meshes", [])
        vertex_count = 0; triangle_count = 0; primitives = 0
        if not isinstance(accessors, list) or not isinstance(meshes, list):
            raise ProductionStudioError("GLTF accessors/meshes must be arrays.")
        for mesh in meshes:
            for primitive in mesh.get("primitives", []):
                primitives += 1
                attrs = primitive.get("attributes", {})
                pos_idx = attrs.get("POSITION") if isinstance(attrs, dict) else None
                if isinstance(pos_idx, int) and 0 <= pos_idx < len(accessors):
                    vertex_count += int(accessors[pos_idx].get("count", 0))
                idx = primitive.get("indices")
                count = int(accessors[idx].get("count", 0)) if isinstance(idx, int) and 0 <= idx < len(accessors) else (int(accessors[pos_idx].get("count", 0)) if isinstance(pos_idx, int) and 0 <= pos_idx < len(accessors) else 0)
                mode = primitive.get("mode", 4)
                if mode == 4: triangle_count += count // 3
                elif mode == 5 or mode == 6: triangle_count += max(0, count - 2)
        materials = len(doc.get("materials", []))
        texture_count = len(doc.get("textures", [])); image_count = len(doc.get("images", []))
        metrics = {"format": "GLB" if path.suffix.lower() == ".glb" else "glTF", "nodes": len(doc.get("nodes", [])), "meshes": len(meshes), "primitives": primitives, "vertices_estimated": vertex_count, "triangles_estimated": triangle_count, "materials": materials, "textures": texture_count, "images": image_count, "animations": len(doc.get("animations", [])), "file_bytes": path.stat().st_size}
    else:
        raise ProductionStudioError("asset_path must reference OBJ, GLB or glTF.")
    tri = metrics.get("triangles_estimated", 0); mats = metrics.get("materials_referenced", metrics.get("materials", 0))
    if tri > triangle_budget:
        findings.append({"severity": "warning", "code": "triangle_budget", "actual": tri, "budget": triangle_budget, "message": "Triangle count exceeds target profile; create reviewed LODs or split visibility groups."})
    if mats > material_budget:
        findings.append({"severity": "warning", "code": "material_budget", "actual": mats, "budget": material_budget, "message": "Material count exceeds target profile; consider atlas consolidation and shader variants."})
    if metrics.get("uv_coordinates", 0) == 0 and metrics["format"] == "OBJ":
        findings.append({"severity": "warning", "code": "missing_uv", "message": "OBJ has no texture coordinates."})
    if not metrics.get("animations", 0) and metrics["format"] in {"GLB", "glTF"}:
        findings.append({"severity": "info", "code": "no_animation_clips", "message": "No animation clips were declared in glTF."})
    return {"schema": "nodo.3d-asset-budget.v1", "asset_path": PurePosixPath(asset_path).as_posix(), "target_platform": target_platform, "budgets": {"triangles": triangle_budget, "materials": material_budget}, "metrics": metrics, "findings": findings, "status": "passed_with_warnings" if any(x["severity"] == "warning" for x in findings) else "passed", "scope": "Static format-level estimates only. Does not measure runtime draw calls, VRAM, shaders, skeletal deformation, frame time or GPU performance."}


def generate_3d_lod_manifest(root: Path, project_id: Any, lod_id: Any, source_path: Any, target_platform: Any = "desktop", ratios: Any = None) -> dict[str, Any]:
    project = _project(root, project_id)
    safe_id = _slug(lod_id, "lod_id")
    source = _relative(project, source_path)
    if source.suffix.lower() not in {".obj", ".glb", ".gltf"}:
        raise ProductionStudioError("source_path must be OBJ, GLB or glTF.")
    if target_platform not in {"mobile", "desktop", "console", "cinematic"}:
        raise ProductionStudioError("Unsupported target platform.")
    if ratios is None:
        ratios = [1.0, 0.5, 0.25, 0.12]
    if not isinstance(ratios, list) or not 1 <= len(ratios) <= 6:
        raise ProductionStudioError("ratios must contain 1-6 values.")
    clean: list[float] = []
    for value in ratios:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0.01 <= value <= 1:
            raise ProductionStudioError("LOD ratios must be finite values from 0.01 to 1.")
        if clean and value >= clean[-1]:
            raise ProductionStudioError("LOD ratios must be strictly descending.")
        clean.append(float(value))
    budget_report = audit_3d_asset_budget(root, project_id, source_path, target_platform)
    triangles = budget_report["metrics"].get("triangles_estimated", 0)
    rows = [{"lod": f"LOD{i}", "triangle_ratio": ratio, "estimated_triangles": round(triangles * ratio), "screen_coverage_start": [1.0, .55, .25, .08, .03, .01][min(i, 5)], "recommended_transition": "engine-dependent; profile camera motion and pop"} for i, ratio in enumerate(clean)]
    out = project / "assets" / "3d" / safe_id
    out.mkdir(parents=True, exist_ok=True)
    target = out / "lod_manifest.json"
    if target.exists():
        raise ProductionStudioError("LOD manifest already exists; choose another lod_id.")
    manifest = {"schema": "nodo.3d-lod-manifest.v1", "source": PurePosixPath(source_path).as_posix(), "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(), "platform": target_platform, "lods": rows, "mesh_files_generated": False, "instructions": "This is a LOD authoring plan only; create decimated meshes in the target DCC/engine and validate silhouette, normals, UVs, collisions and transitions."}
    _write_json(target, manifest)
    return {"created": True, "manifest": target.relative_to(project).as_posix(), "lod_count": len(rows), "estimated_triangles": [r["estimated_triangles"] for r in rows], "mesh_files_generated": False}




def generate_mod_release_manifest(root: Path, project_id: Any, mod_id: Any, target_profile: Any = "generic") -> dict[str, Any]:
    project = _project(root, project_id)
    safe_mod = _identifier(mod_id, "mod_id")
    if target_profile not in {"generic", "godot4", "unity_urp", "unreal5", "minecraft_bedrock", "crafting_and_building"}:
        raise ProductionStudioError("Unsupported target_profile.")
    mod_root = project / "mods" / safe_mod
    if mod_root.is_symlink() or not mod_root.is_dir():
        raise ProductionStudioError("A regular mod workspace is required.")
    files = []
    total = 0
    for item in sorted(mod_root.rglob("*")):
        if item.is_symlink():
            raise ProductionStudioError("Symbolic links are not allowed in release workspace.")
        if not item.is_file() or "exports" in item.relative_to(mod_root).parts:
            continue
        resolved = item.resolve(strict=True)
        try:
            resolved.relative_to(mod_root.resolve())
        except ValueError as exc:
            raise ProductionStudioError("Mod file escapes workspace.") from exc
        size = item.stat().st_size
        total += size
        if len(files) >= 2000 or total > 128 * 1024 * 1024:
            raise ProductionStudioError("Mod release exceeds 2000 files or 128 MiB.")
        files.append({"path": item.relative_to(mod_root).as_posix(), "size_bytes": size, "sha256": hashlib.sha256(item.read_bytes()).hexdigest()})
    if not files:
        raise ProductionStudioError("Mod workspace has no files to release.")
    warnings = []
    if target_profile == "crafting_and_building":
        warnings.append("Crafting & Building compatibility remains unverified; an in-game import test for the exact installed version is required.")
    manifest = {"schema": "nodo.mod-release-manifest.v1", "mod_id": safe_mod, "target_profile": target_profile, "file_count": len(files), "total_bytes": total, "files": files, "release_state": "static_candidate_not_runtime_verified", "warnings": warnings, "created_at": datetime.now(timezone.utc).isoformat()}
    target = mod_root / "release-manifest.json"
    if target.exists() or target.is_symlink():
        raise ProductionStudioError("Release manifest already exists; remove or version it deliberately.")
    _write_json(target, manifest)
    return {"created": True, "manifest": target.relative_to(project).as_posix(), "file_count": len(files), "total_bytes": total, "release_state": manifest["release_state"], "warnings": warnings}
