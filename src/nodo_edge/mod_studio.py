"""Bounded mod packaging and cinematic/story planning for NODO.

Builds editable, original starter packages inside a NODO project. Bedrock-like
archives are best-effort compatibility packages; Crafting & Building is a
third-party game without a public NODO-supported SDK, so compatibility is
reported in tiers and never promised from archive structure alone.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from .graphics_lab import write_png_rgb


class ModStudioError(ValueError):
    pass

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
_MAX_PACKAGE_FILES = 2000
_MAX_PACKAGE_BYTES = 128 * 1024 * 1024
_MAX_STORY_SHOTS = 24


def _id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ModStudioError(f"{field} must use 1-48 letters, digits, underscore or hyphen.")
    return value


def _text(value: Any, field: str, limit: int, minimum: int = 1) -> str:
    if not isinstance(value, str) or not minimum <= len(value.strip()) <= limit:
        raise ModStudioError(f"{field} must contain {minimum}-{limit} characters.")
    return value.strip()


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _project(root: Path, project_id: Any) -> Path:
    safe = _id(project_id, "project_id")
    base = root.resolve()
    path = base / safe
    if path.is_symlink() or not path.is_dir():
        raise ModStudioError("Project does not exist or is not a regular directory.")
    resolved = path.resolve(strict=True)
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise ModStudioError("Project path escapes NODO_PROJECTS_DIR.") from exc
    return resolved


def _safe_relative(project: Path, raw: Any, *, must_exist: bool = True) -> Path:
    if not isinstance(raw, str) or not raw or len(raw) > 240 or "\\" in raw or "\x00" in raw:
        raise ModStudioError("Paths must be normalized relative POSIX paths up to 240 characters.")
    rel = PurePosixPath(raw)
    if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise ModStudioError("Path traversal is not allowed.")
    current = project
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise ModStudioError("Symbolic links are not allowed in mod packages.")
    resolved = current.resolve(strict=must_exist)
    try:
        resolved.relative_to(project)
    except ValueError as exc:
        raise ModStudioError("Path escapes the project directory.") from exc
    if must_exist and not resolved.is_file():
        raise ModStudioError("Requested path is not a regular file.")
    return resolved


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_bytes(_json_bytes(value))
    temp.replace(path)


def _pack_uuid(project_id: str, mod_id: str, kind: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"nodo-mod:{project_id}:{mod_id}:{kind}"))


def _pack_manifest(name: str, description: str, pack_uuid: str, module_uuid: str, module_type: str, dependencies: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "format_version": 2,
        "header": {"name": name, "description": description, "uuid": pack_uuid, "version": [1, 0, 0], "min_engine_version": [1, 20, 0]},
        "modules": [{"type": module_type, "uuid": module_uuid, "version": [1, 0, 0]}],
    }
    if dependencies:
        manifest["dependencies"] = dependencies
    return manifest


def _make_icon(path: Path, seed: int = 13) -> None:
    # Deterministic pixel-art emblem, generated without image libraries.
    size = 64
    pixels = bytearray(size * size * 3)
    for y in range(size):
        for x in range(size):
            edge = min(x, y, size - 1 - x, size - 1 - y)
            if edge < 3:
                color = (22, 31, 48)
            elif (x // 8 + y // 8) % 2:
                color = (44 + (seed % 25), 111, 137)
            else:
                color = (25, 72, 101)
            # Simple bright center sigil.
            if 18 <= x <= 45 and (y in range(18, 23) or y in range(41, 46)):
                color = (220, 183, 90)
            if 29 <= x <= 35 and 18 <= y <= 45:
                color = (239, 220, 157)
            i = (y * size + x) * 3
            pixels[i:i+3] = bytes(color)
    write_png_rgb(path, size, size, pixels)


def create_mod_workspace(root: Path, project_id: Any, mod_id: Any, title: Any, target_profile: Any = "generic", mod_kind: Any = "complete", description: Any = "") -> dict[str, Any]:
    project = _project(root, project_id)
    safe_mod = _id(mod_id, "mod_id")
    title = _text(title, "title", 120)
    description = description if isinstance(description, str) and len(description) <= 1000 else ""
    targets = {"generic", "godot4", "unity_urp", "unreal5", "minecraft_bedrock", "crafting_and_building"}
    kinds = {"complete", "resource", "behavior", "skin", "texture", "model", "map", "audio", "story"}
    if target_profile not in targets or mod_kind not in kinds:
        raise ModStudioError("Unsupported target_profile or mod_kind.")
    mods_root = project / "mods"
    if mods_root.is_symlink():
        raise ModStudioError("mods directory cannot be a symbolic link.")
    mods_root.mkdir(parents=True, exist_ok=True)
    mods_root.resolve().relative_to(project.resolve())
    base = mods_root / safe_mod
    if base.exists() or base.is_symlink():
        raise ModStudioError("Mod workspace already exists; choose another mod_id.")
    for folder in ("assets/2d", "assets/3d", "assets/audio", "assets/textures", "data", "docs", "exports"):
        (base / folder).mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema": "nodo.mod-project.v1", "mod_id": safe_mod, "title": title,
        "project_id": project_id, "target_profile": target_profile, "mod_kind": mod_kind,
        "description": description, "version": "0.1.0", "created_at": datetime.now(timezone.utc).isoformat(),
        "original_assets_only": True,
        "compatibility_policy": "validate target formats; do not assume unsupported runtime APIs",
    }
    _write_json(base / "mod.nodo.json", manifest)
    readme = f"""# {title}\n\nNODO mod workspace `{safe_mod}`.\n\n- Target: `{target_profile}`\n- Kind: `{mod_kind}`\n- Put original assets under `assets/`.\n- Put data-driven definitions under `data/`.\n- Exported packages are written under `exports/`.\n\n## Compatibility\nA generated archive is structurally checked by NODO. Actual import and runtime behavior must be tested in the target game/version. Crafting & Building is a third-party game; it has no public official mod SDK documented here.\n"""
    (base / "README.md").write_text(readme, encoding="utf-8")
    engine_files: list[str] = []
    if target_profile == "godot4":
        addon = base / "engine" / "godot4" / "addons" / safe_mod
        addon.mkdir(parents=True, exist_ok=True)
        cfg_title = title.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")
        cfg_description = (description or "NODO generated mod scaffold").replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")
        (addon / "plugin.cfg").write_text(f"[plugin]\nname=\"{cfg_title}\"\ndescription=\"{cfg_description}\"\nauthor=\"NODO Mod Studio\"\nversion=\"0.1.0\"\nscript=\"plugin.gd\"\n", encoding="utf-8")
        (addon / "plugin.gd").write_text("@tool\nextends EditorPlugin\n\nfunc _enter_tree() -> void:\n    pass\n\nfunc _exit_tree() -> void:\n    pass\n", encoding="utf-8")
        engine_files = [f"mods/{safe_mod}/engine/godot4/addons/{safe_mod}/plugin.cfg", f"mods/{safe_mod}/engine/godot4/addons/{safe_mod}/plugin.gd"]
    elif target_profile == "unity_urp":
        unity = base / "engine" / "unity" / "Assets" / "NODO_Mods" / safe_mod
        (unity / "Runtime").mkdir(parents=True, exist_ok=True)
        (unity / "Editor").mkdir(parents=True, exist_ok=True)
        _write_json(unity / "ModManifest.json", {"name": title, "id": safe_mod, "version": "0.1.0", "target": "Unity URP", "runtime_entry": "Runtime/ModEntry.cs"})
        (unity / "Runtime" / "ModEntry.cs").write_text("using UnityEngine;\nnamespace NODO.GeneratedMods { public sealed class ModEntry : MonoBehaviour { } }\n", encoding="utf-8")
        engine_files = [f"mods/{safe_mod}/engine/unity/Assets/NODO_Mods/{safe_mod}/ModManifest.json", f"mods/{safe_mod}/engine/unity/Assets/NODO_Mods/{safe_mod}/Runtime/ModEntry.cs"]
    elif target_profile == "unreal5":
        plugin_name = safe_mod.replace("-", "_")
        plugin = base / "engine" / "unreal5" / "Plugins" / plugin_name
        source = plugin / "Source" / plugin_name
        source.mkdir(parents=True, exist_ok=True)
        _write_json(plugin / f"{plugin_name}.uplugin", {"FileVersion": 3, "Version": 1, "VersionName": "0.1.0", "FriendlyName": title, "Description": description or "NODO generated mod scaffold", "Category": "NODO Mods", "CanContainContent": True, "Modules": [{"Name": plugin_name, "Type": "Runtime", "LoadingPhase": "Default"}]})
        (source / f"{plugin_name}.Build.cs").write_text("using UnrealBuildTool;\n" + f"public class {plugin_name} : ModuleRules " + "{ public " + plugin_name + "(ReadOnlyTargetRules Target) : base(Target) { PCHUsage = PCHUsageMode.UseExplicitOrSharedPCHs; } }\n", encoding="utf-8")
        private_dir = source / "Private"
        private_dir.mkdir(parents=True, exist_ok=True)
        (private_dir / f"{plugin_name}.cpp").write_text("#include \"Modules/ModuleManager.h\"\nIMPLEMENT_MODULE(FDefaultModuleImpl, " + plugin_name + ")\n", encoding="utf-8")
        engine_files = [f"mods/{safe_mod}/engine/unreal5/Plugins/{plugin_name}/{plugin_name}.uplugin", f"mods/{safe_mod}/engine/unreal5/Plugins/{plugin_name}/Source/{plugin_name}/{plugin_name}.Build.cs", f"mods/{safe_mod}/engine/unreal5/Plugins/{plugin_name}/Source/{plugin_name}/Private/{plugin_name}.cpp"]
    return {"project_id": project_id, "mod_id": safe_mod, "mod_root": f"mods/{safe_mod}", "manifest": f"mods/{safe_mod}/mod.nodo.json", "created": True, "folders": ["assets/2d", "assets/3d", "assets/audio", "assets/textures", "data", "docs", "exports"], "engine_scaffold_files": engine_files}


def _make_skin_texture(path: Path, seed: int = 23) -> None:
    """Create an original placeholder 64x64 classic player skin texture."""
    size = 64
    pixels = bytearray(size * size * 3)
    skin = (190 + seed % 35, 132 + seed % 28, 94 + seed % 20)
    shirt = (42 + seed % 35, 95 + seed % 45, 145 + seed % 35)
    trousers = (45, 57, 86)
    for y in range(size):
        for x in range(size):
            color = (0, 0, 0,)
            # Head/front and side islands; torso, arms and legs are intentionally
            # simple placeholders. Replace this with a painted UV-correct skin.
            if 8 <= x < 24 and 8 <= y < 16:
                color = skin
            elif 20 <= x < 36 and 20 <= y < 32:
                color = shirt
            elif 4 <= x < 20 and 20 <= y < 32:
                color = shirt
            elif 20 <= x < 36 and 36 <= y < 48:
                color = trousers
            elif 4 <= x < 20 and 36 <= y < 48:
                color = trousers
            elif 40 <= x < 56 and 20 <= y < 32:
                color = shirt
            elif 40 <= x < 56 and 36 <= y < 48:
                color = skin
            # Face accents in the head UV island.
            if 10 <= x < 22 and 10 <= y < 14:
                if y == 11 and (x in {13, 18}):
                    color = (38, 45, 58)
                if y == 13 and 14 <= x <= 18:
                    color = (116, 64, 56)
            i = (y * size + x) * 3
            pixels[i:i+3] = bytes(color)
    write_png_rgb(path, size, size, pixels)


def _validate_asset_mapping(project: Path, mapping: Any, allowed_sides: set[str]) -> tuple[Path, str, str]:
    if not isinstance(mapping, dict) or set(mapping) - {"source_path", "target_path", "pack_side"}:
        raise ModStudioError("Each asset_mappings item must contain only source_path, target_path and pack_side.")
    source = _safe_relative(project, mapping.get("source_path"))
    target_raw = mapping.get("target_path")
    side = mapping.get("pack_side")
    if side not in allowed_sides:
        raise ModStudioError(f"pack_side must be one of: {', '.join(sorted(allowed_sides))}.")
    if not isinstance(target_raw, str) or not target_raw or len(target_raw) > 240 or "\\" in target_raw or "\x00" in target_raw:
        raise ModStudioError("target_path must be a normalized relative POSIX path.")
    rel = PurePosixPath(target_raw)
    if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise ModStudioError("Asset target_path traversal is not allowed.")
    target = rel.as_posix()
    suffix = source.suffix.lower()
    allowed_prefixes = {
        "resource": {"textures/", "models/", "entity/", "animations/", "animation_controllers/", "render_controllers/", "materials/", "attachables/", "particles/", "sounds/", "ui/", "texts/"},
        "behavior": {"entities/", "items/", "recipes/", "loot_tables/", "spawn_rules/", "function/", "structures/", "trading/", "scripts/", "texts/"},
        "skin": {""},
    }
    if side == "skin":
        if "/" in target or suffix != ".png":
            raise ModStudioError("Skin pack textures must be PNG files at the pack root.")
        if target.lower() in {"manifest.json", "skins.json", "pack_icon.png"}:
            raise ModStudioError("Skin asset cannot replace reserved pack metadata.")
        data = source.read_bytes()
        if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
            raise ModStudioError("Skin texture must be a valid PNG file.")
        width = int.from_bytes(data[16:20], "big")
        height = int.from_bytes(data[20:24], "big")
        if (width, height) not in {(64, 64), (64, 32)}:
            raise ModStudioError("Skin texture dimensions must be 64x64 or 64x32 PNG.")
    else:
        if not any(target.startswith(prefix) for prefix in allowed_prefixes[side]):
            raise ModStudioError(f"Asset target must be inside an allowed {side} pack directory.")
        if target in {"manifest.json", "pack_icon.png", "texts/languages.json", "texts/en_US.lang"}:
            raise ModStudioError("Asset mapping cannot replace generated pack metadata.")
        if side == "resource" and suffix not in {".png", ".tga", ".json", ".material", ".ogg", ".fsb", ".lang", ".txt"}:
            raise ModStudioError("Unsupported resource-pack asset extension.")
        if side == "behavior" and suffix not in {".json", ".mcfunction", ".mcstructure", ".js", ".lang", ".txt"}:
            raise ModStudioError("Unsupported behavior-pack asset extension.")
        if suffix == ".json":
            try:
                json.loads(source.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ModStudioError(f"Mapped JSON asset is invalid: {target}") from exc
    return source, target, side


def _copy_mapped_assets(project: Path, pack_dirs: dict[str, Path], asset_mappings: Any) -> list[dict[str, Any]]:
    if asset_mappings is None:
        return []
    if not isinstance(asset_mappings, list) or len(asset_mappings) > 100:
        raise ModStudioError("asset_mappings must contain at most 100 mappings.")
    total = 0
    seen: set[tuple[str, str]] = set()
    results = []
    for mapping in asset_mappings:
        source, target, side = _validate_asset_mapping(project, mapping, set(pack_dirs))
        key = (side, target.casefold())
        if key in seen:
            raise ModStudioError("Duplicate target_path in asset_mappings.")
        seen.add(key)
        size = source.stat().st_size
        total += size
        if size > 32 * 1024 * 1024 or total > 64 * 1024 * 1024:
            raise ModStudioError("Mapped assets exceed the 32 MiB per-file or 64 MiB total limit.")
        destination = pack_dirs[side] / PurePosixPath(target)
        if destination.exists() or destination.is_symlink():
            raise ModStudioError(f"Asset target already exists; refusing to overwrite: {target}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.parent.resolve().relative_to(pack_dirs[side].resolve())
        shutil.copyfile(source, destination)
        results.append({"source_path": mapping["source_path"], "pack_side": side, "target_path": target, "size_bytes": size, "sha256": hashlib.sha256(destination.read_bytes()).hexdigest()})
    return results


def build_bedrock_pack(root: Path, project_id: Any, mod_id: Any, title: Any, pack_kind: Any = "addon", target_profile: Any = "minecraft_bedrock", feature_set: Any = None, asset_mappings: Any = None) -> dict[str, Any]:
    project = _project(root, project_id)
    safe_mod = _id(mod_id, "mod_id")
    title = _text(title, "title", 120)
    if target_profile not in {"minecraft_bedrock", "crafting_and_building"}:
        raise ModStudioError("target_profile must be minecraft_bedrock or crafting_and_building.")
    if pack_kind not in {"resource_pack", "behavior_pack", "addon", "skin_pack"}:
        raise ModStudioError("pack_kind must be resource_pack, behavior_pack, addon or skin_pack.")
    allowed_features = {"textures", "custom_entity", "custom_item", "recipes", "loot_tables", "functions", "skin"}
    features = feature_set or (["skin"] if pack_kind == "skin_pack" else ["textures", "custom_entity", "custom_item", "recipes"])
    if not isinstance(features, list) or not features or len(features) > len(allowed_features) or any(item not in allowed_features for item in features) or len(features) != len(set(features)):
        raise ModStudioError("feature_set must be a unique non-empty list of supported features.")
    if pack_kind == "skin_pack" and any(item != "skin" for item in features):
        raise ModStudioError("skin_pack supports only the skin feature; map a UV-correct 64x64 or 64x32 PNG using pack_side=skin.")
    if pack_kind != "skin_pack" and "skin" in features:
        raise ModStudioError("The skin feature is available only for pack_kind=skin_pack.")
    if target_profile == "crafting_and_building":
        cnb_limited = {"textures", "custom_entity", "custom_item", "recipes", "skin"}
        warnings = ["Crafting & Building is a third-party game and no public official mod SDK/complete compatibility matrix was found.", "Bedrock-style resource/skin packs are conservative format targets, not verified Crafting & Building compatibility. Behavior packs, custom entities and recipes are best-effort and require manual import/runtime testing in the exact installed game version."]
        if any(item not in cnb_limited for item in features):
            raise ModStudioError("Crafting & Building profile does not generate script functions or loot-table features; use minecraft_bedrock profile for those formats and test separately.")
    else:
        warnings = ["Bedrock-compatible structure is generated; validate manifest, UUID, feature support and assets against the exact target engine version."]
    description = f"{title} generated by NODO Mod Studio"
    workspace_manifest = project / "mods" / safe_mod / "mod.nodo.json"
    if workspace_manifest.is_file():
        try:
            saved = json.loads(workspace_manifest.read_text(encoding="utf-8"))
            if isinstance(saved.get("description"), str) and saved["description"].strip():
                description = saved["description"].strip()[:1000]
        except Exception:
            pass
    mod_root = project / "mods" / safe_mod
    if mod_root.is_symlink():
        raise ModStudioError("Mod workspace cannot be a symbolic link.")
    if not mod_root.exists():
        create_mod_workspace(root, project_id, safe_mod, title, target_profile, "complete", description)
    if not mod_root.is_dir():
        raise ModStudioError("Mod workspace path is not a regular directory.")
    if (project / "mods").is_symlink():
        raise ModStudioError("mods directory cannot be a symbolic link.")
    base = mod_root / "build"
    if base.is_symlink():
        raise ModStudioError("Mod build directory cannot be a symbolic link.")
    base.mkdir(parents=True, exist_ok=True)
    export_dir = mod_root / "exports"
    if export_dir.is_symlink():
        raise ModStudioError("Mod exports directory cannot be a symbolic link.")
    export_dir.mkdir(parents=True, exist_ok=True)

    def build_one(kind: str) -> tuple[Path, dict[str, Any]]:
        folder = base / kind
        if folder.is_symlink():
            raise ModStudioError("Build pack directory cannot be a symbolic link.")
        if folder.exists():
            shutil.rmtree(folder)
        folder.mkdir(parents=True, exist_ok=True)
        pack_uuid = _pack_uuid(str(project_id), safe_mod, kind + "_pack")
        module_uuid = _pack_uuid(str(project_id), safe_mod, kind + "_module")
        dependencies: list[dict[str, Any]] = []
        if kind == "skin_pack":
            manifest = {"format_version": 1, "header": {"name": "pack.name", "uuid": pack_uuid, "version": [1, 0, 0]}, "modules": [{"type": "skin_pack", "uuid": module_uuid, "version": [1, 0, 0]}]}
        else:
            if kind == "resource_pack":
                module_type = "resources"
            else:
                module_type = "data"
                if pack_kind == "addon":
                    dependencies = [{"uuid": _pack_uuid(str(project_id), safe_mod, "resource_pack_pack"), "version": [1, 0, 0]}]
            manifest = _pack_manifest(title + (" Resources" if kind == "resource_pack" else " Behavior"), description or "Generated by NODO Mod Studio", pack_uuid, module_uuid, module_type, dependencies)
        _write_json(folder / "manifest.json", manifest)
        _make_icon(folder / "pack_icon.png", len(safe_mod))
        (folder / "texts").mkdir(exist_ok=True)
        (folder / "texts" / "en_US.lang").write_text(f"pack.name={title}\npack.description=Generated by NODO Mod Studio\n", encoding="utf-8")
        (folder / "texts" / "languages.json").write_text('["en_US"]\n', encoding="utf-8")
        if kind == "skin_pack":
            _make_skin_texture(folder / f"{safe_mod}_skin.png", len(safe_mod))
            serialize = safe_mod.lower()
            _write_json(folder / "skins.json", {"serialize_name": serialize, "localization_name": serialize, "skins": [{"localization_name": "default_skin", "geometry": "geometry.humanoid.custom", "texture": f"{safe_mod}_skin.png", "type": "free"}]})
            (folder / "texts" / "en_US.lang").write_text(f"skinpack.{serialize}={title}\nskin.{serialize}.default_skin={title}\n", encoding="utf-8")
        elif kind == "resource_pack":
            (folder / "textures" / "entity").mkdir(parents=True, exist_ok=True)
            texture = bytearray()
            for y in range(64):
                for x in range(64):
                    checker = ((x // 8) + (y // 8)) % 2
                    col = (77, 157, 123) if checker else (35, 92, 79)
                    if x < 4 or y < 4 or x >= 60 or y >= 60:
                        col = (230, 189, 96)
                    texture.extend(col)
            write_png_rgb(folder / "textures" / "entity" / f"{safe_mod}.png", 64, 64, texture)
            if "custom_entity" in features:
                geo = {
                    "format_version": "1.12.0",
                    "minecraft:geometry": [{
                        "description": {
                            "identifier": f"geometry.nodo.{safe_mod}",
                            "texture_width": 64,
                            "texture_height": 64,
                            "visible_bounds_width": 2.0,
                            "visible_bounds_height": 3.0,
                            "visible_bounds_offset": [0, 1, 0],
                        },
                        "bones": [
                            {"name": "root", "pivot": [0, 0, 0]},
                            {"name": "body", "parent": "root", "pivot": [0, 12, 0], "cubes": [{"origin": [-4, 4, -2], "size": [8, 12, 4], "uv": [0, 0]}]},
                            {"name": "head", "parent": "root", "pivot": [0, 16, 0], "cubes": [{"origin": [-3, 16, -3], "size": [6, 6, 6], "uv": [0, 20]}]},
                            {"name": "left_arm", "parent": "root", "pivot": [5, 14, 0], "cubes": [{"origin": [4, 7, -2], "size": [3, 9, 4], "uv": [28, 0]}]},
                            {"name": "right_arm", "parent": "root", "pivot": [-5, 14, 0], "cubes": [{"origin": [-7, 7, -2], "size": [3, 9, 4], "uv": [28, 14]}]},
                        ],
                    }],
                }
                _write_json(folder / "models" / f"{safe_mod}.geo.json", geo)
                _write_json(folder / "entity" / f"{safe_mod}.entity.json", {"format_version": "1.10.0", "minecraft:client_entity": {"description": {"identifier": f"nodo:{safe_mod}", "materials": {"default": "entity_alphatest"}, "textures": {"default": f"textures/entity/{safe_mod}"}, "geometry": {"default": f"geometry.nodo.{safe_mod}"}, "render_controllers": ["controller.render.default"]}}})
                _write_json(folder / "render_controllers" / f"{safe_mod}.render_controllers.json", {"format_version": "1.8.0", "render_controllers": {"controller.render.default": {"geometry": "Geometry.default", "materials": [{"*": "Material.default"}], "textures": ["Texture.default"]}}})
            if "custom_entity" in features:
                _write_json(folder / "animations" / f"{safe_mod}.animation.json", {"format_version": "1.8.0", "animations": {f"animation.{safe_mod}.idle": {"loop": True, "animation_length": 2.0, "bones": {"head": {"rotation": {"0.0": [0, 0, 0], "1.0": [0, 8, 0], "2.0": [0, 0, 0]}}}}}})
        else:
            (folder / "entities").mkdir(exist_ok=True)
            (folder / "items").mkdir(exist_ok=True)
            (folder / "recipes").mkdir(exist_ok=True)
            (folder / "loot_tables" / "entities").mkdir(parents=True, exist_ok=True)
            (folder / "function").mkdir(exist_ok=True)
            if "custom_entity" in features:
                _write_json(folder / "entities" / f"{safe_mod}.json", {"format_version": "1.20.0", "minecraft:entity": {"description": {"identifier": f"nodo:{safe_mod}", "is_spawnable": True, "is_summonable": True, "is_experimental": False}, "components": {"minecraft:type_family": {"family": ["nodo", "mob"]}, "minecraft:health": {"value": 20, "max": 20}, "minecraft:collision_box": {"width": 0.6, "height": 1.8}, "minecraft:movement": {"value": 0.25}, "minecraft:navigation.walk": {"can_path_over_water": False, "avoid_water": True}, "minecraft:movement.basic": {}, "minecraft:jump.static": {}, "minecraft:physics": {}, "minecraft:pushable": {"is_pushable": True, "is_pushable_by_piston": True}}}})
            if "custom_item" in features:
                _write_json(folder / "items" / f"{safe_mod}.json", {"format_version": "1.20.0", "minecraft:item": {"description": {"identifier": f"nodo:{safe_mod}_token", "menu_category": {"category": "items"}}, "components": {"minecraft:max_stack_size": 64, "minecraft:hand_equipped": False}}})
            if "recipes" in features:
                _write_json(folder / "recipes" / f"{safe_mod}.recipe.json", {"format_version": "1.20.0", "minecraft:recipe_shaped": {"description": {"identifier": f"nodo:{safe_mod}_recipe"}, "tags": ["crafting_table"], "pattern": ["##", "##"], "key": {"#": {"item": "minecraft:oak_planks"}}, "result": {"item": f"nodo:{safe_mod}_token", "count": 1}}})
            if "loot_tables" in features:
                _write_json(folder / "loot_tables" / "entities" / f"{safe_mod}.json", {"pools": [{"rolls": 1, "entries": [{"type": "item", "name": f"nodo:{safe_mod}_token"}]}]})
            if "functions" in features:
                (folder / "function" / "nodo_init.mcfunction").write_text(f"tellraw @a {{\"rawtext\":[{{\"text\":\"{title[:64]} loaded\"}}]}}\n", encoding="utf-8")
        return folder, {"kind": kind, "manifest": manifest, "uuid": pack_uuid, "module_uuid": module_uuid}

    pack_folders: list[Path] = []
    pack_info: list[dict[str, Any]] = []
    if pack_kind == "skin_pack":
        p, info = build_one("skin_pack"); pack_folders.append(p); pack_info.append(info)
    else:
        if pack_kind in {"resource_pack", "addon"}:
            p, info = build_one("resource_pack"); pack_folders.append(p); pack_info.append(info)
        if pack_kind in {"behavior_pack", "addon"}:
            p, info = build_one("behavior_pack"); pack_folders.append(p); pack_info.append(info)
    pack_dirs = {"resource": base / "resource_pack", "behavior": base / "behavior_pack", "skin": base / "skin_pack"}
    available_sides = {"skin"} if pack_kind == "skin_pack" else ({"resource"} if pack_kind == "resource_pack" else ({"behavior"} if pack_kind == "behavior_pack" else {"resource", "behavior"}))
    mapped_assets = _copy_mapped_assets(project, {side: pack_dirs[side] for side in available_sides}, asset_mappings)
    if pack_kind == "skin_pack":
        # The skin pack texture is referenced from skins.json at the pack root.
        skin_files = [item for item in mapped_assets if item["pack_side"] == "skin"]
        if skin_files:
            skin_json = json.loads((pack_folders[0] / "skins.json").read_text(encoding="utf-8"))
            skin_json["skins"][0]["texture"] = PurePosixPath(skin_files[0]["target_path"]).name
            _write_json(pack_folders[0] / "skins.json", skin_json)
    package_paths: list[Path] = []
    if pack_kind in {"resource_pack", "behavior_pack", "skin_pack"}:
        suffix = {"resource_pack": "resources", "behavior_pack": "behavior", "skin_pack": "skin"}[pack_kind]
        output = export_dir / f"{safe_mod}_{suffix}.mcpack"
        _zip_folder(pack_folders[0], output)
        package_paths.append(output)
    else:
        nested_files = []
        for folder, kind in ((pack_folders[0], "resource"), (pack_folders[1], "behavior")):
            nested = export_dir / f"{safe_mod}_{kind}.mcpack"
            _zip_folder(folder, nested)
            nested_files.append(nested)
        output = export_dir / f"{safe_mod}.mcaddon"
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=7) as archive:
            for nested in nested_files:
                archive.write(nested, nested.name)
        package_paths.append(output)
    size = package_paths[0].stat().st_size
    sha = hashlib.sha256(package_paths[0].read_bytes()).hexdigest()
    compat = "best_effort_unverified" if target_profile == "crafting_and_building" else "bedrock_format_generated_requires_engine_validation"
    report = {"schema": "nodo.mod-build-report.v1", "project_id": project_id, "mod_id": safe_mod, "target_profile": target_profile, "pack_kind": pack_kind, "feature_set": features, "asset_mappings": mapped_assets, "compatibility_status": compat, "warnings": warnings, "packs": pack_info, "package": f"mods/{safe_mod}/exports/{output.name}", "size_bytes": size, "sha256": sha, "generated_at": datetime.now(timezone.utc).isoformat(), "runtime_tested": False}
    _write_json(export_dir / f"{safe_mod}.build-report.json", report)
    return report


def stage_mod_assets(root: Path, project_id: Any, mod_id: Any, assets: Any) -> dict[str, Any]:
    """Copy declared, project-local assets into a mod workspace with provenance hashes."""
    project = _project(root, project_id)
    safe_mod = _id(mod_id, "mod_id")
    mod_root = project / "mods" / safe_mod
    if mod_root.is_symlink() or not mod_root.is_dir():
        raise ModStudioError("Mod workspace does not exist; create it before staging assets.")
    if not isinstance(assets, list) or not assets or len(assets) > 200:
        raise ModStudioError("assets must contain 1-200 items.")
    categories = {"2d", "3d", "audio", "textures", "data", "docs"}
    extensions = {
        "2d": {".png", ".webp", ".svg", ".json", ".aseprite", ".gif"},
        "3d": {".glb", ".gltf", ".obj", ".mtl", ".fbx", ".blend", ".stl"},
        "audio": {".wav", ".ogg", ".mp3", ".flac"},
        "textures": {".png", ".webp", ".tga", ".jpg", ".jpeg", ".exr"},
        "data": {".json", ".gd", ".cs", ".cpp", ".h", ".tscn", ".tres", ".txt", ".md", ".mcfunction"},
        "docs": {".md", ".txt", ".pdf", ".json"},
    }
    manifest_path = mod_root / "assets" / "asset-manifest.json"
    if manifest_path.is_symlink():
        raise ModStudioError("Asset manifest cannot be a symbolic link.")
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        records = list(manifest.get("assets", []))
    else:
        records = []
    known_ids = {row.get("asset_id") for row in records if isinstance(row, dict)}
    total = sum(int(row.get("size_bytes", 0)) for row in records if isinstance(row, dict))
    staged = []
    for item in assets:
        if not isinstance(item, dict) or set(item) - {"source_path", "asset_id", "category", "source", "license"}:
            raise ModStudioError("Each asset must contain source_path, asset_id, category and optional source/license.")
        asset_id = _id(item.get("asset_id"), "asset_id")
        category = item.get("category")
        if category not in categories:
            raise ModStudioError(f"category must be one of: {', '.join(sorted(categories))}.")
        source = _safe_relative(project, item.get("source_path"))
        suffix = source.suffix.lower()
        if suffix not in extensions[category]:
            raise ModStudioError(f"Extension {suffix or '(none)'} is not allowed for category {category}.")
        size = source.stat().st_size
        total += size
        if size > 32 * 1024 * 1024 or total > 128 * 1024 * 1024:
            raise ModStudioError("Staged assets exceed 32 MiB per file or 128 MiB workspace manifest total.")
        if asset_id in known_ids:
            raise ModStudioError(f"asset_id already exists: {asset_id}")
        source_label = item.get("source", "user-provided")
        license_label = item.get("license", "not-declared")
        if not isinstance(source_label, str) or len(source_label) > 300 or not isinstance(license_label, str) or len(license_label) > 120:
            raise ModStudioError("source/license labels are limited to 300/120 characters.")
        destination = mod_root / "assets" / category / f"{asset_id}{suffix}"
        if destination.exists() or destination.is_symlink():
            raise ModStudioError(f"Asset destination already exists: {destination.name}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.parent.resolve().relative_to(mod_root.resolve())
        shutil.copyfile(source, destination)
        row = {"asset_id": asset_id, "category": category, "path": destination.relative_to(project).as_posix(), "source_path": item["source_path"], "source": source_label, "license": license_label, "size_bytes": size, "sha256": hashlib.sha256(destination.read_bytes()).hexdigest(), "staged_at": datetime.now(timezone.utc).isoformat()}
        records.append(row); staged.append(row); known_ids.add(asset_id)
    asset_manifest = {"schema": "nodo.mod-assets.v1", "project_id": project_id, "mod_id": safe_mod, "asset_count": len(records), "total_bytes": total, "assets": records}
    _write_json(manifest_path, asset_manifest)
    return {"project_id": project_id, "mod_id": safe_mod, "asset_count": len(staged), "assets": staged, "manifest": manifest_path.relative_to(project).as_posix(), "total_bytes": total, "provenance_note": "Source and license labels are declarations supplied by the caller; NODO does not independently verify ownership or license rights."}


def _zip_folder(folder: Path, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=7) as archive:
        for file in sorted(folder.rglob("*")):
            if file.is_symlink() or not file.is_file():
                continue
            archive.write(file, file.relative_to(folder).as_posix())


def build_generic_mod_package(root: Path, project_id: Any, mod_id: Any, file_paths: Any = None, package_format: Any = "zip") -> dict[str, Any]:
    project = _project(root, project_id)
    safe_mod = _id(mod_id, "mod_id")
    if package_format not in {"zip", "pak_manifest"}:
        raise ModStudioError("package_format must be zip or pak_manifest.")
    mod_root = project / "mods" / safe_mod
    if mod_root.is_symlink():
        raise ModStudioError("Mod workspace cannot be a symbolic link.")
    if not mod_root.is_dir():
        if file_paths is None or file_paths == []:
            raise ModStudioError("Complete workspace packaging requires an existing mod workspace.")
        create_mod_workspace(root, project_id, safe_mod, safe_mod.replace("_", " ").title(), "generic", "complete")
    files: list[tuple[Path, str]] = []
    total = 0
    if file_paths is None or file_paths == []:
        for item in sorted(mod_root.rglob("*")):
            rel_to_mod = item.relative_to(mod_root)
            if item.is_symlink() or not item.is_file() or "exports" in rel_to_mod.parts:
                continue
            rel_name = rel_to_mod.as_posix()
            size = item.stat().st_size
            if size > _MAX_PACKAGE_BYTES or total + size > _MAX_PACKAGE_BYTES:
                raise ModStudioError("Complete mod workspace exceeds 128 MiB package limit.")
            total += size
            files.append((item, rel_name))
    else:
        if not isinstance(file_paths, list) or not file_paths or len(file_paths) > _MAX_PACKAGE_FILES:
            raise ModStudioError("file_paths must contain 1-2000 project-relative paths or be omitted to package the full workspace.")
        for raw in file_paths:
            path = _safe_relative(project, raw)
            size = path.stat().st_size
            if size > _MAX_PACKAGE_BYTES or total + size > _MAX_PACKAGE_BYTES:
                raise ModStudioError("Mod package exceeds 128 MiB total input limit.")
            total += size
            files.append((path, PurePosixPath(raw).as_posix()))
    if not files or len(files) > _MAX_PACKAGE_FILES:
        raise ModStudioError("Mod workspace is empty or exceeds 2000 package files.")
    mod_manifest_path = mod_root / "mod.nodo.json"
    title = safe_mod
    if mod_manifest_path.is_file() and not mod_manifest_path.is_symlink():
        try:
            title = json.loads(mod_manifest_path.read_text(encoding="utf-8")).get("title", safe_mod)
        except Exception:
            pass
    stamp = datetime.now(timezone.utc).isoformat()
    manifest = {"schema": "nodo.mod-package.v1", "mod_id": safe_mod, "title": title, "packaged_scope": "complete_workspace" if file_paths is None or file_paths == [] else "selected_files", "files": [{"path": name, "size_bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()} for path, name in files], "total_bytes": total, "generated_at": stamp, "runtime_tested": False}
    export_dir = mod_root / "exports"
    if export_dir.is_symlink():
        raise ModStudioError("Mod exports directory cannot be a symbolic link.")
    export_dir.mkdir(parents=True, exist_ok=True)
    output = export_dir / f"{safe_mod}.zip"
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=7) as archive:
        archive.writestr("nodo-mod-manifest.json", _json_bytes(manifest))
        for path, name in files:
            archive.write(path, name)
    return {"mod_id": safe_mod, "package": output.relative_to(project).as_posix(), "file_count": len(files), "size_bytes": output.stat().st_size, "sha256": hashlib.sha256(output.read_bytes()).hexdigest(), "manifest": manifest}


def audit_mod_package(root: Path, project_id: Any, archive_path: Any, target_profile: Any = "generic") -> dict[str, Any]:
    project = _project(root, project_id)
    path = _safe_relative(project, archive_path)
    if path.stat().st_size > _MAX_PACKAGE_BYTES:
        raise ModStudioError("Archive exceeds 128 MiB audit limit.")
    if target_profile not in {"generic", "godot4", "unity_urp", "unreal5", "minecraft_bedrock", "crafting_and_building"}:
        raise ModStudioError("Unsupported target_profile.")
    findings: list[dict[str, Any]] = []
    entries = 0
    total_uncompressed = 0
    json_files: list[str] = []
    names: set[str] = set()
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > _MAX_PACKAGE_FILES:
                raise ModStudioError("Archive has too many entries.")
            for info in infos:
                entries += 1
                name = info.filename
                rel = PurePosixPath(name)
                if rel.is_absolute() or ".." in rel.parts or "\\" in name or name.startswith("/"):
                    findings.append({"severity": "critical", "code": "path_traversal", "path": name})
                    continue
                if name in names:
                    findings.append({"severity": "high", "code": "duplicate_entry", "path": name})
                names.add(name)
                total_uncompressed += info.file_size
                if info.file_size > _MAX_PACKAGE_BYTES or total_uncompressed > _MAX_PACKAGE_BYTES:
                    findings.append({"severity": "critical", "code": "zip_bomb_limit", "path": name})
                    break
                if name.lower().endswith(".json"):
                    json_files.append(name)
                    try:
                        data = archive.read(info)
                        if len(data) > 2 * 1024 * 1024:
                            raise ValueError("JSON too large")
                        json.loads(data.decode("utf-8"))
                    except Exception:
                        findings.append({"severity": "high", "code": "invalid_json", "path": name})
            if path.suffix.lower() in {".mcpack", ".mcaddon"}:
                if path.suffix.lower() == ".mcpack" and "manifest.json" not in names:
                    findings.append({"severity": "high", "code": "missing_bedrock_manifest", "path": "manifest.json"})
                if path.suffix.lower() == ".mcpack" and "manifest.json" in names:
                    try:
                        manifest_data = json.loads(archive.read("manifest.json").decode("utf-8"))
                        module_types = {module.get("type") for module in manifest_data.get("modules", []) if isinstance(module, dict)}
                        if "skin_pack" in module_types:
                            if "skins.json" not in names:
                                findings.append({"severity": "high", "code": "missing_skins_json", "path": "skins.json"})
                            else:
                                skins_data = json.loads(archive.read("skins.json").decode("utf-8"))
                                for skin in skins_data.get("skins", []):
                                    texture_name = skin.get("texture") if isinstance(skin, dict) else None
                                    if not isinstance(texture_name, str) or texture_name not in names:
                                        findings.append({"severity": "high", "code": "missing_skin_texture", "path": str(texture_name)})
                                    elif texture_name in names:
                                        raw_png = archive.read(texture_name)
                                        if len(raw_png) < 24 or raw_png[:8] != b"\x89PNG\r\n\x1a\n" or (int.from_bytes(raw_png[16:20], "big"), int.from_bytes(raw_png[20:24], "big")) not in {(64, 64), (64, 32)}:
                                            findings.append({"severity": "high", "code": "invalid_skin_texture_dimensions", "path": texture_name})
                    except Exception:
                        findings.append({"severity": "high", "code": "invalid_skin_pack_metadata"})
                if path.suffix.lower() == ".mcaddon" and not any(n.lower().endswith(".mcpack") for n in names):
                    findings.append({"severity": "high", "code": "missing_nested_mcpack", "path": path.name})
                if any(name.startswith("functions/") for name in names):
                    findings.append({"severity": "medium", "code": "bedrock_functions_folder_should_be_function", "path": "functions/"})
    except zipfile.BadZipFile as exc:
        raise ModStudioError("File is not a valid ZIP/MC pack archive.") from exc
    if target_profile == "crafting_and_building":
        findings.append({"severity": "info", "code": "third_party_compatibility_unverified", "message": "Crafting & Building is third-party; archive checks cannot prove runtime compatibility. Test resource packs first and behavior packs separately."})
    return {"schema": "nodo.mod-compatibility-report.v1", "project_id": project_id, "archive": archive_path, "target_profile": target_profile, "entry_count": entries, "json_count": len(json_files), "uncompressed_bytes": total_uncompressed, "findings": findings, "status": "blocked" if any(f["severity"] == "critical" for f in findings) else ("passed_with_warnings" if findings else "passed"), "runtime_tested": False}


def generate_storyboard(root: Path, project_id: Any, story_id: Any, title: Any, synopsis: Any, visual_mode: Any = "3d", visual_style: Any = "cinematic_realism", genre: Any = "adventure", duration_seconds: Any = 90, shot_count: Any = 8) -> dict[str, Any]:
    project = _project(root, project_id)
    safe_story = _id(story_id, "story_id")
    title = _text(title, "title", 120)
    synopsis = _text(synopsis, "synopsis", 4000, 20)
    if visual_mode not in {"2d", "3d", "hybrid"} or visual_style not in {"cinematic_realism", "stylized_realism", "anime", "hand_painted", "pixel_art", "documentary", "dark_fantasy"}:
        raise ModStudioError("Unsupported visual_mode or visual_style.")
    if genre not in {"adventure", "action", "horror", "fantasy", "sci_fi", "drama", "mystery", "documentary"}:
        raise ModStudioError("Unsupported genre.")
    if isinstance(duration_seconds, bool) or not isinstance(duration_seconds, (int, float)) or not 15 <= duration_seconds <= 1800:
        raise ModStudioError("duration_seconds must be between 15 and 1800.")
    if isinstance(shot_count, bool) or not isinstance(shot_count, int) or not 3 <= shot_count <= _MAX_STORY_SHOTS:
        raise ModStudioError(f"shot_count must be an integer between 3 and {_MAX_STORY_SHOTS}.")
    base = project / "stories" / safe_story
    if base.exists():
        raise ModStudioError("Story already exists; choose another story_id.")
    for folder in ("storyboard", "scenes", "animation", "audio", "exports"):
        (base / folder).mkdir(parents=True, exist_ok=True)
    # Five-beat dramatic arc; each shot gets deterministic pacing and camera intent.
    beats = [
        ("setup", "Establish the world, protagonist and visual promise."),
        ("inciting", "Introduce a disruption, discovery or urgent objective."),
        ("rising_action", "Escalate the obstacle and reveal a new detail."),
        ("turning_point", "Force a meaningful choice or reversal."),
        ("resolution", "Resolve the immediate arc and leave a memorable final image."),
    ]
    cameras = ["wide_establishing", "medium_tracking", "close_up", "over_shoulder", "low_angle", "crane_reveal", "insert_detail", "wide_resolution"]
    movements = ["slow_dolly_in", "lateral_track", "subtle_handheld", "orbit_15_degrees", "locked_off", "crane_up", "rack_focus", "slow_pull_back"]
    lighting = ["soft_key_and_fill", "warm_backlight", "high_contrast_rim", "volumetric_mist", "motivated_practical_lights"]
    shots = []
    for index in range(shot_count):
        beat_name, beat_desc = beats[min(4, int(index * 5 / shot_count))]
        shot_duration = round(duration_seconds / shot_count, 3)
        shots.append({"shot_id": f"shot_{index+1:02d}", "scene_id": f"scene_{index+1:02d}", "beat": beat_name, "story_action": beat_desc, "duration_seconds": shot_duration, "camera": cameras[index % len(cameras)], "camera_movement": movements[index % len(movements)], "lens_mm": [24, 35, 50, 85][index % 4] if visual_mode == "3d" else None, "composition": ["rule_of_thirds", "leading_lines", "silhouette_readability", "foreground_framing"][index % 4], "lighting": lighting[index % len(lighting)], "transition": "cut" if index < shot_count - 1 else "fade_out", "dialogue": "[Write concise dialogue or leave silent]", "sfx_cue": "[Add motivated sound cue]", "asset_requirements": ["environment", "hero_character", "key_prop"]})
    palette_by_genre = {"adventure": ["moss green", "warm amber", "deep teal"], "action": ["steel blue", "warning orange", "charcoal"], "horror": ["cold blue", "desaturated violet", "muted crimson"], "fantasy": ["forest emerald", "antique gold", "moonlit indigo"], "sci_fi": ["cyan", "graphite", "electric violet"], "drama": ["natural earth", "soft slate", "warm ivory"], "mystery": ["midnight blue", "smoke grey", "selective amber"], "documentary": ["naturalistic neutral", "true-to-life green", "soft daylight"]}
    palette = palette_by_genre[genre]
    for shot in shots:
        shot["visual_prompt"] = (
            f"Create a {visual_style} {visual_mode} cinematic shot for '{title}'. Story context: {synopsis}. "
            f"Shot beat: {shot['beat']}; action: {shot['story_action']}. Camera: {shot['camera']} with {shot['camera_movement']}; "
            f"composition: {shot['composition']}; lighting: {shot['lighting']}; palette: {', '.join(palette)}. "
            "Preserve the same character identity, silhouette, costume, scale, materials and environment continuity across shots. "
            "Use clear visual hierarchy, readable silhouettes, grounded contact shadows, deliberate depth layers and coherent perspective. "
            "Do not add unrequested text, logos, watermarks or extra characters."
        )
        shot["negative_prompt"] = "inconsistent character design, duplicate limbs, fused geometry, floating props, broken perspective, unreadable silhouette, random text, watermark, logo, accidental clipping, unintended intersections, low-resolution textures"
        shot["continuity_anchor"] = {"hero": "same character proportions, outfit, palette and key silhouette", "environment": "preserve geography, time-of-day and landmark placement", "props": "retain handedness, scale and damage state"}
        shot["dramatic_intent"] = {
            "setup": {"objective": "Establish who the protagonist is and what they want.", "emotional_goal": "Curiosity and attachment", "visual_priority": "Readable silhouette and a memorable world landmark"},
            "inciting": {"objective": "Show the event that makes the old plan impossible.", "emotional_goal": "Surprise and urgency", "visual_priority": "A clear cause-and-effect action in one dominant frame"},
            "rising_action": {"objective": "Escalate obstacles and reveal a cost or new rule.", "emotional_goal": "Tension and investment", "visual_priority": "Layered depth, stronger contrast and changing screen direction only with motivation"},
            "turning_point": {"objective": "Force a choice that changes the protagonist's approach.", "emotional_goal": "High-stakes uncertainty", "visual_priority": "Distinct composition, motivated camera move and readable action"},
            "resolution": {"objective": "Pay off the central image and show a changed state.", "emotional_goal": "Relief, wonder or bittersweet closure", "visual_priority": "Stable geography and a final visual motif"},
        }[beat_name]
        shot["production_checklist"] = ["silhouette readable at thumbnail size", "screen direction and geography match prior shot", "character model/costume/prop state match continuity anchors", "camera move has a motivated start and stop", "lighting supports focal hierarchy", "dialogue and sound cue have a clear story purpose"]
    story_bible = {
        "schema": "nodo.story-bible.v1", "story_id": safe_story, "title": title, "logline": synopsis,
        "genre": genre, "visual_mode": visual_mode, "visual_style": visual_style, "palette": palette,
        "themes_to_define": ["central theme", "character contradiction", "moral choice", "emotional payoff"],
        "world_bible": {"setting": "Expand from the synopsis; define geography, culture, technology/magic rules and visual landmarks.", "time_period": "to be authored", "world_rules": ["Keep cause and effect consistent", "Track geography between scenes", "Record visual motifs and recurring props"]},
        "characters": [{"character_id": "protagonist", "role": "lead", "motivation": "to be authored from synopsis", "flaw": "to be authored", "silhouette_anchor": "stable shape language", "costume_anchor": "stable materials and palette"}, {"character_id": "counterforce", "role": "antagonistic force / obstacle", "motivation": "to be authored", "visual_anchor": "distinct silhouette and palette"}],
        "continuity_rules": ["Keep model, costume, scale and materials stable across shots", "Track prop ownership and state", "Maintain screen direction and scene geography", "Do not change time-of-day without a motivated transition"],
        "story_structure": {"act_1": "Introduce protagonist, desire, setting and inciting disruption.", "act_2": "Escalate conflict, reveal constraints, force a midpoint re-evaluation and increase cost.", "act_3": "Make the decisive choice, resolve the immediate conflict and deliver an emotional image."},
        "character_arc_template": {"initial_belief": "to be authored", "pressure_test": "to be authored", "choice": "to be authored", "changed_belief": "to be authored"},
        "scene_quality_gates": ["Every shot has a single primary dramatic purpose", "Every scene changes information, emotion or stakes", "No shot repeats the previous shot without a deliberate rhythm reason", "Every visual prompt preserves character and prop continuity", "Every animation beat has staging, contact and timing notes"],
        "authoring_status": "professional pre-production structure; character biographies, detailed lore, final dialogue, final art direction and finished renders require creative completion by the connected AI/writer/artist"
    }
    _write_json(base / "storyboard" / "story_bible.json", story_bible)
    _write_json(base / "storyboard" / "visual_prompts.json", {"schema": "nodo.story-visual-prompts.v1", "story_id": safe_story, "shots": [{"shot_id": shot["shot_id"], "prompt": shot["visual_prompt"], "negative_prompt": shot["negative_prompt"], "continuity_anchor": shot["continuity_anchor"]} for shot in shots]})
    story = {"schema": "nodo.storyboard.v1", "story_id": safe_story, "title": title, "synopsis": synopsis, "genre": genre, "visual_mode": visual_mode, "visual_style": visual_style, "duration_seconds": duration_seconds, "shot_count": shot_count, "palette": palette, "dramatic_arc": [ {"beat": name, "direction": desc} for name, desc in beats], "shots": shots, "story_bible": f"stories/{safe_story}/storyboard/story_bible.json", "visual_prompts": f"stories/{safe_story}/storyboard/visual_prompts.json", "production_notes": ["Story beats, character bible and camera plans are editable development starting points; writers/directors should complete motivations, lore and continuity.", "Prompts are shot-specific art direction handoffs; they do not render final frames, voice acting or motion-captured animation."], "generated_at": datetime.now(timezone.utc).isoformat()}
    storyboard_path = base / "storyboard" / "storyboard.json"
    _write_json(storyboard_path, story)
    # Contact sheet as SVG: camera/framing boards, not generated cinematic art.
    cols = 2
    rows = (shot_count + cols - 1) // cols
    card_w, card_h = 560, 300
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{cols*card_w}" height="{rows*card_h}" viewBox="0 0 {cols*card_w} {rows*card_h}">', '<rect width="100%" height="100%" fill="#101827"/>']
    for idx, shot in enumerate(shots):
        x, y = (idx % cols) * card_w, (idx // cols) * card_h
        svg.append(f'<g transform="translate({x},{y})"><rect x="10" y="10" width="540" height="280" rx="12" fill="#1c2b40" stroke="#54708c"/>')
        svg.append('<rect x="28" y="30" width="504" height="190" rx="7" fill="#233d55"/>')
        # composition guide and scene silhouette placeholders
        svg.append('<path d="M28 160 Q130 90 220 155 T400 140 T532 155 L532 220 L28 220Z" fill="#345d63"/>')
        svg.append('<path d="M250 185 L250 105 L285 70 L320 105 L320 185Z" fill="#b58e5b" opacity=".85"/>')
        svg.append('<circle cx="285" cy="90" r="16" fill="#e6c98b"/>')
        svg.append(f'<text x="30" y="248" fill="#f3f5f8" font-size="16">{shot["shot_id"]} · {shot["beat"]} · {shot["camera"]}</text>')
        svg.append(f'<text x="30" y="272" fill="#b6c6d6" font-size="13">{shot["camera_movement"]} · {shot["duration_seconds"]}s · {visual_mode.upper()}</text></g>')
    svg.append('</svg>')
    (base / "storyboard" / "contact_sheet.svg").write_text("\n".join(svg), encoding="utf-8")
    script = [f"# {title}", "", f"Género: {genre} · Estilo: {visual_style} · Modo: {visual_mode}", "", synopsis, "", "## Guion técnico por plano"]
    for shot in shots:
        script += [f"### {shot['shot_id']} — {shot['beat']}", f"Duración: {shot['duration_seconds']} s · Cámara: {shot['camera']} · Movimiento: {shot['camera_movement']}", f"Luz: {shot['lighting']} · Transición: {shot['transition']}", f"Acción: {shot['story_action']}", f"Diálogo: {shot['dialogue']}", ""]
    (base / "storyboard" / "script.md").write_text("\n".join(script), encoding="utf-8")
    # Create NODO Studio-compatible scene manifests per shot.
    for shot_index, shot in enumerate(shots):
        dimension = "2d" if visual_mode == "2d" or (visual_mode == "hybrid" and shot_index % 2 == 0) else "3d"
        nodes = [{"id": "root", "name": shot["scene_id"], "type": "group" if dimension == "2d" else "node3d", "parent_id": None, "position": [0, 0, 0], "rotation": [0, 0, 0], "scale": [1, 1, 1], "visible": True, "tags": ["root"], "metadata": {}}]
        for node_id, name, ntype, pos, tags in [
            ("camera", "Cinematic Camera", "node2d" if dimension == "2d" else "camera3d", [0, 2, 8], ["camera", "cinematic"]),
            ("key_light", "Key Light", "marker" if dimension == "2d" else "light3d", [2, 4, 2], ["lighting", "key"]),
            ("hero", "Hero Placeholder", "sprite2d" if dimension == "2d" else "mesh3d", [0, 0, 0], ["character", "placeholder"]),
            ("set", "Environment Placeholder", "group" if dimension == "2d" else "node3d", [0, -1, -2], ["environment", "placeholder"]),
        ]:
            nodes.append({"id": node_id, "name": name, "type": ntype, "parent_id": "root", "position": pos, "rotation": [0, 0, 0], "scale": [1, 1, 1], "visible": True, "tags": tags, "metadata": {"story_id": safe_story, "shot_id": shot["shot_id"]}})
        scene = {"schema": "nodo.studio.scene.v1", "scene_id": shot["scene_id"], "title": f"{title} — {shot['shot_id']}", "dimension": dimension, "engine": "generic", "version": 1, "nodes": nodes, "created_at": story["generated_at"], "updated_at": story["generated_at"], "metadata": {"coordinate_system": "Y-up", "rotation_unit": "degrees", "units": "meters" if dimension == "3d" else "pixels", "story_id": safe_story, "shot": shot}}
        _write_json(base / "scenes" / f"{shot['scene_id']}.nodo-scene.json", scene)
    result = {"project_id": project_id, "story_id": safe_story, "storyboard": f"stories/{safe_story}/storyboard/storyboard.json", "contact_sheet": f"stories/{safe_story}/storyboard/contact_sheet.svg", "script": f"stories/{safe_story}/storyboard/script.md", "scene_count": shot_count, "shot_count": shot_count, "duration_seconds": duration_seconds, "scene_manifests": [f"stories/{safe_story}/scenes/{s['scene_id']}.nodo-scene.json" for s in shots], "generated": True, "rendered_frames": False}
    return result


def generate_story_animation_plan(root: Path, project_id: Any, story_id: Any, fps: Any = 24, engine: Any = "generic", animation_style: Any = "cinematic") -> dict[str, Any]:
    project = _project(root, project_id)
    safe_story = _id(story_id, "story_id")
    if isinstance(fps, bool) or not isinstance(fps, int) or fps not in {12, 15, 24, 25, 30, 48, 60}:
        raise ModStudioError("fps must be one of 12, 15, 24, 25, 30, 48 or 60.")
    if engine not in {"generic", "godot4", "unity_urp", "unreal5", "blender"}:
        raise ModStudioError("Unsupported animation engine.")
    if animation_style not in {"cinematic", "stylized", "documentary", "anime"}:
        raise ModStudioError("Unsupported animation_style.")
    base = project / "stories" / safe_story
    story_path = _safe_relative(project, f"stories/{safe_story}/storyboard/storyboard.json")
    story = json.loads(story_path.read_text(encoding="utf-8"))
    tracks = []
    cursor = 0
    beat_motion = {
        "setup": ([0.0, 0.0, 0.0], [0.1, 0.0, 0.0], 0.0),
        "inciting": ([0.0, 0.0, 0.0], [0.35, 0.05, -0.15], 8.0),
        "rising_action": ([0.0, 0.0, 0.0], [1.1, 0.0, -0.6], 15.0),
        "turning_point": ([0.8, 0.0, -0.4], [0.2, 0.0, 0.0], -25.0),
        "resolution": ([0.2, 0.0, 0.0], [0.0, 0.0, 0.0], 0.0),
    }
    for shot in story["shots"]:
        start = cursor
        end = start + max(1, round(shot["duration_seconds"] * fps))
        middle = start + (end - start) // 2
        camera_track = {"target": "camera", "property": "position", "keys": [{"frame": start, "value": [0, 2, 8]}, {"frame": middle, "value": [0.4, 2.2, 6.5]}, {"frame": end, "value": [0.8, 2, 5.5]}], "interpolation": "bezier"}
        camera_look_track = {"target": "camera", "property": "rotation_degrees", "keys": [{"frame": start, "value": [0, 0, 0]}, {"frame": middle, "value": [0, 3, 0]}, {"frame": end, "value": [0, 0, 0]}], "interpolation": "bezier"}
        focal = shot.get("lens_mm") or 50
        lens_track = {"target": "camera", "property": "focal_length_mm", "keys": [{"frame": start, "value": focal}, {"frame": end, "value": max(18, min(100, focal + (5 if shot["beat"] in {"inciting", "turning_point"} else 0)))}], "interpolation": "linear"}
        start_pos, end_pos, hero_yaw = beat_motion.get(shot.get("beat"), ([0, 0, 0], [0.5, 0, 0], 0.0))
        hero_track = {"target": "hero", "property": "position", "keys": [{"frame": start, "value": start_pos}, {"frame": middle, "value": [round((start_pos[i] + end_pos[i]) / 2, 4) for i in range(3)]}, {"frame": end, "value": end_pos}], "interpolation": "cubic" if animation_style in {"cinematic", "stylized"} else "linear"}
        hero_turn = {"target": "hero", "property": "rotation_degrees", "keys": [{"frame": start, "value": [0, 0, 0]}, {"frame": middle, "value": [0, hero_yaw, 0]}, {"frame": end, "value": [0, 0, 0]}], "interpolation": "bezier"}
        light_track = {"target": "key_light", "property": "energy_multiplier", "keys": [{"frame": start, "value": 0.9}, {"frame": middle, "value": 1.08 if shot["beat"] in {"inciting", "turning_point"} else 1.0}, {"frame": end, "value": 0.95}], "interpolation": "bezier"}
        tracks.extend([{"shot_id": shot["shot_id"], "track": row} for row in (camera_track, camera_look_track, lens_track, hero_track, hero_turn, light_track)])
        cursor = end
    timeline = {"schema": "nodo.story-animation.v2", "story_id": safe_story, "engine": engine, "fps": fps, "total_frames": cursor, "duration_seconds": round(cursor/fps, 3), "animation_style": animation_style, "tracks": tracks, "tracks_per_shot": 6, "constraints": ["Keyframes are editable blocking and camera-light instructions, not baked motion-capture or final character animation.", "The hero tracks move the root placeholder; bind to a real rig and refine arcs, foot contact and body mechanics in the target engine.", "focal_length_mm and energy_multiplier are semantic channels and require mapping to the chosen engine's camera/light properties.", "Validate axis conventions, interpolation and rig binding in the target engine."], "generated_at": datetime.now(timezone.utc).isoformat()}
    target = base / "animation" / f"{safe_story}.timeline.json"
    _write_json(target, timeline)
    return {"project_id": project_id, "story_id": safe_story, "timeline": f"stories/{safe_story}/animation/{safe_story}.timeline.json", "fps": fps, "total_frames": cursor, "track_count": len(tracks), "tracks_per_shot": 6, "engine": engine, "generated": True}


def generate_story_visual_prompt(root: Path, project_id: Any, story_id: Any, shot_id: Any, output_aspect: Any = "16:9", engine: Any = "generic") -> dict[str, Any]:
    project = _project(root, project_id)
    safe_story = _id(story_id, "story_id")
    safe_shot = _id(shot_id, "shot_id")
    if output_aspect not in {"16:9", "2.39:1", "4:3", "1:1", "9:16"}:
        raise ModStudioError("Unsupported output_aspect.")
    if engine not in {"generic", "godot4", "unity_urp", "unreal5", "blender"}:
        raise ModStudioError("Unsupported engine.")
    story_path = _safe_relative(project, f"stories/{safe_story}/storyboard/storyboard.json")
    story = json.loads(story_path.read_text(encoding="utf-8"))
    shot = next((row for row in story.get("shots", []) if row.get("shot_id") == safe_shot), None)
    if shot is None:
        raise ModStudioError("shot_id was not found in the storyboard.")
    record = {"schema": "nodo.story-shot-prompt.v1", "story_id": safe_story, "shot_id": safe_shot, "engine": engine, "output_aspect": output_aspect, "style": story.get("visual_style"), "prompt": shot.get("visual_prompt", ""), "negative_prompt": shot.get("negative_prompt", ""), "continuity_anchor": shot.get("continuity_anchor", {}), "camera": {"type": shot.get("camera"), "movement": shot.get("camera_movement"), "lens_mm": shot.get("lens_mm"), "composition": shot.get("composition")}, "lighting": shot.get("lighting"), "transition": shot.get("transition"), "asset_refs": [node.get("asset_ref") for node in json.loads(_safe_relative(project, f"stories/{safe_story}/scenes/{shot['scene_id']}.nodo-scene.json").read_text(encoding="utf-8")).get("nodes", []) if node.get("asset_ref")], "constraints": ["Respect story bible and previous-shot continuity", "Use original assets or explicitly licensed assets", "Deliver layered/editable output when supported", "Return actual evidence of rendering or engine import; do not claim success from prompt generation alone"]}
    target = project / "stories" / safe_story / "storyboard" / "prompts" / f"{safe_shot}.json"
    _write_json(target, record)
    return {"project_id": project_id, "story_id": safe_story, "shot_id": safe_shot, "prompt_file": target.relative_to(project).as_posix(), "prompt": record["prompt"], "negative_prompt": record["negative_prompt"], "output_aspect": output_aspect, "engine": engine, "generated": True}


def export_story_package(root: Path, project_id: Any, story_id: Any, include_asset_paths: Any = None) -> dict[str, Any]:
    project = _project(root, project_id)
    safe_story = _id(story_id, "story_id")
    story_root = project / "stories" / safe_story
    if story_root.is_symlink() or not story_root.is_dir():
        raise ModStudioError("Story does not exist.")
    selected: list[tuple[Path, str]] = []
    total = 0
    for file in sorted(story_root.rglob("*")):
        if file.is_symlink() or not file.is_file() or "exports" in file.relative_to(story_root).parts:
            continue
        selected.append((file, f"story/{file.relative_to(story_root).as_posix()}"))
        total += file.stat().st_size
    if include_asset_paths is not None:
        if not isinstance(include_asset_paths, list) or len(include_asset_paths) > 200:
            raise ModStudioError("include_asset_paths must contain at most 200 paths.")
        for raw in include_asset_paths:
            source = _safe_relative(project, raw)
            total += source.stat().st_size
            selected.append((source, f"assets/{PurePosixPath(raw).as_posix()}"))
    if len(selected) > _MAX_PACKAGE_FILES or total > _MAX_PACKAGE_BYTES:
        raise ModStudioError("Story package exceeds file-count or 128 MiB size limit.")
    names = [name.casefold() for _, name in selected]
    if len(names) != len(set(names)):
        raise ModStudioError("Story package contains duplicate archive paths.")
    entries = [{"path": name, "size_bytes": file.stat().st_size, "sha256": hashlib.sha256(file.read_bytes()).hexdigest()} for file, name in selected]
    manifest = {"schema": "nodo.story-package.v1", "project_id": project_id, "story_id": safe_story, "entries": entries, "total_bytes": total, "runtime_tested": False, "exported_at": datetime.now(timezone.utc).isoformat()}
    export_dir = story_root / "exports"
    export_dir.mkdir(parents=True, exist_ok=True)
    output = export_dir / f"{safe_story}.story.zip"
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=7) as archive:
        archive.writestr("nodo-story-package.json", _json_bytes(manifest))
        for file, name in selected:
            archive.write(file, name)
    return {"project_id": project_id, "story_id": safe_story, "package": output.relative_to(project).as_posix(), "file_count": len(selected), "size_bytes": output.stat().st_size, "sha256": hashlib.sha256(output.read_bytes()).hexdigest(), "manifest": manifest}


