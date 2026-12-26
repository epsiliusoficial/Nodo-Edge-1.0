"""NODO Ahorro: deterministic prompt planning and MCP result compaction.

Ahorro does not call a language model or claim exact provider-token counts. It
reduces repeated tool-output context, keeps full results in a bounded in-memory
cache, and exposes an expansion tool so compaction never silently destroys data.
"""
from __future__ import annotations

import copy
import json
import math
import os
import re
import threading
import time
from collections import OrderedDict, Counter
from pathlib import Path
from secrets import token_urlsafe
from typing import Any

from .config import secure_private_directory, secure_private_file


class AhorroError(ValueError):
    pass


class AhorroService:
    MODES = {"economy", "balanced", "quality"}
    DEFAULTS = {
        "schema": "nodo.ahorro.settings.v1",
        "enabled": True,
        "mode": "balanced",
        "auto_compact_results": True,
        "compact_threshold_chars": 14000,
        "preview_items": 6,
        "cache_ttl_seconds": 1800,
        "provider_profile": "auto",
        "context_budget_tokens": 24000,
        "reserved_output_tokens": 4000,
        "evidence_memory_enabled": True,
        "evidence_ttl_seconds": 180,
        "prompt_feedback_enabled": True,
        "response_cache_enabled": True,
        "response_cache_ttl_seconds": 180,
    }

    PROVIDERS = {"auto", "claude", "kimi", "zai", "openai", "generic"}
    # Conservative *working* budgets, not advertised provider context-window limits.
    PROVIDER_WORKING_BUDGETS = {"claude": 48000, "kimi": 32000, "zai": 32000, "openai": 32000, "generic": 24000}
    EVIDENCE_TOOLS = {
        "dev_project_list", "dev_project_files", "dev_file_read", 
        
        
        "dev_environment_probe",
        "studio_scene_read", "studio_engine_scan", "studio_project_snapshot",
        "get_runtime_diagnostics", "nodo_tool_registry_health", "search_knowledge_graph",
        "list_devices", "read_temperature", "read_device_status", "get_history",
        "detect_anomaly", "get_device_health", "read_mqtt_device", "read_modbus_device",
    }

    MAX_SINGLE_RESULT_BYTES = 8 * 1024 * 1024
    MAX_TOTAL_CACHE_BYTES = 32 * 1024 * 1024
    MAX_PREVIEW_BYTES = 128 * 1024

    def __init__(self, settings_path: Path, *, clock=time.time, max_cache_items: int = 96) -> None:
        self.settings_path = Path(settings_path)
        self.clock = clock
        self.max_cache_items = max(8, min(int(max_cache_items), 256))
        self._lock = threading.RLock()
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._evidence_index: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._prompt_feedback: dict[str, dict[str, Any]] = {}
        self._blind_trials: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._blind_trial_results: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._stats = Counter()
        self._tool_stats: Counter[str] = Counter()
        self._last_call_at: str | None = None
        self._cache_bytes = 0
        self._settings = self._load_settings()

    def _load_settings(self) -> dict[str, Any]:
        secure_private_directory(self.settings_path.parent)
        if self.settings_path.is_symlink():
            raise AhorroError("Ahorro settings path cannot be a symbolic link.")
        if not self.settings_path.exists():
            self._persist(self.DEFAULTS)
            return dict(self.DEFAULTS)
        try:
            loaded = json.loads(self.settings_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AhorroError("Ahorro settings file is unreadable or invalid JSON.") from exc
        if not isinstance(loaded, dict):
            raise AhorroError("Ahorro settings must be a JSON object.")
        merged = dict(self.DEFAULTS)
        merged.update({key: value for key, value in loaded.items() if key in self.DEFAULTS})
        self._validate_settings(merged)
        return merged

    def _persist(self, settings: dict[str, Any]) -> None:
        secure_private_directory(self.settings_path.parent)
        if self.settings_path.is_symlink():
            raise AhorroError("Ahorro settings path cannot be a symbolic link.")
        temporary = self.settings_path.with_name(self.settings_path.name + ".tmp")
        if temporary.is_symlink():
            raise AhorroError("Ahorro temporary settings path cannot be a symbolic link.")
        data = json.dumps(settings, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        try:
            with open(temporary, "x" if not temporary.exists() else "w", encoding="utf-8", newline="\n") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            secure_private_file(temporary)
            os.replace(temporary, self.settings_path)
            secure_private_file(self.settings_path)
        except Exception:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    @classmethod
    def _validate_settings(cls, value: dict[str, Any]) -> None:
        if not isinstance(value.get("enabled"), bool):
            raise AhorroError("enabled must be boolean.")
        if value.get("mode") not in cls.MODES:
            raise AhorroError("mode must be economy, balanced or quality.")
        if not isinstance(value.get("auto_compact_results"), bool):
            raise AhorroError("auto_compact_results must be boolean.")
        threshold = value.get("compact_threshold_chars")
        if isinstance(threshold, bool) or not isinstance(threshold, int) or not 4000 <= threshold <= 100000:
            raise AhorroError("compact_threshold_chars must be an integer between 4000 and 100000.")
        preview = value.get("preview_items")
        if isinstance(preview, bool) or not isinstance(preview, int) or not 2 <= preview <= 12:
            raise AhorroError("preview_items must be an integer between 2 and 12.")
        ttl = value.get("cache_ttl_seconds")
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not 60 <= ttl <= 7200:
            raise AhorroError("cache_ttl_seconds must be an integer between 60 and 7200.")
        if value.get("provider_profile") not in cls.PROVIDERS:
            raise AhorroError("provider_profile must be auto, claude, kimi, zai, openai or generic.")
        budget = value.get("context_budget_tokens")
        if isinstance(budget, bool) or not isinstance(budget, int) or not 4096 <= budget <= 1000000:
            raise AhorroError("context_budget_tokens must be between 4096 and 1000000.")
        reserve = value.get("reserved_output_tokens")
        if isinstance(reserve, bool) or not isinstance(reserve, int) or not 512 <= reserve <= 200000 or reserve >= budget:
            raise AhorroError("reserved_output_tokens must be between 512 and less than the context budget.")
        if not isinstance(value.get("evidence_memory_enabled"), bool):
            raise AhorroError("evidence_memory_enabled must be boolean.")
        evidence_ttl = value.get("evidence_ttl_seconds")
        if isinstance(evidence_ttl, bool) or not isinstance(evidence_ttl, int) or not 30 <= evidence_ttl <= 1800:
            raise AhorroError("evidence_ttl_seconds must be between 30 and 1800.")
        if not isinstance(value.get("prompt_feedback_enabled"), bool):
            raise AhorroError("prompt_feedback_enabled must be boolean.")
        if not isinstance(value.get("response_cache_enabled"), bool):
            raise AhorroError("response_cache_enabled must be boolean.")
        response_cache_ttl = value.get("response_cache_ttl_seconds")
        if isinstance(response_cache_ttl, bool) or not isinstance(response_cache_ttl, int) or not 30 <= response_cache_ttl <= 900:
            raise AhorroError("response_cache_ttl_seconds must be an integer from 30 to 900.")

    def get_settings(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._settings)

    def update_settings(self, changes: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(changes, dict):
            raise AhorroError("Ahorro settings update must be an object.")
        allowed = set(self.DEFAULTS) - {"schema"}
        extra = set(changes) - allowed
        if extra:
            raise AhorroError("Unsupported Ahorro settings: " + ", ".join(sorted(extra)))
        with self._lock:
            updated = dict(self._settings)
            updated.update(changes)
            self._validate_settings(updated)
            self._persist(updated)
            self._settings = updated
            return copy.deepcopy(updated)

    @staticmethod
    def _normalise_request(text: str) -> str:
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
        compacted: list[str] = []
        blank = False
        for line in lines:
            if not line:
                if compacted and not blank:
                    compacted.append("")
                blank = True
                continue
            compacted.append(line)
            blank = False
        while compacted and not compacted[-1]:
            compacted.pop()
        return "\n".join(compacted)

    @staticmethod
    def _estimate_tokens(text: str) -> int:
        # A conservative rule-of-thumb only; never present this as an exact tokenizer count.
        return max(1, math.ceil(len(text.encode("utf-8")) / 4)) if text else 0

    @staticmethod
    def _select_tools(task: str) -> list[str]:
        text = task.casefold()
        picks: list[str] = []
        groups = [
            (("nodo studio", "scene graph", "puente de motor", "integrar godot", "blender", "unreal", "escena editable"), ["studio_scene_create", "studio_scene_edit", "studio_asset_variant_generate", "studio_engine_scan", "studio_project_snapshot", ]),
            (("web", "página", "pagina", "sitio", "frontend", "dashboard", "landing"), ["dev_project_create", "dev_file_write", ]),
            (("juego", "game", "godot", "gameplay", "videojuego", "2d", "sprites", "pixel art"), ["dev_project_create", "dev_graphics_style_bible_generate", "dev_graphics_pipeline_plan", "dev_2d_tiled_map_package_generate", "dev_2d_level_layout_generate", "dev_2d_sprite_sheet_generate", "dev_2d_blob_autotile_generate", "dev_2d_atlas_generate", "dev_2d_autotile_generate", "dev_2d_background_generate", "dev_graphics_budget_plan", "dev_graphics_profile_generate", "dev_file_write", "studio_scene_create", "studio_scene_edit", "studio_engine_scan", "studio_project_snapshot", ]),
            (("mod", "modding", "addon", "add-on", "mcpack", "mcaddon", "crafting and building", "skin pack", "mods"), ["dev_mod_workspace_create", "dev_mod_asset_stage", "dev_mod_bedrock_pack_build", "dev_mod_package_build", "dev_model_generate", "dev_3d_prop_forge_generate", "dev_2d_sprite_sheet_generate", "dev_graphics_style_bible_generate", ]),
            (("3d", "modelo", "model", "malla", "mesh", "personaje", "animación", "animacion", "terreno", "material pbr", "entorno"), ["dev_blender_bridge_status", "dev_blender_bridge_configure", "dev_blender_scene_apply", "dev_blender_asset_review", "dev_blender_asset_export", "dev_graphics_style_bible_generate", "dev_graphics_pipeline_plan", "dev_3d_scene_blockout_generate", "dev_3d_prop_forge_generate", "dev_3d_rig_blueprint_generate", "dev_3d_uv_projection_generate", "dev_3d_mesh_repair", "dev_3d_world_partition_plan", "dev_graphics_budget_plan", "dev_model_generate", "dev_material_texture_generate", "dev_terrain_generate", "dev_shader_recipe_generate", "dev_model_lod_plan", "studio_scene_create", "studio_scene_edit", "studio_asset_variant_generate", "studio_engine_scan", "studio_project_snapshot"]),
            (("audio", "sonido", "efecto", "wav"), []),
            (("story", "historia", "cinemática", "cinematica", "película", "pelicula", "storyboard", "guion"), ["dev_storyboard_generate", "dev_story_visual_prompt_generate", "dev_story_animation_plan", "dev_story_package_export", "studio_scene_create", ]),
            (("auditor", "bug", "error", "arregl", "prueba", "test"), ["dev_patch_apply", "dev_patch_restore", ]),
            (("cita", "citas", "citation", "quote", "fuente", "fuentes", "afirmacion", "afirmación", "claim", "verificar evidencia"), ["nodo_ai_claim_review_dispatch", ]),
            (("agente", "agent", "swarm", "equipo", "subagente"), []),
        ]
        for keywords, names in groups:
            if any(word in text for word in keywords):
                for name in names:
                    if name not in picks:
                        picks.append(name)
        return picks[:12]

    def prepare(self, task: Any, *, project_id: Any = None, context: Any = "", constraints: Any = None, mode: Any = None, provider: Any = None) -> dict[str, Any]:
        if not isinstance(task, str) or not 1 <= len(task.strip()) <= 12000:
            raise AhorroError("task must contain 1-12000 characters.")
        if project_id is not None and (not isinstance(project_id, str) or len(project_id) > 48):
            raise AhorroError("project_id must be a short string.")
        if not isinstance(context, str) or len(context) > 8000:
            raise AhorroError("context must be a string up to 8000 characters.")
        if constraints is None:
            constraints = []
        if not isinstance(constraints, list) or len(constraints) > 20 or any(not isinstance(item, str) or len(item) > 300 for item in constraints):
            raise AhorroError("constraints must be a list of at most 20 strings (300 characters each).")
        config = self.get_settings()
        selected_mode = mode or config["mode"]
        if selected_mode not in self.MODES:
            raise AhorroError("mode must be economy, balanced or quality.")
        selected_provider = (provider or config["provider_profile"] or "auto").casefold() if isinstance(provider or config["provider_profile"], str) else "auto"
        if selected_provider == "auto":
            selected_provider = config["provider_profile"] if config["provider_profile"] != "auto" else "generic"
        if selected_provider not in self.PROVIDERS - {"auto"}:
            raise AhorroError("provider must be claude, kimi, zai, openai, generic or auto.")
        original = task.strip()
        normalized = self._normalise_request(original)
        unique_constraints: list[str] = []
        seen: set[str] = set()
        for item in constraints:
            clean = self._normalise_request(item)
            fingerprint = clean.casefold()
            if clean and fingerprint not in seen:
                seen.add(fingerprint)
                unique_constraints.append(clean)
        directive = {
            "economy": "Trabajá en pasos cortos. Leé solo archivos relevantes. No repitas código o contexto ya entregado. Preferí respuestas compactas y evidencia concreta. Expandí resultados solo cuando haga falta.",
            "balanced": "Equilibrá calidad y uso de contexto. Reutilizá evidencia previa, evitá lecturas redundantes y verificá cada cambio relevante.",
            "quality": "Priorizá calidad y verificación. Conservá contexto técnico importante, inspeccioná los archivos relevantes y no sacrifiques evidencia por ahorrar tokens.",
        }[selected_mode]
        normalized_context = self._normalise_request(context) if context.strip() else ""
        context_lines: list[str] = []
        seen_context_lines: set[str] = set()
        for line in normalized_context.splitlines():
            fingerprint = line.strip().casefold()
            if fingerprint and fingerprint not in seen_context_lines:
                seen_context_lines.add(fingerprint)
                context_lines.append(line)
        context_block = "\n".join(context_lines) if context_lines else "(sin contexto adicional)"
        context_duplicate_lines_removed = max(0, len(normalized_context.splitlines()) - len(context_lines))
        constraints_block = "\n".join(f"- {item}" for item in unique_constraints) if unique_constraints else "(ninguna adicional)"
        token_budget = self.context_budget(selected_provider, current_context_tokens=self._estimate_tokens(context), task_tokens=self._estimate_tokens(normalized))
        agent_roles = self._recommend_agent_roles(normalized)
        optimized_prompt = (
            "NODO AHORRO · ESPECIFICACIÓN DE TAREA\n"
            f"OBJETIVO: {normalized}\n"
            f"PROYECTO: {project_id or '(no especificado)'}\n"
            f"CONTEXTO AUTORIZADO: {context_block}\n"
            f"RESTRICCIONES: {constraints_block}\n"
            f"MODO: {selected_mode}. {directive}\n"
            f"PRESUPUESTO DE TRABAJO: proveedor={selected_provider}; objetivo={token_budget['working_budget_tokens']} tokens aproximados; reserva de salida={token_budget['reserved_output_tokens']}. No superes el presupuesto sin explicar por qué.\n"
            "REGLAS: Conservá todos los requisitos; no inventes resultados ni pruebas; no vuelvas a leer datos ya disponibles; solicitá únicamente la evidencia que falte; protegé secretos; no ejecutes acciones fuera de los permisos NODO.\n"
            "EFICIENCIA: agrupá lecturas independientes; consultá primero índices/listados antes de leer archivos completos; reutilizá hashes, diagnósticos y resultados previos si siguen vigentes; evitá llamadas redundantes; elegí la herramienta menos costosa que resuelva la incertidumbre. No omitas validaciones críticas para ahorrar tokens.\n"
            "VERIFICACIÓN: para cada cambio definí criterio de aceptación, prueba mínima y evidencia; distinguí hechos observados, inferencias y pendientes. Si un resultado se compacta, expandí solo la sección necesaria.\n"
            "ENTREGA: archivos/cambios, pruebas realmente ejecutadas, evidencia, limitaciones y próximos pasos concretos."
        )
        baseline_payload = "\n".join(part for part in (original, context, "\n".join(constraints)) if part)
        normalized_payload = "\n".join(part for part in (normalized, "\n".join(context_lines), "\n".join(unique_constraints)) if part)
        before = self._estimate_tokens(baseline_payload)
        after = self._estimate_tokens(normalized_payload)
        return {
            "schema": "nodo.ahorro.prompt-plan.v1",
            "enabled": config["enabled"],
            "mode": selected_mode,
            "optimized_prompt": optimized_prompt,
            "execution_plan": self._select_tools(normalized),
            "recommended_agent_roles": agent_roles,
            "context_budget": token_budget,
            "constraints_count": len(unique_constraints),
            "duplicate_constraints_removed": len(constraints) - len(unique_constraints),
            "duplicate_context_lines_removed": context_duplicate_lines_removed,
            "estimated_tokens": {"before": before, "normalized_request": after, "estimated_payload_delta": before - after, "method": "UTF-8 bytes / 4 approximation; not the provider tokenizer and excludes system/context outside this request."},
            "notes": [
                "Ahorro is deterministic and local; it does not call another model.",
                "Tool-output compaction keeps a temporary full-result reference and can be expanded.",
                "The MCP host controls whether server instructions and the planning tool are followed on each user turn.",
                "Provider budgets are conservative task budgets, not the model's advertised context window.",
                "Prompt quality cannot be inferred from token count alone; use human or task-based evaluation.",
            ],
        }

    @staticmethod
    def _recommend_agent_roles(task: str) -> list[str]:
        text = task.casefold()
        roles = ["architect", "implementer", "reviewer"]
        is_game = any(word in text for word in ("juego", "game", "videojuego", "godot", "gameplay"))
        is_2d = any(word in text for word in ("2d", "sprite", "pixel art", "tilemap"))
        is_3d = any(word in text for word in ("3d", "modelo", "malla", "personaje", "animación", "animacion", "terreno", "material", "entorno", "uv", "pbr"))
        if is_2d and is_3d:
            # Hybrid projects must reserve space for both art pipelines instead of
            # allowing generic gameplay roles to crowd all 3D specialists out.
            roles.extend(["art_director", "technical_artist", "environment_artist", "2d_artist", "tilemap_engineer", "sprite_animator", "uv_texture_artist", "collision", "level_designer", "graphics_qa", "graphics_optimizer"])
        elif is_3d:
            roles.extend(["art_director", "technical_artist", "environment_artist", "world_builder", "scene_artist", "modeler", "uv_texture_artist", "rigging_specialist", "animator", "collision", "graphics_optimizer"])
            if is_game:
                roles.append("graphics_qa")
        elif is_2d:
            roles.extend(["art_director", "2d_artist", "tilemap_engineer", "sprite_animator", "gameplay", "level_designer", "collision", "vfx_artist", "graphics_optimizer", "graphics_qa"])
        elif is_game:
            roles.extend(["art_director", "gameplay", "level_designer", "collision", "audio", "qa_tester", "graphics_optimizer", "graphics_qa"])
        if any(word in text for word in ("web", "página", "pagina", "frontend", "dashboard")):
            roles.extend(["frontend", "backend", "accessibility", "qa_tester"])
        if any(word in text for word in ("auditor", "seguridad", "vulnerabilidad", "bug", "errores")):
            roles.extend(["bug_hunter", "security", "qa_tester"])
        if any(word in text for word in ("api", "backend", "base de datos", "database")):
            roles.extend(["backend", "database", "api_integrator"])
        if any(word in text for word in ("nodo studio", "escena", "scene graph", "integrar godot", "blender", "unreal", "motor gráfico", "engine bridge")):
            roles.extend(["scene_editor", "engine_integrator", "asset_pipeline_manager"])
        if any(word in text for word in ("mod", "addon", "add-on", "modding", "crafting and building", "mcaddon", "mcpack", "resource pack", "behavior pack")):
            roles.extend(["mod_architect", "bedrock_addon_author", "texture_artist", "mod_compatibility_qa", "mod_release_engineer", "modeler", "technical_artist", "atlas_pipeline_artist"])
        if any(word in text for word in ("historia", "storyboard", "cinemática", "cinematica", "cinematográficas", "cinematograficas", "corto animado", "película", "pelicula", "storytelling", "diálogo", "dialogo")):
            roles.extend(["story_editor", "dialogue_designer", "cinematographer", "storyboard_artist", "cinematic_editor", "continuity_supervisor", "animator_2d", "animator_3d", "lighting_artist", "audio", "vfx_artist"])
        if any(word in text for word in ("textura", "materiales", "pbr", "iluminación", "iluminacion", "render")):
            roles.extend(["material_artist", "lighting_artist", "asset_budget_qa"])

        # Reserve at least one specialist for each requested production domain.
        # A long generic 2D/3D list must not crowd mod-release or cinematic
        # continuity roles out of the 18-agent recommendation ceiling.
        unique = list(dict.fromkeys(roles))
        required = ["architect", "implementer", "reviewer"]
        is_mod = any(word in text for word in ("mod", "addon", "add-on", "modding", "crafting and building", "mcaddon", "mcpack", "resource pack", "behavior pack"))
        is_cinematic = any(word in text for word in ("historia", "storyboard", "cinemática", "cinematica", "corto animado", "película", "pelicula", "storytelling", "diálogo", "dialogo", "escenas cinematográficas"))
        if is_2d:
            required.extend(["2d_artist", "tilemap_engineer"])
        if is_3d:
            required.extend(["technical_artist", "modeler", "uv_texture_artist"])
        if is_game and is_3d:
            roles.append("gameplay")
            unique = list(dict.fromkeys(roles))
            required.append("gameplay")
        if "colisi" in text or "collision" in text:
            roles.append("collision")
            unique = list(dict.fromkeys(roles))
            required.append("collision")
        if is_mod:
            required.extend(["mod_architect", "mod_release_engineer", "mod_compatibility_qa"])
        if is_cinematic:
            required.extend(["story_editor", "dialogue_designer", "cinematic_editor", "continuity_supervisor"])
        if any(word in text for word in ("pbr", "materiales", "iluminación", "iluminacion")):
            required.extend(["material_artist", "lighting_artist"])
        if is_game or (is_2d and is_3d) or is_cinematic:
            required.append("graphics_qa")
        ordered = list(dict.fromkeys([role for role in required if role in unique] + unique))
        return ordered[:18]


    def context_budget(self, provider: str = "auto", *, current_context_tokens: int = 0, task_tokens: int = 0) -> dict[str, Any]:
        settings = self.get_settings()
        selected = (provider or settings["provider_profile"] or "auto").casefold()
        if selected == "auto":
            selected = settings["provider_profile"] if settings["provider_profile"] != "auto" else "generic"
        if selected not in self.PROVIDERS - {"auto"}:
            raise AhorroError("Unknown provider budget profile.")
        if any(isinstance(item, bool) or not isinstance(item, int) or item < 0 for item in (current_context_tokens, task_tokens)):
            raise AhorroError("Token estimates must be non-negative integers.")
        profile_budget = self.PROVIDER_WORKING_BUDGETS[selected]
        configured = settings["context_budget_tokens"]
        budget = min(profile_budget, configured)
        reserve = min(settings["reserved_output_tokens"], max(512, budget // 3))
        available = max(0, budget - reserve - current_context_tokens)
        return {
            "schema": "nodo.ahorro.context-budget.v1", "provider": selected,
            "working_budget_tokens": budget, "reserved_output_tokens": reserve,
            "current_context_tokens_estimate": current_context_tokens,
            "task_tokens_estimate": task_tokens, "remaining_input_budget_tokens": available,
            "task_fits_estimate": task_tokens <= available,
            "over_budget_by_tokens": max(0, task_tokens - available),
            "estimate_method": "UTF-8 bytes / 4 approximation; not provider tokenizer or advertised context window",
        }




    def _evidence_fingerprint(self, tool_name: str, arguments: dict[str, Any], owner: str) -> str:
        import hashlib
        canonical = json.dumps(arguments, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        raw = f"{owner[:160]}\0{tool_name}\0{canonical}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def remember_evidence(self, tool_name: str, arguments: dict[str, Any], result: Any, *, owner: str) -> dict[str, Any] | None:
        config = self.get_settings()
        if not config["enabled"] or not config["evidence_memory_enabled"] or tool_name not in self.EVIDENCE_TOOLS:
            return None
        if self._contains_binary_payload(result):
            return None
        try:
            serialized = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            size = len(serialized.encode("utf-8"))
            if size > self.MAX_SINGLE_RESULT_BYTES:
                return None
            fingerprint = self._evidence_fingerprint(tool_name, arguments, owner)
            with self._lock:
                self._prune_cache()
                # Replace the previous evidence entry for the same exact owner/tool/arguments.
                old = self._evidence_index.pop(fingerprint, None)
                if old:
                    old_record = self._cache.pop(old.get("result_ref", ""), None)
                    if old_record:
                        self._cache_bytes = max(0, self._cache_bytes - int(old_record.get("size_bytes", 0)))
                while self._cache and (len(self._cache) >= self.max_cache_items or self._cache_bytes + size > self.MAX_TOTAL_CACHE_BYTES):
                    evicted_ref, evicted = self._cache.popitem(last=False)
                    self._cache_bytes = max(0, self._cache_bytes - int(evicted.get("size_bytes", 0)))
                    for idx, item in list(self._evidence_index.items()):
                        if item.get("result_ref") == evicted_ref:
                            self._evidence_index.pop(idx, None)
                ref = "ahor_" + token_urlsafe(18)
                now = self.clock()
                self._cache[ref] = {"owner": owner[:160], "tool": tool_name[:80], "value": copy.deepcopy(result), "size_bytes": size, "created_at": now, "expires_at": now + config["evidence_ttl_seconds"], "cache_kind": "evidence"}
                self._cache_bytes += size
                self._evidence_index[fingerprint] = {"result_ref": ref, "created_at": now, "expires_at": now + config["evidence_ttl_seconds"], "tool": tool_name}
                self._evidence_index.move_to_end(fingerprint)
                self._stats["evidence_entries_saved"] += 1
                return {"result_ref": ref, "expires_in_seconds": config["evidence_ttl_seconds"], "size_bytes": size}
        except (TypeError, ValueError):
            return None

    def remember_evidence_reference(self, tool_name: str, arguments: dict[str, Any], result_ref: str, *, owner: str) -> None:
        if tool_name not in self.EVIDENCE_TOOLS or not isinstance(arguments, dict):
            return
        fingerprint = self._evidence_fingerprint(tool_name, arguments, owner)
        with self._lock:
            record = self._cache.get(result_ref)
            if not record or record.get("owner") != owner[:160]:
                return
            now = self.clock()
            evidence_expiry = min(float(record.get("expires_at", now + 1)), now + self._settings["evidence_ttl_seconds"])
            record["expires_at"] = evidence_expiry
            self._evidence_index[fingerprint] = {"result_ref": result_ref, "created_at": record.get("created_at", now), "expires_at": evidence_expiry, "tool": tool_name}
            self._evidence_index.move_to_end(fingerprint)







    def preflight(self, tool_name: str, arguments: dict[str, Any], *, owner: str) -> dict[str, Any]:
        """Run a deterministic optimization pass before every tool execution."""
        with self._lock:
            enabled = bool(self._settings["enabled"])
            mode = self._settings["mode"]
            self._stats["preflight_runs"] += 1
            if enabled:
                self._stats["preflight_enabled_runs"] += 1
        try:
            arg_chars = len(json.dumps(arguments, ensure_ascii=False, separators=(",", ":")))
        except (TypeError, ValueError):
            arg_chars = 0
        # Do not alter tool arguments: exact file contents, prompts and geometry
        # must reach their tools unchanged. Ahorro instead avoids duplicate context
        # and compacts oversized results after execution.
        families = {
            "read": {"dev_file_read", "dev_project_files", "list_devices", "get_history", "get_runtime_diagnostics", "search_knowledge_graph", "studio_scene_read", "studio_engine_scan", "studio_project_snapshot"},
            "write": {"dev_file_write", "dev_project_create", "dev_2d_atlas_generate", "dev_2d_autotile_generate", "dev_2d_sprite_sheet_generate", "dev_2d_background_generate", "dev_material_texture_generate", "dev_terrain_generate", "dev_shader_recipe_generate", "dev_graphics_pipeline_plan", "dev_2d_level_layout_generate", "dev_3d_scene_blockout_generate", "dev_3d_prop_forge_generate", "dev_3d_rig_blueprint_generate", "dev_3d_world_partition_plan", "dev_graphics_budget_plan", "dev_graphics_profile_generate", "dev_model_lod_plan", "dev_2d_blob_autotile_generate", "dev_graphics_style_bible_generate", "dev_3d_mesh_repair", "dev_2d_tiled_map_package_generate", "dev_3d_uv_projection_generate", "studio_scene_create", "studio_scene_edit", "studio_asset_variant_generate", },
            "audit": set(),
            "visual": {"dev_preview_capture"},
        }
        family = next((label for label, names in families.items() if tool_name in names), "specialized")
        with self._lock:
            self._stats[f"preflight_family_{family}"] += 1
        return {
            "enabled": enabled, "mode": mode, "tool": tool_name[:80],
            "family": family, "argument_chars": arg_chars,
            "estimated_argument_tokens": math.ceil(arg_chars / 4) if arg_chars else 0,
            "owner_present": bool(owner),
            "policy": "preserve-arguments; reuse evidence; avoid duplicate reads; retain exact source and binary payloads",
        }

    def record_tool_call(self, tool_name: str, success: bool) -> None:
        with self._lock:
            self._stats["tool_calls"] += 1
            self._stats["successful_tool_calls" if success else "failed_tool_calls"] += 1
            self._tool_stats[tool_name[:80]] += 1
            self._last_call_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.clock()))

    @staticmethod
    def _contains_binary_payload(value: Any, depth: int = 0) -> bool:
        if depth > 12:
            return False
        if isinstance(value, dict):
            for key, item in value.items():
                if isinstance(key, str) and (key.endswith("_base64") or key in {"data_uri", "image_data"}):
                    return True
                if AhorroService._contains_binary_payload(item, depth + 1):
                    return True
        elif isinstance(value, list):
            return any(AhorroService._contains_binary_payload(item, depth + 1) for item in value[:100])
        return False


    def _prune_cache(self) -> None:
        now = self.clock()
        expired = [key for key, record in self._cache.items() if record["expires_at"] <= now]
        for key in expired:
            record = self._cache.pop(key, None)
            if record:
                self._cache_bytes = max(0, self._cache_bytes - int(record.get("size_bytes", 0)))
        live_refs = set(self._cache)
        for fingerprint, item in list(self._evidence_index.items()):
            if item.get("result_ref") not in live_refs or item.get("expires_at", 0) <= now:
                self._evidence_index.pop(fingerprint, None)
        while self._cache and (len(self._cache) > self.max_cache_items or self._cache_bytes > self.MAX_TOTAL_CACHE_BYTES):
            evicted_ref, record = self._cache.popitem(last=False)
            self._cache_bytes = max(0, self._cache_bytes - int(record.get("size_bytes", 0)))
            for fingerprint, evidence in list(self._evidence_index.items()):
                if evidence.get("result_ref") == evicted_ref:
                    self._evidence_index.pop(fingerprint, None)



    def report(self) -> dict[str, Any]:
        with self._lock:
            self._prune_cache()
            stats = dict(self._stats)
            tools = dict(self._tool_stats)
            cache_items = len(self._cache)
            cache_bytes = self._cache_bytes
            config = copy.deepcopy(self._settings)
            last_call = self._last_call_at
            evidence_entries = len(self._evidence_index)
            prompt_feedback = copy.deepcopy(self._prompt_feedback)
            blind_source_stats = copy.deepcopy(self._blind_trial_results)
            blind_trials_pending = len(self._blind_trials)
        preflight_families = {key.removeprefix("preflight_family_"): value for key, value in stats.items() if key.startswith("preflight_family_")}
        return {
            "schema": "nodo.ahorro.status.v1",
            "settings": config,
            "metrics": {"tool_calls_seen": stats.get("tool_calls", 0), "successful_tool_calls": stats.get("successful_tool_calls", 0), "failed_tool_calls": stats.get("failed_tool_calls", 0), "compacted_results": stats.get("compacted_results", 0), "original_chars_compacted": stats.get("original_chars_compacted", 0), "estimated_tokens_before_compaction": stats.get("estimated_tokens_before_compaction", 0), "estimated_tokens_after_compaction": stats.get("estimated_tokens_after_compaction", 0), "estimated_tokens_saved_by_compaction": stats.get("estimated_tokens_saved_by_compaction", 0), "cache_entries": cache_items, "cache_capacity": self.max_cache_items, "cache_bytes": cache_bytes, "cache_max_bytes": self.MAX_TOTAL_CACHE_BYTES, "preflight_runs": stats.get("preflight_runs", 0), "preflight_enabled_runs": stats.get("preflight_enabled_runs", 0), "preflight_families": preflight_families, "oversized_results_not_cached": stats.get("oversized_results_not_cached", 0), "evidence_entries_saved": stats.get("evidence_entries_saved", 0), "evidence_hits": stats.get("evidence_hits", 0), "evidence_misses": stats.get("evidence_misses", 0), "evidence_index_entries": evidence_entries, "prompt_feedback": prompt_feedback, "blind_trials_created": stats.get("blind_trials_created", 0), "blind_trials_scored": stats.get("blind_trials_scored", 0), "blind_trial_candidates_scored": stats.get("blind_trial_candidates_scored", 0), "blind_trials_pending": blind_trials_pending, "blind_source_aggregates": blind_source_stats, "tool_calls_by_name": tools, "last_tool_call_at": last_call},
            "context_budget_profiles": {key: value for key, value in self.PROVIDER_WORKING_BUDGETS.items()},
            "limits": {"automatic": "runs inside NODO for every ToolService call while enabled", "user_prompt_visibility": "NODO cannot read plain chat text unless the model calls nodo_ahorro_prepare with that task", "token_estimates": "approximation only; no provider tokenizer or LLM call"},
        }
