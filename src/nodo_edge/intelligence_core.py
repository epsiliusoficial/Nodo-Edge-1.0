from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

from .agent_swarm import PROFILES, ROLE_CATALOG

_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(?:api[_-]?(?:key|token)|access[_-]?token|refresh[_-]?token|password|passwd|client[_-]?secret|private[_-]?key|authorization)\s*[:=]\s*['\"]?[^\s,'\";]{6,}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,})\b"),
)

PROFILE_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("security_audit", ("security", "cyber", "vulnerab", "pentest", "authentication", "authorization", "seguridad", "ciber")),
    ("crafting_and_building", ("crafting and building", "crafting & building", "minecraft", "bedrock addon")),
    ("cinematic_story", ("cinematic", "cinemat", "story", "historia", "pelicula", "guion", "storyboard")),
    ("modding", ("modding", "modpack", "addon", "add-on", "mods")),
    ("game2d", ("2d", "pixel art", "sprites", "sprite sheet", "platformer")),
    ("game3d", ("3d game", "3d juego", "unreal", "unity", "godot")),
    ("3d_asset", ("3d model", "modelo 3d", "mesh", "malla", "asset 3d", "personaje 3d")),
    ("graphics_production", ("graphics", "graficos", "render", "pbr", "textura", "texturas", "animacion", "iluminacion", "lighting")),
    ("web", ("web", "website", "sitio", "dashboard", "frontend", "backend", "api")),
)

# Ordered by the kind of work each profile can actually do; every selected role
# is checked against the roster before a plan can be dispatched.
_PROFILE_TASKS: dict[str, list[tuple[str, str, tuple[str, ...], str, list[str], int]]] = {
    "general": [
        ("architecture", "Arquitectura y criterios", ("architect", "lead"), "Definí módulos, contratos, dependencias y riesgos para este objetivo: {goal}", ["Mapa de módulos y responsabilidades", "Dependencias y riesgos documentados"], 5),
        ("implementation", "Implementación principal", ("implementer", "backend", "frontend"), "Implementá el cambio principal para este objetivo: {goal}. Conservá compatibilidad y agregá pruebas de regresión.", ["Cambio implementado", "Pruebas de regresión agregadas"], 4),
        ("security", "Revisión de seguridad", ("security", "reviewer"), "Revisá permisos, validación, secretos y exposición de datos en relación con: {goal}", ["Hallazgos con evidencia", "Sin secretos expuestos"], 4),
        ("bug_hunt", "Caza de errores", ("bug_hunter", "reviewer"), "Buscá fallos reproducibles relacionados con: {goal}. Separá evidencia de hipótesis.", ["Hallazgos priorizados", "Pasos de reproducción"], 3),
        ("qa", "Pruebas y regresión", ("qa_tester", "test_automation", "reviewer"), "Validá el resultado de: {goal}. Cubrí casos normales, límites y regresiones.", ["Resultados de pruebas", "Fallos pendientes identificados"], 3),
        ("integration", "Integración y aceptación", ("integrator", "reviewer", "lead"), "Integrá los entregables de: {goal}; revisá criterios de aceptación y documentación.", ["Criterios de aceptación revisados", "Limitaciones declaradas"], 2),
    ],
    "web": [
        ("architecture", "Arquitectura web y API", ("architect", "lead"), "Definí arquitectura, contratos API, modelos de datos y límites de módulos para: {goal}", ["Contratos documentados", "Errores y estados definidos"], 5),
        ("frontend", "Interfaz y experiencia", ("frontend", "ui_ux"), "Implementá una experiencia responsive y accesible para: {goal}", ["Estados vacío/carga/error", "Navegación por teclado y responsive"], 4),
        ("backend", "Backend y persistencia", ("backend", "api_integrator"), "Implementá servicios, validación y persistencia para: {goal}", ["Contratos validados", "Pruebas de persistencia"], 4),
        ("security", "Seguridad web", ("security", "reviewer"), "Auditá autenticación, autorización, entradas, secretos y rutas para: {goal}", ["Hallazgos con evidencia", "Permisos de mínimo privilegio"], 4),
        ("bug_hunt", "Bug Hunter web", ("bug_hunter", "accessibility"), "Buscá botones inertes, enlaces rotos, pantallas vacías, errores de consola y problemas de accesibilidad en: {goal}", ["Hallazgos reproducibles", "Severidad y confianza indicadas"], 3),
        ("qa", "QA automatizado", ("test_automation", "qa_tester", "reviewer"), "Diseñá y ejecutá pruebas de regresión para: {goal}", ["Pruebas desktop y móvil", "Resultados y limitaciones"], 3),
    ],
    "game2d": [
        ("design", "Dirección artística 2D", ("art_director", "2d_artist", "lead"), "Definí estilo visual, siluetas, paleta y criterios artísticos para: {goal}", ["Guía visual breve", "Consistencia entre assets"], 5),
        ("gameplay", "Gameplay y controles", ("gameplay", "level_designer"), "Implementá y revisá controles, estados de juego y bucle de gameplay para: {goal}", ["Controles y estados verificables", "Sin bloqueos de input"], 4),
        ("assets", "Arte y animación 2D", ("2d_artist", "sprite_animator"), "Creá los sprites/animaciones requeridos por: {goal}; revisá pivotes, atlas y timing.", ["Sprites con metadata", "Animaciones y pivotes consistentes"], 4),
        ("physics", "Colisiones y físicas", ("collision", "gameplay"), "Auditá hitboxes, capas, máscaras y solapamientos para: {goal}", ["Colisiones reproducibles", "Falsos positivos documentados"], 3),
        ("qa", "QA gráfico y gameplay", ("graphics_qa", "qa_tester", "reviewer"), "Validá resolución objetivo, rendimiento y regresiones de: {goal}", ["Matriz de pruebas", "Presupuesto gráfico revisado"], 3),
    ],
    "game3d": [
        ("art_direction", "Dirección artística 3D", ("art_director", "technical_artist", "lead"), "Definí biblia visual, escala, referencias y coherencia para: {goal}", ["Guía de arte y escala", "Referencias y límites explícitos"], 5),
        ("scene", "Escena y entorno", ("environment_artist", "scene_artist", "world_builder"), "Diseñá escena, composición, dressing y landmarks para: {goal}", ["Layout de escena", "Composición revisada desde varias cámaras"], 4),
        ("modeling", "Modelado y materiales", ("modeler", "material_artist", "technical_artist"), "Prepará modelos, topología, UV y materiales adecuados para: {goal}", ["Métricas de malla", "Materiales y UV revisados"], 4),
        ("performance", "Rendimiento 3D", ("graphics_optimizer", "asset_budget_qa", "technical_artist"), "Auditá LOD, draw calls estimados, texturas y presupuesto de: {goal}", ["Presupuestos por plataforma", "Estimaciones separadas de mediciones reales"], 3),
        ("qa", "QA visual y funcional", ("graphics_qa", "collision", "reviewer"), "Validá escena, colisiones y regresiones para: {goal}", ["Pruebas visuales y funcionales", "Problemas críticos documentados"], 3),
    ],
    "3d_asset": [
        ("art_direction", "Brief y dirección de arte", ("art_director", "technical_artist", "lead"), "Definí uso, estilo, escala y referencias del asset solicitado: {goal}", ["Brief visual aprobado", "Restricciones técnicas definidas"], 5),
        ("modeling", "Modelado y topología", ("modeler", "scene_artist"), "Creá la geometría principal para: {goal}; cuidá silueta, edge flow y pivotes.", ["Malla inspeccionable", "Topología y escala auditadas"], 4),
        ("materials", "UV y materiales", ("uv_texture_artist", "material_artist", "technical_artist"), "Prepará UV, texturas y materiales PBR para: {goal}", ["UV sin solapamientos no previstos", "Mapas documentados"], 4),
        ("rigging", "Rig y animación", ("rigging_specialist", "animator"), "Prepará rig/animación cuando corresponda para: {goal}; documentá lo no aplicable.", ["Rig validado o exclusión justificada", "Clips revisados"], 3),
        ("qa", "Auditoría del asset", ("reviewer", "graphics_qa", "asset_budget_qa"), "Auditá integridad, materiales, presupuesto y entrega del asset: {goal}", ["Informe de calidad", "Limitaciones declaradas"], 3),
    ],
    "graphics_production": [
        ("art_direction", "Dirección artística y referencias", ("art_director", "lead"), "Definí estilo, referencias, composición y criterios de calidad visual para: {goal}", ["Guía visual y referencias documentadas", "Criterios de aceptación visual definidos"], 5),
        ("asset_creation", "Creación de assets", ("technical_artist", "modeler", "environment_artist", "2d_artist"), "Producí o integrá assets visuales originales para: {goal}; mantené escala, pivotes y nomenclatura coherentes.", ["Assets organizados y verificables", "Procedencia y licencias documentadas"], 4),
        ("lookdev", "Materiales, iluminación y render", ("material_artist", "lighting_artist", "uv_texture_artist", "technical_artist"), "Prepará materiales, UV, iluminación y configuración de render para: {goal}", ["Mapas y parámetros documentados", "Escena revisable en condiciones objetivo"], 4),
        ("optimization", "Optimización gráfica", ("graphics_optimizer", "asset_budget_qa", "technical_artist"), "Auditá polígonos, texturas, LOD, draw calls estimados y presupuestos de: {goal}", ["Presupuesto por plataforma", "Estimaciones separadas de mediciones reales"], 3),
        ("qa", "QA visual", ("graphics_qa", "reviewer"), "Validá calidad, consistencia, integridad de assets y regresiones de: {goal}", ["Lista de comprobación visual", "Problemas y limitaciones documentados"], 3),
    ],
    "modding": [
        ("architecture", "Arquitectura del mod", ("mod_architect", "lead"), "Definí estructura, APIs/formatos y compatibilidad del mod solicitado: {goal}", ["Manifiesto y estructura definidos", "Compatibilidad delimitada"], 5),
        ("implementation", "Contenido y mecánicas", ("bedrock_addon_author", "gameplay", "modeler"), "Desarrollá contenido, assets o mecánicas para: {goal}", ["Contenido versionado", "Referencias consistentes"], 4),
        ("assets", "Assets y texturas", ("texture_artist", "technical_artist", "2d_artist"), "Creá o adaptá assets originales para: {goal}", ["Assets organizados", "Licencias y procedencia documentadas"], 4),
        ("compatibility", "Compatibilidad del mod", ("mod_compatibility_qa", "qa_tester"), "Verificá manifests, IDs, rutas, dependencias y versiones para: {goal}", ["Compatibilidad estática revisada", "Incompatibilidades declaradas"], 4),
        ("release", "Release y rollback", ("mod_release_engineer", "reviewer"), "Prepará paquete reproducible, hashes, matriz de versiones y rollback para: {goal}", ["Manifest de release", "Rollback documentado"], 3),
    ],
    "crafting_and_building": [
        ("architecture", "Diseño del addon", ("mod_architect", "lead"), "Definí alcance, estructura y límites de compatibilidad para: {goal}", ["Manifiesto y dependencias", "Compatibilidad objetivo declarada"], 5),
        ("content", "Contenido Bedrock", ("bedrock_addon_author", "gameplay"), "Creá bloques, items, recetas o entidades declarativas para: {goal}", ["IDs únicos y consistentes", "Schemas revisados"], 4),
        ("art", "Modelos y texturas", ("texture_artist", "modeler", "2d_artist"), "Prepará modelos y texturas originales para: {goal}", ["Assets completos", "Pivotes y atlas coherentes"], 4),
        ("qa", "Compatibilidad y pruebas", ("mod_compatibility_qa", "qa_tester"), "Auditá referencias, manifests y compatibilidad real disponible para: {goal}", ["Informe por versión", "Pruebas reales diferenciadas de estáticas"], 4),
        ("release", "Paquete final", ("mod_release_engineer", "reviewer"), "Prepará paquete, hashes y rollback de: {goal}", ["Release reproducible", "Integridad comprobable"], 3),
    ],
    "cinematic_story": [
        ("story", "Historia y continuidad", ("story_editor", "lead"), "Desarrollá estructura narrativa, personajes y arco para: {goal}", ["Arco y personajes definidos", "Huecos narrativos marcados"], 5),
        ("boards", "Storyboard y planos", ("storyboard_artist", "cinematographer"), "Convertí la historia en escenas, planos y transiciones para: {goal}", ["Storyboard legible", "Continuidad de eje y geografía"], 4),
        ("production", "Producción 2D/3D", ("scene_editor", "environment_artist", "modeler"), "Planificá assets, entornos y ejecución visual de: {goal}", ["Lista de assets y escenas", "Dependencias de producción"], 4),
        ("animation", "Animación y montaje", ("animator_3d", "animator_2d", "cinematic_editor"), "Planificá blocking, timing, montaje y audio para: {goal}", ["Timeline y entregables", "Limitaciones de render documentadas"], 3),
        ("continuity", "Supervisión de continuidad", ("continuity_supervisor", "reviewer"), "Auditá identidad, vestuario, luz, geografía y raccord en: {goal}", ["Informe de continuidad", "Inconsistencias localizadas"], 3),
    ],
    "security_audit": [
        ("scope", "Alcance y arquitectura", ("architect", "lead"), "Definí alcance, activos, límites y amenazas para: {goal}", ["Alcance no ambiguo", "Supuestos documentados"], 5),
        ("security", "Auditoría de seguridad", ("security", "reviewer"), "Auditá autenticación, autorización, validación, secretos y exposición para: {goal}", ["Hallazgos con evidencia y severidad", "No divulgar secretos"], 5),
        ("bug_hunt", "Búsqueda de fallos", ("bug_hunter", "security"), "Buscá rutas de fallo y errores reproducibles relacionados con: {goal}", ["Reproducciones seguras", "Confianza de cada hallazgo"], 4),
        ("validation", "Verificación y regresión", ("qa_tester", "test_automation"), "Diseñá pruebas negativas, límites y regresiones para: {goal}", ["Resultados de pruebas", "No ejecutar acciones destructivas"], 4),
        ("remediation", "Plan de remediación", ("reviewer", "architect"), "Priorizá correcciones y criterios de aceptación para: {goal}", ["Plan priorizado", "Riesgos residuales"], 3),
    ],
}


# Explicit dependency graphs keep genuinely independent specialist work in the
# same execution wave. Dependencies are expressed with phase keys from the
# corresponding profile and are consumed by AgentSwarm's existing DAG scheduler.
_PROFILE_DEPENDENCIES: dict[str, dict[str, tuple[str, ...]]] = {
    "general": {
        "architecture": (), "implementation": ("architecture",),
        "security": ("implementation",), "bug_hunt": ("implementation",),
        "qa": ("security", "bug_hunt"), "integration": ("qa",),
    },
    "web": {
        "architecture": (), "frontend": ("architecture",), "backend": ("architecture",),
        "security": ("backend",), "bug_hunt": ("frontend",),
        "qa": ("security", "bug_hunt"),
    },
    "game2d": {
        "design": (), "gameplay": ("design",), "assets": ("design",),
        "physics": ("gameplay", "assets"), "qa": ("physics",),
    },
    "game3d": {
        "art_direction": (), "scene": ("art_direction",), "modeling": ("art_direction",),
        "performance": ("modeling",), "qa": ("scene", "performance"),
    },
    "3d_asset": {
        "art_direction": (), "modeling": ("art_direction",), "materials": ("modeling",),
        "rigging": ("modeling",), "qa": ("materials", "rigging"),
    },
    "graphics_production": {
        "art_direction": (), "asset_creation": ("art_direction",),
        "lookdev": ("asset_creation",), "optimization": ("lookdev",),
        "qa": ("lookdev", "optimization"),
    },
    "modding": {
        "architecture": (), "implementation": ("architecture",), "assets": ("architecture",),
        "compatibility": ("implementation", "assets"), "release": ("compatibility",),
    },
    "crafting_and_building": {
        "architecture": (), "content": ("architecture",), "art": ("architecture",),
        "qa": ("content", "art"), "release": ("qa",),
    },
    "cinematic_story": {
        "story": (), "boards": ("story",), "production": ("boards",),
        "animation": ("production",), "continuity": ("animation",),
    },
    "security_audit": {
        "scope": (), "security": ("scope",), "bug_hunt": ("scope",),
        "validation": ("security", "bug_hunt"), "remediation": ("validation",),
    },
}


class IntelligenceCoreError(ValueError):
    pass


class NODOIntelligenceCore:
    """Deterministic, explainable decomposition for the existing provider-neutral Agent Swarm."""

    def infer_profile(self, goal: str) -> str:
        text = goal.casefold()
        # Resolve specific domains first so generic words such as "game" or
        # "mod" cannot steal a more precise profile (e.g. a 2D game or a mod).
        for profile in ("security_audit", "crafting_and_building", "cinematic_story"):
            _name, keywords = next(item for item in PROFILE_RULES if item[0] == profile)
            if any(keyword in text for keyword in keywords):
                return profile
        modding_keywords = next(item[1] for item in PROFILE_RULES if item[0] == "modding")
        if any(keyword in text for keyword in modding_keywords) or re.search(r"\bmod\b", text):
            return "modding"
        game_markers = ("game", "juego", "videogame", "videojuego")
        is_game = any(marker in text for marker in game_markers)
        game2d_keywords = next(item[1] for item in PROFILE_RULES if item[0] == "game2d")
        game3d_keywords = next(item[1] for item in PROFILE_RULES if item[0] == "game3d")
        if any(keyword in text for keyword in game2d_keywords) and (is_game or "platformer" in text):
            return "game2d"
        if ("3d" in text and is_game) or any(keyword in text for keyword in game3d_keywords):
            return "game3d"
        asset_keywords = next(item[1] for item in PROFILE_RULES if item[0] == "3d_asset")
        if any(keyword in text for keyword in asset_keywords):
            return "3d_asset"
        graphics_keywords = next(item[1] for item in PROFILE_RULES if item[0] == "graphics_production")
        if any(keyword in text for keyword in graphics_keywords):
            return "graphics_production"
        web_keywords = next(item[1] for item in PROFILE_RULES if item[0] == "web")
        if any(keyword in text for keyword in web_keywords):
            return "web"
        return "general"

    def plan(
        self,
        goal: str,
        profile: str = "auto",
        max_tasks: int = 7,
        available_roles: list[str] | None = None,
        role_load: dict[str, int] | None = None,
        role_performance: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(goal, str) or not 12 <= len(goal.strip()) <= 2000:
            raise IntelligenceCoreError("goal must contain 12-2000 characters.")
        goal = goal.strip()
        if any(pattern.search(goal) for pattern in _SECRET_PATTERNS):
            raise IntelligenceCoreError("Goal appears to contain a credential; redact it before planning.")
        if profile == "auto":
            profile = self.infer_profile(goal)
        if profile not in _PROFILE_TASKS or profile not in PROFILES:
            raise IntelligenceCoreError(f"Unsupported profile: {profile}.")
        if isinstance(max_tasks, bool) or not isinstance(max_tasks, int) or not 2 <= max_tasks <= 8:
            raise IntelligenceCoreError("max_tasks must be an integer between 2 and 8.")
        roster = set(available_roles if available_roles is not None else PROFILES[profile])
        allowed = set(PROFILES[profile])
        if not roster.issubset(set(ROLE_CATALOG)):
            raise IntelligenceCoreError("available_roles contains an unknown specialist role.")
        if available_roles is not None and not roster:
            raise IntelligenceCoreError("The target team has no available specialist roles.")
        if role_load is None:
            role_load = {}
        if not isinstance(role_load, dict) or len(role_load) > len(ROLE_CATALOG):
            raise IntelligenceCoreError("role_load must be a bounded mapping of specialist roles to non-negative integers.")
        for role, load in role_load.items():
            if role not in ROLE_CATALOG or isinstance(load, bool) or not isinstance(load, int) or not 0 <= load <= 10000:
                raise IntelligenceCoreError("role_load contains an unknown role or an invalid load value.")
        if role_performance is None:
            role_performance = {}
        if not isinstance(role_performance, dict) or len(role_performance) > len(ROLE_CATALOG):
            raise IntelligenceCoreError("role_performance must be a bounded mapping of specialist roles to reviewed outcome metrics.")
        for role, metrics in role_performance.items():
            if role not in ROLE_CATALOG or not isinstance(metrics, dict) or not all(isinstance(key, str) for key in metrics):
                raise IntelligenceCoreError("role_performance contains an unknown role or invalid metrics.")
            samples = metrics.get("review_samples", 0)
            rework_rate = metrics.get("rework_rate")
            acceptance_rate = metrics.get("acceptance_rate")
            if isinstance(samples, bool) or not isinstance(samples, int) or not 0 <= samples <= 1_000_000:
                raise IntelligenceCoreError("role_performance review_samples must be a non-negative integer.")
            if rework_rate is not None and (
                isinstance(rework_rate, bool) or not isinstance(rework_rate, (int, float))
                or not math.isfinite(float(rework_rate)) or not 0.0 <= float(rework_rate) <= 1.0
            ):
                raise IntelligenceCoreError("role_performance rework_rate must be between 0 and 1.")
            if acceptance_rate is not None and (
                isinstance(acceptance_rate, bool) or not isinstance(acceptance_rate, (int, float))
                or not math.isfinite(float(acceptance_rate)) or not 0.0 <= float(acceptance_rate) <= 1.0
            ):
                raise IntelligenceCoreError("role_performance acceptance_rate must be between 0 and 1.")

            # Optional, NODO-observed operational signals. These are only used
            # after the same minimum review sample as the quality signal.
            for field, maximum in (
                ("average_claim_duration_seconds", 2_592_000),
                ("average_claim_attempts", 10_000),
            ):
                value = metrics.get(field)
                if value is not None and (
                    isinstance(value, bool) or not isinstance(value, (int, float))
                    or not math.isfinite(float(value)) or not 0 <= float(value) <= maximum
                ):
                    raise IntelligenceCoreError(f"role_performance {field} is outside its allowed range.")
            for field in ("lease_expirations", "accepted_reviews", "rework_reviews"):
                value = metrics.get(field)
                if value is not None and (
                    isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 1_000_000
                ):
                    raise IntelligenceCoreError(f"role_performance {field} must be a non-negative integer.")
            accepted_count = metrics.get("accepted_reviews")
            rework_count = metrics.get("rework_reviews")
            if (
                accepted_count is not None and accepted_count > samples
                or rework_count is not None and rework_count > samples
                or accepted_count is not None and rework_count is not None and accepted_count + rework_count != samples
            ):
                raise IntelligenceCoreError("role_performance review counts must agree with review_samples.")

        qualified_performance = any(
            role in roster and metrics.get("review_samples", 0) >= 3
            and metrics.get("rework_rate") is not None
            for role, metrics in role_performance.items()
        )

        generated: list[dict[str, Any]] = []
        skipped: list[str] = []
        used_roles: set[str] = set()
        role_decisions: list[dict[str, Any]] = []
        graph = _PROFILE_DEPENDENCIES[profile]
        available_keys: set[str] = set()

        def resolve_available_dependencies(key: str) -> list[str]:
            """Collapse omitted specialist phases onto their nearest available ancestors."""
            resolved: list[str] = []
            visited: set[str] = set()

            def visit(dependency: str) -> None:
                if dependency in visited:
                    return
                visited.add(dependency)
                if dependency in available_keys:
                    if dependency not in resolved:
                        resolved.append(dependency)
                    return
                for ancestor in graph.get(dependency, ()):
                    visit(ancestor)

            for dependency in graph.get(key, ()):
                visit(dependency)
            return resolved

        for key, title, candidates, instructions, acceptance, priority in _PROFILE_TASKS[profile]:
            eligible = [role for role in candidates if role in allowed and role in roster]
            unused = [role for role in eligible if role not in used_roles]
            pool = unused or eligible
            # Evidence-weighted selection: queue load + Bayesian-smoothed
            # rework risk + observed reliability + relative completion time.
            # No model self-rating is trusted, and sparse history is ignored.
            measured_durations = sorted(
                float(role_performance[role]["average_claim_duration_seconds"])
                for role in pool
                if role in role_performance
                and role_performance[role].get("review_samples", 0) >= 3
                and role_performance[role].get("average_claim_duration_seconds") is not None
                and float(role_performance[role]["average_claim_duration_seconds"]) > 0
            )
            if measured_durations:
                middle = len(measured_durations) // 2
                duration_reference = (
                    measured_durations[middle] if len(measured_durations) % 2
                    else (measured_durations[middle - 1] + measured_durations[middle]) / 2
                )
            else:
                duration_reference = None

            evaluated: list[dict[str, Any]] = []
            for index, role in enumerate(pool):
                metrics = role_performance.get(role, {})
                samples = int(metrics.get("review_samples", 0))
                load = int(role_load.get(role, 0))
                qualified = samples >= 3 and metrics.get("rework_rate") is not None
                if qualified:
                    rework_count = metrics.get("rework_reviews")
                    if rework_count is None:
                        rework_count = int(round(float(metrics["rework_rate"]) * samples))
                    # Beta(1,1) prior prevents tiny samples from creating
                    # extreme confidence. This is a posterior mean, not a
                    # claim that review outcomes prove inherent model quality.
                    posterior_rework_risk = (float(rework_count) + 1.0) / (samples + 2.0)
                    quality_penalty = 4.0 * posterior_rework_risk
                    attempts = metrics.get("average_claim_attempts")
                    attempts_penalty = min(1.25, max(0.0, float(attempts or 1.0) - 1.0) * 0.35)
                    expirations = int(metrics.get("lease_expirations", 0) or 0)
                    lease_penalty = min(1.25, (expirations / max(samples, 1)) * 0.5)
                    duration = metrics.get("average_claim_duration_seconds")
                    latency_penalty = (
                        min(2.0, float(duration) / duration_reference) * 0.25
                        if duration_reference and duration is not None and float(duration) > 0
                        else 0.0
                    )
                else:
                    posterior_rework_risk = 0.5
                    quality_penalty = 2.0 if qualified_performance else 0.0
                    attempts_penalty = 0.0
                    lease_penalty = 0.0
                    latency_penalty = 0.0
                total_score = load + quality_penalty + attempts_penalty + lease_penalty + latency_penalty
                evaluated.append({
                    "role": role,
                    "score": round(total_score, 4),
                    "queue_load": load,
                    "posterior_rework_risk": round(posterior_rework_risk, 4),
                    "quality_penalty": round(quality_penalty, 4),
                    "claim_retry_penalty": round(attempts_penalty, 4),
                    "lease_expiration_penalty": round(lease_penalty, 4),
                    "relative_latency_penalty": round(latency_penalty, 4),
                    "review_samples": samples,
                    "confidence": "reviewed" if qualified else "insufficient_sample",
                    "catalog_order": index,
                })
            selected_record = min(evaluated, key=lambda item: (item["score"], item["catalog_order"])) if evaluated else None
            selected = selected_record["role"] if selected_record else None
            if selected is None:
                skipped.append(title)
                continue
            role_decisions.append({
                "phase": key,
                "selected_role": selected,
                "selection_score": selected_record["score"],
                "candidates": evaluated,
                "tie_break": "profile_candidate_order",
            })
            used_roles.add(selected)
            deps = resolve_available_dependencies(key)
            generated.append({
                "key": key,
                "title": title,
                "role": selected,
                "instructions": instructions.format(goal=goal),
                "acceptance_criteria": acceptance,
                "depends_on": deps,
                "priority": priority,
            })
            available_keys.add(key)
            if len(generated) >= max_tasks:
                break
        if len(generated) < 2:
            raise IntelligenceCoreError("Not enough matching specialist roles in the target team to form a useful plan.")

        # Build stable topological execution waves. Tasks in one wave have no
        # dependency on each other and can be claimed by different agents.
        remaining = {item["key"]: set(item["depends_on"]) for item in generated}
        execution_batches: list[list[str]] = []
        completed: set[str] = set()
        while remaining:
            ready = [item["key"] for item in generated if item["key"] in remaining and remaining[item["key"]].issubset(completed)]
            if not ready:
                raise IntelligenceCoreError("Generated specialist plan contains a dependency cycle.")
            execution_batches.append(ready)
            completed.update(ready)
            for key in ready:
                remaining.pop(key, None)
        execution_order = [key for batch in execution_batches for key in batch]
        max_parallel_tasks = max(map(len, execution_batches), default=1)
        decision_context = {
            "profile": profile,
            "max_tasks": max_tasks,
            "available_roles": sorted(roster),
            "goal_sha256": hashlib.sha256(goal.encode("utf-8")).hexdigest(),
            "role_load": {role: role_load[role] for role in sorted(role_load)},
            "role_performance": {
                role: {
                    key: metrics[key]
                    for key in sorted(metrics)
                    if key in {
                        "review_samples", "rework_rate", "acceptance_rate",
                        "accepted_reviews", "rework_reviews",
                        "average_claim_duration_seconds", "average_claim_attempts",
                        "lease_expirations",
                    }
                }
                for role, metrics in sorted(role_performance.items())
            },
        }
        decision_context_json = json.dumps(decision_context, sort_keys=True, separators=(",", ":"), allow_nan=False)
        context_digest = hashlib.sha256(decision_context_json.encode("utf-8")).hexdigest()
        digest = context_digest
        return {
            "schema": "nodo.intelligence.plan.v1",
            "plan_id": "plan_" + digest[:20],
            "goal_sha256": hashlib.sha256(goal.encode("utf-8")).hexdigest(),
            "decision_context_sha256": context_digest,
            "profile": profile,
            "task_count": len(generated),
            "tasks": generated,
            "execution_order_keys": execution_order,
            "execution_batches": execution_batches,
            "max_parallel_tasks": max_parallel_tasks,
            "role_load_considered": {role: role_load.get(role, 0) for role in sorted(roster) if role_load.get(role, 0)},
            "role_performance_considered": {
                role: {
                    "review_samples": metrics.get("review_samples", 0),
                    "rework_rate": metrics.get("rework_rate"),
                    "acceptance_rate": metrics.get("acceptance_rate"),
                    "average_claim_duration_seconds": metrics.get("average_claim_duration_seconds"),
                    "average_claim_attempts": metrics.get("average_claim_attempts"),
                    "lease_expirations": metrics.get("lease_expirations"),
                    "confidence": "observed" if metrics.get("review_samples", 0) >= 3 else "insufficient_sample",
                }
                for role, metrics in sorted(role_performance.items()) if role in roster
            },
            "role_decisions": role_decisions,
            "adaptive_selection": {
                "schema": "nodo.swarm.adaptive-selection.v1",
                "minimum_review_samples": 3,
                "quality_estimator": "beta_binomial_posterior_mean_beta_1_1",
                "score_formula": "observed_queue_load + 4*posterior_rework_risk + bounded_claim_retry_penalty + bounded_lease_expiration_penalty + bounded_relative_latency_penalty",
                "weights": {
                    "quality": 4.0,
                    "extra_claim_attempt": 0.35,
                    "lease_expiration_per_review": 0.5,
                    "relative_latency": 0.25,
                },
                "tie_break": "profile_candidate_order",
                "inputs": ["team_owner_reviews", "observed_queue_load", "claim_attempts", "lease_expirations", "claim_duration"],
                "provider_model_quality_claim": False,
                "model_inference": False,
            },
            "role_selection_strategy": (
                "observed_load_plus_reviewed_rework_rate_beta_smoothed_quality_claim_reliability_relative_latency_then_catalog_order"
                if qualified_performance else
                "least_observed_load_then_catalog_order_with_role_reuse_only_when_needed"
            ),
            "skipped_phases": skipped,
            "governance": {
                "planning": "deterministic_heuristics_no_model_inference",
                "execution": "requires_explicit_dispatch_to_existing_agent_swarm_team",
                "model_inference": "performed_by_connected_provider_clients_only",
                "automatic_publication_or_deployment": False,
                "parallel_execution": "independent_tasks_may_run_in_the_same_batch_when_workers_and_file_scopes_allow",
                "role_assignment": "observed_load_plus_review_quality_reliability_and_relative_latency_when_minimum_sample_exists; otherwise least_observed_load_then_catalog_order",
                "human_review_recommended": True,
            },
            "limitations": [
                "This is a heuristic task decomposition, not a guarantee that the goal is fully understood.",
                "The plan must be reviewed and dispatched explicitly; connected models perform the actual work.",
                "Execution batches expose independent tasks, but actual concurrency depends on available connected workers and non-conflicting file scopes.",
                "Missing team roles are omitted and dependencies are rewired to the nearest available prerequisite; review the resulting plan before dispatch.",
                "Historical role outcomes are team-owner accept/rework reviews, require at least three samples, and are contextual heuristics rather than causal or provider-quality measurements.",
                "The adaptive score is explainable and deterministic; queue load, review outcomes, claim retries, lease expirations and relative duration are team-level operational signals, not a provider-model benchmark.",
            ],
        }

    def dispatch(self, swarm: Any, team_id: str, actor: str, goal: str, max_tasks: int = 7, admin: bool = False) -> dict[str, Any]:
        if swarm is None:
            raise IntelligenceCoreError("Agent Swarm is not configured.")
        board = swarm.board(team_id, actor, admin=admin)
        team_profile = board["team"]["profile"]
        roles = [agent["role"] for agent in board["agents"]]
        before_coordination = swarm.coordination_snapshot(team_id, actor, admin=admin)
        role_load = {
            item["role"]: int(item["observed_load_score"])
            for item in before_coordination.get("role_load", [])
        }
        role_performance = {
            item["role"]: item
            for item in before_coordination.get("role_performance", [])
        }
        plan = self.plan(goal, team_profile, max_tasks, roles, role_load, role_performance)
        created = swarm.create_tasks(team_id, actor, plan["tasks"], admin=admin)
        coordination = swarm.coordination_snapshot(team_id, actor, admin=admin)
        return {
            "plan": plan,
            "dispatch": created,
            "coordination": coordination,
            "execution": "queued_for_connected_provider_clients",
            "execution_batches": plan["execution_batches"],
            "max_parallel_tasks": plan["max_parallel_tasks"],
            "recommended_waves": coordination["recommended_waves"],
            "model_invoked": False,
            "automatic_merge_or_deploy": False,
        }
