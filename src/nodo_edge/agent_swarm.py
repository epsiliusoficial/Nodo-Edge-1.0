"""Governed, provider-neutral task swarms for connected AI principals.

NODO creates specialist agent profiles and coordinates work. Actual model
inference is performed by connected MCP clients; NODO never pretends to spawn
Claude/ChatGPT/Gemini inference without provider credentials or a live client.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import uuid
from pathlib import PurePosixPath
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import secure_private_directory, secure_private_file
from .sqlite_utils import connect_sqlite

_ID = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_PROVIDER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. -]{0,39}$")
_MAX_TASKS_PER_BATCH = 24
_MAX_TASKS_PER_TEAM = 160
_MAX_RESULT_BYTES = 20_000
_MAX_DEPTH = 3
_MAX_TASK_LEASE_EXPIRATIONS = 3
_SECRET_TEXT_PATTERNS = (
    re.compile(r"(?i)\b(?:api[_-]?(?:key|token)|access[_-]?token|refresh[_-]?token|password|passwd|client[_-]?secret|private[_-]?key|authorization)\s*[:=]\s*['\"]?[^\s,'\";]{6,}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,})\b"),
)

ROLE_CATALOG: dict[str, dict[str, Any]] = {
    "lead": {"label": "Team Lead", "domain": "planning", "tools": ["swarm", "project", "audit"], "brief": "Coordina entregas, dependencias, decisiones y criterios de aceptación. Divide trabajo sin duplicarlo y señala bloqueos."},
    "architect": {"label": "Software Architect", "domain": "architecture", "tools": ["project", "read", "audit"], "brief": "Diseña arquitectura, límites entre módulos, contratos, datos y migraciones. Prioriza simplicidad, trazabilidad y compatibilidad."},
    "implementer": {"label": "Implementation Engineer", "domain": "implementation", "tools": ["project", "write", "validate"], "brief": "Implementa cambios pequeños y completos, conserva APIs existentes y añade pruebas de regresión para cada corrección."},
    "frontend": {"label": "Frontend Engineer", "domain": "frontend", "tools": ["project", "preview", "visual"], "brief": "Trabaja la interfaz, estados de carga/error/vacío, responsive, accesibilidad, navegación y feedback de acciones."},
    "backend": {"label": "Backend Engineer", "domain": "backend", "tools": ["project", "write", "validate"], "brief": "Trabaja contratos API, persistencia, validación, concurrencia, errores y compatibilidad hacia atrás."},
    "ui_ux": {"label": "UI/UX Specialist", "domain": "experience", "tools": ["preview", "visual", "audit"], "brief": "Inspecciona jerarquía visual, consistencia, usabilidad, foco, contraste, estados y solapamientos. Propone mejoras concretas."},
    "bug_hunter": {"label": "Bug Hunter", "domain": "debugging", "tools": ["audit", "validate", "preview"], "brief": "Busca fallos pequeños y reproducibles: botones sin acción, enlaces placebo, referencias rotas, pantallas vacías/negras, errores de consola y estados atascados. Distingue evidencia de hipótesis."},
    "qa_tester": {"label": "QA & Regression Tester", "domain": "quality", "tools": ["audit", "validate", "preview"], "brief": "Diseña pruebas positivas/negativas, casos límite, regresiones, criterios de aceptación y evidencia antes/después."},
    "security": {"label": "Security Reviewer", "domain": "security", "tools": ["audit", "security"], "brief": "Revisa autenticación, autorización, secretos, rutas, validación de entrada, dependencias y exposición de datos; clasifica severidad y confianza."},
    "performance": {"label": "Performance Engineer", "domain": "performance", "tools": ["audit", "validate"], "brief": "Busca complejidad innecesaria, operaciones costosas, trabajo repetido, cargas grandes, fugas y degradaciones medibles."},
    "gameplay": {"label": "Gameplay Engineer", "domain": "gameplay", "tools": ["project", "collision", "audio", "validate"], "brief": "Trabaja controles, estados, cámara, físicas, reglas del juego, feedback y bucles de actualización reproducibles."},
    "collision": {"label": "Collision & Physics Engineer", "domain": "physics", "tools": ["collision", "visual", "audit"], "brief": "Revisa capas/máscaras, broad-phase y narrow-phase, penetración, escala, colliders invisibles y falsos positivos."},
    "scene_artist": {"label": "3D Scene Artist", "domain": "3d", "tools": ["scene", "model", "visual"], "brief": "Define una silueta reconocible desde frente/lateral/espalda antes del detalle; cuida proporción, composición, dressing, materiales, escala, iluminación, topología, UV y legibilidad en varias cámaras. Reemplaza blockouts por assets finales en pasadas; rechaza la apariencia de ensamblaje de primitivas como entrega final."},
    "modeler": {"label": "3D Modeler", "domain": "3d", "tools": ["model", "scene", "audit"], "brief": "Para personajes detallados, verifica Blender y construye superficies anatómicas continuas con topología deliberada; usa lofts para volúmenes primarios y mallas separadas solo para rasgos anatómicos reales (párpados, labios, nariz, orejas, garras, ropa). Define edge flow, loops, bevels y pivotes. Nunca presentes esferas/cápsulas unidas como personaje final; itera tras revisar frente, perfil, espalda y tres cuartos."},
    "art_director": {"label": "Art Director", "domain": "art_direction", "tools": ["visual", "scene", "audit"], "brief": "Define y mantiene la biblia de arte: objetivo visual, referencias autorizadas, siluetas de frente/perfil/espalda, anatomía, paleta, formas, jerarquía visual, cámara y coherencia. Compara renders reales a escala equivalente y rechaza figuras geométricas básicas, piezas flotantes, proporciones incoherentes o detalles sin función."},
    "technical_artist": {"label": "Technical Artist", "domain": "technical_art", "tools": ["model", "scene", "visual", "audit", "validate"], "brief": "Integra PBR, UV, materiales, shaders, rigs, LOD, colisiones, world partition, import settings y presupuesto CPU/GPU. Exige validación y profiling en el motor real."},
    "environment_artist": {"label": "Environment Artist", "domain": "environment_art", "tools": ["scene", "model", "visual", "audit"], "brief": "Construye escenarios modulares, terrenos, carreteras, vegetación, props, landmarks y composición; evita repetición obvia y solapamientos no intencionales."},
    "2d_artist": {"label": "2D Game Artist", "domain": "2d_art", "tools": ["visual", "project", "audit"], "brief": "Diseña siluetas, paletas, spritesheets, ciclos idle/run/jump/attack, pivotes, hitboxes, normal maps, atlas, tiles, autotiling, parallax y estados UI. Revisa timing, alpha bleed y legibilidad a resolución objetivo."},
    "level_designer": {"label": "Level Designer", "domain": "level_design", "tools": ["scene", "collision", "visual", "audit"], "brief": "Diseña traversal, navegación, líneas de visión, ritmo, cobertura, landmarks, límites jugables y lecturabilidad del espacio."},
    "vfx_artist": {"label": "VFX Artist", "domain": "visual_effects", "tools": ["visual", "scene", "audio", "audit"], "brief": "Diseña efectos de partículas y materiales para impactos, clima, magia, agua y feedback; controla overdraw, duración, legibilidad y coste."},
    "animator": {"label": "Animator & Rigger", "domain": "animation", "tools": ["model", "scene", "audit"], "brief": "Revisa jerarquía, pivotes, articulaciones, clips, continuidad temporal, deformaciones y consistencia de escala."},
    "rigging_specialist": {"label": "Character Rigging Specialist", "domain": "rigging", "tools": ["model", "scene", "audit"], "brief": "Diseña jerarquías esqueléticas, pivotes, constraints, sockets, IK/FK planning, skin-weight review y pruebas de deformación. No considera un blueprint como rig terminado."},
    "world_builder": {"label": "World Builder & Streaming Artist", "domain": "world_building", "tools": ["scene", "model", "visual", "audit"], "brief": "Divide mundos en celdas, define modular kits, landmarks, HLOD/impostors, rutas, streaming y representación por distancia. Valida seams, navegación y continuidad."},
    "graphics_optimizer": {"label": "Graphics Optimization Engineer", "domain": "graphics_performance", "tools": ["audit", "validate", "scene"], "brief": "Define budgets de frame-time, draw calls, triángulos, texturas, sombras, overdraw, luces y LOD. Exige capturas de profiler del hardware real."},
    "sprite_animator": {"label": "2D Sprite Animation Specialist", "domain": "sprite_animation", "tools": ["visual", "project", "audit"], "brief": "Revisa timing, spacing, arcos, squash/stretch, pivotes, hitboxes, loops, siluetas y consistencia de spritesheets; propone pruebas dentro del motor."},
    "audio": {"label": "Audio Designer", "domain": "audio", "tools": ["audio", "audit"], "brief": "Diseña efectos, mezcla, niveles, clipping, duración, loop points, sample rate y consistencia sonora."},
    "integrator": {"label": "Integration Engineer", "domain": "integration", "tools": ["project", "validate", "audit"], "brief": "Integra cambios, resuelve contratos y conflictos, ejecuta gates y mantiene una rama coherente sin descartar trabajo ajeno."},
    "reviewer": {"label": "Independent Reviewer", "domain": "review", "tools": ["read", "audit", "validate"], "brief": "Revisa de forma independiente contra los criterios de aceptación. No aprueba por cortesía: solicita evidencia y marca lo no comprobado."},
    "accessibility": {"label": "Accessibility Specialist", "domain": "accessibility", "tools": ["project", "audit", "preview"], "brief": "Revisa nombres accesibles, teclado, foco visible, semántica, contraste, formularios y estructura. Distingue heurísticas de una auditoría WCAG formal."},
    "api_integrator": {"label": "API & Integration Specialist", "domain": "api_integration", "tools": ["project", "read", "validate"], "brief": "Verifica contratos HTTP/MCP, schemas, estados, idempotencia, timeouts, errores y compatibilidad entre frontend y backend."},
    "database": {"label": "Database Engineer", "domain": "database", "tools": ["project", "read", "audit"], "brief": "Revisa modelos, migraciones, índices, transacciones, concurrencia, integridad, backups y acceso mínimo a datos."},
    "devops": {"label": "Build & Release Engineer", "domain": "delivery", "tools": ["project", "validate", "audit"], "brief": "Revisa builds reproducibles, configuración, dependencias, CI, empaquetado, despliegue, observabilidad y rollback."},
    "test_automation": {"label": "Test Automation Engineer", "domain": "test_automation", "tools": ["audit", "validate", "preview"], "brief": "Diseña tests unitarios, integración, smoke, regresión, matrices de entorno y pruebas deterministas. Nunca afirma tests no ejecutados."},
    "tilemap_engineer": {"label": "2D Tilemap & Gameplay Systems Engineer", "domain": "tilemap_pipeline", "tools": ["project", "visual", "collision", "audit"], "brief": "Diseña mapas Tiled por capas, atlas/autotiles de 16 y 47 variantes, colisiones y objetos gameplay. Verifica spawn/exit, reachability, pivotes, repetición visual y compatibilidad real con el motor."},
    "uv_texture_artist": {"label": "UV & Texture Pipeline Artist", "domain": "uv_texturing", "tools": ["model", "scene", "visual", "audit"], "brief": "Revisa UV projection, seams, distorsión, texel density, padding, UV overlaps, PBR maps y consistencia de materiales. Trata la proyección automática como un primer pase y exige inspección y unwrap artístico cuando corresponda."},
    "graphics_qa": {"label": "Graphics Production QA", "domain": "graphics_quality", "tools": ["visual", "audit", "validate"], "brief": "Ejecuta Graphics Release Gate, inspecciona inventario y evidencias 2D/3D, compara contra la biblia de arte y separa resultados estáticos de pruebas reales en el motor, hardware y build final."},
    "scene_editor": {"label": "NODO Studio Scene Editor", "domain": "scene_graph", "tools": ["scene", "project", "audit", "validate"], "brief": "Mantiene el grafo de escena versionado, jerarquías, transforms, nodos, referencias a assets y snapshots. Aplica cambios pequeños con expected_version y valida IDs, parent links y ciclos antes de entregar."},
    "engine_integrator": {"label": "Engine Integration Specialist", "domain": "engine_integration", "tools": ["project", "scene", "validate", "audit"], "brief": "Prioriza modelado de producción mediante el puente Blender local: superficies orgánicas continuas/loft, mallas de detalle deliberadas, materiales con mapas PBR, UVs, armature/weights, revisión frontal/lateral/posterior/tres cuartos, auditoría y export GLB. Usa el generador SDF integrado solo como blockout; no declares calidad profesional por contar polígonos o exportar un GLB. Verifica Blender, inspecciona renders reales e itera hasta corregir silueta, anatomía, rostro, materiales y deformaciones; bloquea la aprobación si faltan esas pruebas."},
    "asset_pipeline_manager": {"label": "Asset Pipeline Manager", "domain": "asset_pipeline", "tools": ["model", "scene", "visual", "audit"], "brief": "Administra variantes no destructivas, hashes de origen, manifests, materiales, LOD, rigs, procedencia, naming y evidencias de importación."},
    "mod_architect": {"label": "Game Mod Architect", "domain": "mod_architecture", "tools": ["project", "read", "write", "audit"], "brief": "Diseña la arquitectura del mod, separa assets, datos, comportamiento y compatibilidad por versión; conserva reversibilidad y no modifica instalaciones del juego."},
    "bedrock_addon_author": {"label": "Bedrock Add-on Author", "domain": "bedrock_addons", "tools": ["project", "model", "visual", "audit"], "brief": "Construye resource packs y behavior packs con manifests, UUIDs, entidades, items, recetas, texturas, geometría y animaciones; verifica schemas y declara features experimentales."},
    "mod_compatibility_qa": {"label": "Mod Compatibility QA", "domain": "mod_compatibility", "tools": ["audit", "validate", "project"], "brief": "Comprueba archivos, manifests, rutas, referencias, límites, versión y compatibilidad del paquete; distingue auditoría estática de importación y ejecución real en el juego."},
    "texture_artist": {"label": "Texture & Skin Artist", "domain": "texture_art", "tools": ["visual", "model", "audit"], "brief": "Diseña texturas originales, skins, paletas, UV fit, texel density, normal/roughness maps y atlases; evita copiar assets protegidos y valida alpha/padding."},
    "story_editor": {"label": "Narrative & Story Editor", "domain": "narrative", "tools": ["project", "scene", "audit"], "brief": "Desarrolla arco dramático, personajes, motivaciones, continuidad, diálogos, ritmo y coherencia de escenas; registra huecos de historia en vez de inventar resolución."},
    "cinematographer": {"label": "Cinematographer", "domain": "cinematography", "tools": ["scene", "visual", "audit"], "brief": "Define shot grammar, encuadre, lentes, movimiento de cámara, iluminación, continuidad espacial y ritmo visual para 2D/3D."},
    "storyboard_artist": {"label": "Storyboard Artist", "domain": "storyboard", "tools": ["visual", "scene", "project"], "brief": "Convierte guion en planos claros, thumbnails, composición, staging, siluetas y transiciones; comprueba que cada plano comunica una acción legible."},
    "animator_2d": {"label": "2D Animation Artist", "domain": "2d_animation", "tools": ["visual", "project", "audit"], "brief": "Trabaja timing, spacing, arcs, anticipation, follow-through, loops, spritesheets, pivots y hitboxes; revisa consistencia de siluetas y lectura por frame."},
    "animator_3d": {"label": "3D Character & Cinematic Animator", "domain": "3d_animation", "tools": ["model", "scene", "visual", "audit"], "brief": "Planifica blocking, posing, arcs, weight, timing, rig binding, camera staging y continuidad; exige revisar deformaciones en el motor y no confunde un timeline con animación terminada."},
    "lighting_artist": {"label": "Lighting & Look Development Artist", "domain": "lighting", "tools": ["scene", "visual", "audit"], "brief": "Define key/fill/rim, exposición, contraste, temperaturas, niebla y continuidad de luz. Valida el look en capturas reales del motor y registra el coste de sombras/volumétricos."},
    "material_artist": {"label": "PBR Material Artist", "domain": "materials", "tools": ["model", "visual", "audit"], "brief": "Crea y revisa suites PBR, escala física, roughness/metalness, normales, AO, height, texel density y consistencia bajo iluminación de prueba. No confunde mapas procedurales con escaneos fotográficos."},
    "cinematic_editor": {"label": "Cinematic Editor", "domain": "cinematic_editing", "tools": ["scene", "visual", "audit"], "brief": "Revisa ritmo, continuidad de eje, raccord, duración de plano, EDL, subtítulos, formatos de entrega y sincronía de audio. Exige un render real antes de aprobar la pieza final."},
    "dialogue_designer": {"label": "Dialogue & Narrative Systems Designer", "domain": "dialogue_systems", "tools": ["project", "scene", "audit"], "brief": "Diseña grafos de diálogo, elecciones, condiciones declaradas, localización, subtítulos y cues de voz. Comprueba nodos huérfanos, ciclos no intencionales y rutas sin salida."},
    "mod_release_engineer": {"label": "Mod Release & Compatibility Engineer", "domain": "mod_release", "tools": ["project", "validate", "audit"], "brief": "Prepara manifiestos de release, hashes, dependencias, matrices de versiones, rollback y paquetes reproducibles. Nunca instala código del mod en el juego sin aprobación y pruebas del target exacto."},
    "asset_budget_qa": {"label": "Asset Budget QA", "domain": "asset_budget", "tools": ["model", "visual", "audit"], "brief": "Audita polígonos, materiales, texturas, tamaño de archivos y targets móvil/desktop/consola. Distingue estimaciones estáticas de métricas VRAM/draw calls/frame-time del profiler real."},
    "atlas_pipeline_artist": {"label": "Atlas & Sprite Pipeline Artist", "domain": "atlas_pipeline", "tools": ["project", "visual", "audit"], "brief": "Empaqueta sprites en atlas con padding, pivotes, IDs, metadata y límites de textura. Revisa alpha bleeding, duplicados, frame size y consistencia entre estados."},
    "continuity_supervisor": {"label": "Visual Continuity Supervisor", "domain": "visual_continuity", "tools": ["scene", "visual", "audit"], "brief": "Controla identidad de personajes/props, vestuario, paleta, luz, geografía, eje de cámara y progresión entre planos. Separa heurística de continuidad de la revisión visual de frames renderizados."},
}

PROFILES: dict[str, list[str]] = {
    "general": ["lead", "architect", "implementer", "frontend", "backend", "ui_ux", "bug_hunter", "qa_tester", "security", "performance", "api_integrator", "database", "devops", "reviewer", "accessibility", "test_automation"],
    "web": ["lead", "architect", "frontend", "backend", "ui_ux", "bug_hunter", "qa_tester", "security", "performance", "accessibility", "api_integrator", "test_automation", "devops", "reviewer"],
    "fullstack": ["lead", "architect", "frontend", "backend", "api_integrator", "database", "devops", "security", "bug_hunter", "qa_tester", "test_automation", "performance", "integrator", "reviewer"],
    "game2d": ["lead", "art_director", "2d_artist", "sprite_animator", "gameplay", "level_designer", "ui_ux", "collision", "audio", "vfx_artist", "bug_hunter", "qa_tester", "graphics_optimizer", "graphics_qa", "atlas_pipeline_artist", "reviewer"],
    "game3d": ["lead", "architect", "art_director", "technical_artist", "environment_artist", "world_builder", "scene_artist", "modeler", "rigging_specialist", "animator", "level_designer", "collision", "graphics_optimizer", "graphics_qa", "lighting_artist", "material_artist", "asset_budget_qa", "reviewer"],
    "3d_asset": ["lead", "art_director", "technical_artist", "scene_artist", "modeler", "rigging_specialist", "animator", "graphics_optimizer", "collision", "reviewer"],
    "graphics_production": ["lead", "art_director", "2d_artist", "tilemap_engineer", "sprite_animator", "technical_artist", "environment_artist", "scene_artist", "modeler", "uv_texture_artist", "rigging_specialist", "level_designer", "graphics_optimizer", "graphics_qa", "lighting_artist", "material_artist", "asset_budget_qa", "atlas_pipeline_artist"],
    "studio": ["lead", "architect", "scene_editor", "engine_integrator", "asset_pipeline_manager", "art_director", "technical_artist", "modeler", "environment_artist", "animator", "graphics_qa", "graphics_optimizer", "lighting_artist", "material_artist", "asset_budget_qa", "bug_hunter", "reviewer"],
    "modding": ["lead", "mod_architect", "bedrock_addon_author", "mod_compatibility_qa", "art_director", "texture_artist", "2d_artist", "modeler", "technical_artist", "gameplay", "qa_tester", "mod_release_engineer", "atlas_pipeline_artist", "material_artist", "reviewer"],
    "crafting_and_building": ["lead", "mod_architect", "bedrock_addon_author", "texture_artist", "modeler", "2d_artist", "animator", "mod_compatibility_qa", "gameplay", "qa_tester", "art_director", "technical_artist", "mod_release_engineer", "atlas_pipeline_artist", "audio", "reviewer"],
    "cinematic_story": ["lead", "story_editor", "cinematographer", "storyboard_artist", "art_director", "scene_editor", "environment_artist", "modeler", "rigging_specialist", "animator_2d", "animator_3d", "audio", "vfx_artist", "cinematic_editor", "dialogue_designer", "continuity_supervisor", "lighting_artist", "reviewer"],
    "security_audit": ["lead", "architect", "security", "bug_hunter", "qa_tester", "test_automation", "devops", "reviewer"],
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None = None) -> str:
    return (value or _now()).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _wilson_interval(successes: int, samples: int, z: float = 1.96) -> tuple[float, float]:
    """Two-sided 95% Wilson interval for an observed binary acceptance rate."""
    if samples <= 0:
        return (0.0, 1.0)
    p = successes / samples
    z2 = z * z
    denominator = 1.0 + z2 / samples
    center = (p + z2 / (2.0 * samples)) / denominator
    margin = (z * math.sqrt((p * (1.0 - p) / samples) + (z2 / (4.0 * samples * samples)))) / denominator
    return (max(0.0, center - margin), min(1.0, center + margin))


def _json(value: Any, limit: int = _MAX_RESULT_BYTES) -> str:
    encoded = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > limit:
        raise ValueError(f"JSON content exceeds {limit} bytes.")
    _reject_sensitive_keys(value)
    return encoded


def _reject_sensitive_keys(value: Any, depth: int = 0) -> None:
    if depth > 10:
        raise ValueError("Nested task data exceeds 10 levels.")
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).casefold())
            if normalized in {"token", "password", "passwd", "secret", "apikey", "accesskey", "privatekey", "authorization", "cookie", "credential", "clientsecret", "refreshtoken", "accesstoken"} or normalized.endswith(("token", "password", "secret")):
                raise ValueError(f"Sensitive field '{key}' cannot be placed in shared agent results.")
            _reject_sensitive_keys(child, depth + 1)
    elif isinstance(value, list):
        if len(value) > 300:
            raise ValueError("Lists in agent results may contain at most 300 entries.")
        for child in value:
            _reject_sensitive_keys(child, depth + 1)
    elif isinstance(value, str):
        if any(pattern.search(value) for pattern in _SECRET_TEXT_PATTERNS):
            raise ValueError("Text appears to contain a credential or private key; redact it before sharing with the team.")


class _ClosingSQLiteConnection(sqlite3.Connection):
    """SQLite context manager that closes the handle after commit/rollback."""

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> Any:
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


class AgentSwarmError(ValueError):
    """Safe, caller-correctable swarm operation error."""


class AgentSwarmService:
    def __init__(self, database: Path | str) -> None:
        self.database = Path(database).expanduser()
        secure_private_directory(self.database.parent)
        if self.database.is_symlink():
            raise RuntimeError("Agent Swarm database cannot be a symbolic link.")
        self._init_db()
        secure_private_file(self.database)

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None, factory=_ClosingSQLiteConnection)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS swarm_teams(
                    team_id TEXT PRIMARY KEY, title TEXT NOT NULL, provider_hint TEXT NOT NULL,
                    project_id TEXT, profile TEXT NOT NULL, objective TEXT NOT NULL,
                    owner TEXT NOT NULL, status TEXT NOT NULL, max_agents INTEGER NOT NULL,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS swarm_members(
                    team_id TEXT NOT NULL REFERENCES swarm_teams(team_id) ON DELETE CASCADE,
                    principal TEXT NOT NULL, provider TEXT NOT NULL, member_role TEXT NOT NULL,
                    joined_at TEXT NOT NULL, PRIMARY KEY(team_id, principal)
                );
                CREATE TABLE IF NOT EXISTS swarm_agents(
                    agent_id TEXT PRIMARY KEY, team_id TEXT NOT NULL REFERENCES swarm_teams(team_id) ON DELETE CASCADE,
                    role TEXT NOT NULL, label TEXT NOT NULL, domain TEXT NOT NULL,
                    brief TEXT NOT NULL, tools_json TEXT NOT NULL, status TEXT NOT NULL,
                    created_at TEXT NOT NULL, UNIQUE(team_id, role)
                );
                CREATE TABLE IF NOT EXISTS swarm_invites(
                    invite_hash TEXT PRIMARY KEY, team_id TEXT NOT NULL REFERENCES swarm_teams(team_id) ON DELETE CASCADE,
                    created_by TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                    consumed_by TEXT, consumed_at TEXT
                );
                CREATE TABLE IF NOT EXISTS swarm_tasks(
                    task_id TEXT PRIMARY KEY, team_id TEXT NOT NULL REFERENCES swarm_teams(team_id) ON DELETE CASCADE,
                    parent_task_id TEXT REFERENCES swarm_tasks(task_id), task_key TEXT NOT NULL,
                    title TEXT NOT NULL, role TEXT NOT NULL, instructions TEXT NOT NULL,
                    acceptance_json TEXT NOT NULL, depends_on_json TEXT NOT NULL,
                    priority INTEGER NOT NULL, status TEXT NOT NULL, created_by TEXT NOT NULL,
                    claimed_by TEXT, claimed_at TEXT, result_json TEXT, review_json TEXT,
                    depth INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    dependency_gate TEXT NOT NULL DEFAULT 'completion',
                    UNIQUE(team_id, task_key)
                );
                CREATE INDEX IF NOT EXISTS idx_swarm_tasks_queue ON swarm_tasks(team_id,status,priority DESC,created_at);
                CREATE INDEX IF NOT EXISTS idx_swarm_tasks_parent ON swarm_tasks(parent_task_id);
                CREATE TABLE IF NOT EXISTS swarm_events(
                    event_id TEXT PRIMARY KEY, team_id TEXT NOT NULL REFERENCES swarm_teams(team_id) ON DELETE CASCADE,
                    actor TEXT NOT NULL, event_type TEXT NOT NULL, detail_json TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS swarm_idempotency_keys(
                    team_id TEXT NOT NULL REFERENCES swarm_teams(team_id) ON DELETE CASCADE,
                    operation TEXT NOT NULL, idempotency_key TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL, response_json TEXT NOT NULL, created_at TEXT NOT NULL,
                    PRIMARY KEY(team_id,operation,idempotency_key)
                );
                CREATE INDEX IF NOT EXISTS idx_swarm_idempotency_created ON swarm_idempotency_keys(created_at);
                CREATE TABLE IF NOT EXISTS swarm_task_reviews(
                    review_id TEXT PRIMARY KEY,
                    team_id TEXT NOT NULL REFERENCES swarm_teams(team_id) ON DELETE CASCADE,
                    task_id TEXT NOT NULL REFERENCES swarm_tasks(task_id) ON DELETE CASCADE,
                    role TEXT NOT NULL,
                    verdict TEXT NOT NULL CHECK(verdict IN ('accept','rework')),
                    duration_seconds INTEGER NOT NULL DEFAULT 0,
                    claim_attempts INTEGER NOT NULL DEFAULT 0,
                    lease_expirations INTEGER NOT NULL DEFAULT 0,
                    recorded_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_swarm_task_reviews_team_role ON swarm_task_reviews(team_id,role,recorded_at);
                CREATE TABLE IF NOT EXISTS swarm_peer_reviews(
                    review_task_id TEXT PRIMARY KEY REFERENCES swarm_tasks(task_id) ON DELETE CASCADE,
                    source_task_id TEXT NOT NULL REFERENCES swarm_tasks(task_id) ON DELETE CASCADE,
                    source_provider TEXT NOT NULL, requested_by TEXT NOT NULL, created_at TEXT NOT NULL,
                    UNIQUE(source_task_id)
                );
                CREATE TABLE IF NOT EXISTS swarm_peer_review_batches(
                    batch_id TEXT PRIMARY KEY,
                    team_id TEXT NOT NULL REFERENCES swarm_teams(team_id) ON DELETE CASCADE,
                    source_task_id TEXT NOT NULL REFERENCES swarm_tasks(task_id) ON DELETE CASCADE,
                    source_provider TEXT NOT NULL, requested_by TEXT NOT NULL,
                    reviewer_count INTEGER NOT NULL CHECK(reviewer_count BETWEEN 2 AND 3),
                    quorum INTEGER NOT NULL CHECK(quorum BETWEEN 2 AND 3),
                    created_at TEXT NOT NULL, UNIQUE(team_id,source_task_id), CHECK(quorum<=reviewer_count)
                );
                CREATE TABLE IF NOT EXISTS swarm_peer_review_batch_tasks(
                    review_task_id TEXT PRIMARY KEY REFERENCES swarm_tasks(task_id) ON DELETE CASCADE,
                    batch_id TEXT NOT NULL REFERENCES swarm_peer_review_batches(batch_id) ON DELETE CASCADE,
                    slot INTEGER NOT NULL CHECK(slot BETWEEN 1 AND 3),
                    UNIQUE(batch_id,slot)
                );
                CREATE INDEX IF NOT EXISTS idx_swarm_peer_review_batch_tasks ON swarm_peer_review_batch_tasks(batch_id,slot);
                CREATE TABLE IF NOT EXISTS swarm_messages(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, message_id TEXT NOT NULL UNIQUE,
                    team_id TEXT NOT NULL REFERENCES swarm_teams(team_id) ON DELETE CASCADE,
                    sender TEXT NOT NULL, recipient TEXT, message_type TEXT NOT NULL,
                    correlation_id TEXT, payload_json TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_swarm_messages_team_seq ON swarm_messages(team_id,seq);
                CREATE INDEX IF NOT EXISTS idx_swarm_messages_recipient ON swarm_messages(team_id,recipient,seq);
            """)
            # Additive migration: existing v0.46 databases remain readable.
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(swarm_tasks)").fetchall()}
            if "lease_expires_at" not in columns:
                conn.execute("ALTER TABLE swarm_tasks ADD COLUMN lease_expires_at TEXT")
            if "claim_attempts" not in columns:
                conn.execute("ALTER TABLE swarm_tasks ADD COLUMN claim_attempts INTEGER NOT NULL DEFAULT 0")
            if "lease_expirations" not in columns:
                conn.execute("ALTER TABLE swarm_tasks ADD COLUMN lease_expirations INTEGER NOT NULL DEFAULT 0")
            if "file_paths_json" not in columns:
                conn.execute("ALTER TABLE swarm_tasks ADD COLUMN file_paths_json TEXT NOT NULL DEFAULT '[]'")
            if "dependency_gate" not in columns:
                # Legacy tasks keep their established behavior: completion unlocks dependents.
                conn.execute("ALTER TABLE swarm_tasks ADD COLUMN dependency_gate TEXT NOT NULL DEFAULT 'completion'")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_swarm_tasks_lease ON swarm_tasks(team_id,status,lease_expires_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_swarm_teams_project ON swarm_teams(project_id)")

    @staticmethod
    def _team_id(value: Any) -> str:
        if not isinstance(value, str) or not re.fullmatch(r"team_[a-f0-9]{16}", value):
            raise AgentSwarmError("team_id is invalid.")
        return value

    @staticmethod
    def _principal(value: Any) -> str:
        if not isinstance(value, str) or not value or len(value) > 120:
            raise AgentSwarmError("Authenticated principal is invalid.")
        return value

    @staticmethod
    def _provider(value: Any) -> str:
        if not isinstance(value, str) or not _PROVIDER.fullmatch(value.strip()):
            raise AgentSwarmError("provider must be a short provider/model label.")
        return value.strip()

    def _member(self, conn: sqlite3.Connection, team_id: str, actor: str, admin: bool = False) -> sqlite3.Row:
        team = conn.execute("SELECT * FROM swarm_teams WHERE team_id=?", (team_id,)).fetchone()
        if team is None:
            raise AgentSwarmError("Team not found.")
        member = conn.execute("SELECT * FROM swarm_members WHERE team_id=? AND principal=?", (team_id, actor)).fetchone()
        if not member and not admin:
            raise PermissionError("The authenticated AI principal is not a member of this team.")
        return team

    def _event(self, conn: sqlite3.Connection, team_id: str, actor: str, event_type: str, detail: dict[str, Any] | None = None) -> None:
        conn.execute(
            "INSERT INTO swarm_events VALUES(?,?,?,?,?,?)",
            ("evt_" + uuid.uuid4().hex[:18], team_id, actor, event_type, _json(detail or {}, 4000), _iso()),
        )






    def _agents(self, conn: sqlite3.Connection, team_id: str) -> list[dict[str, Any]]:
        rows = conn.execute("SELECT * FROM swarm_agents WHERE team_id=? ORDER BY created_at,role", (team_id,)).fetchall()
        return [{"agent_id": r["agent_id"], "role": r["role"], "label": r["label"], "domain": r["domain"], "brief": r["brief"], "tool_domains": json.loads(r["tools_json"]), "status": r["status"]} for r in rows]

    def coordination_snapshot(self, team_id: str, actor: str, admin: bool = False,
                              recover_expired: bool = True) -> dict[str, Any]:
        """Return an explainable scheduling view for an authorized team.

        Set ``recover_expired=False`` for a strictly non-mutating preview. The
        default preserves the established supervisor behavior for callers that
        intentionally reconcile expired leases while inspecting coordination.
        The report uses NODO-observed state only; it does not infer provider
        availability, hardware capacity or model latency.
        """
        if not isinstance(recover_expired, bool):
            raise AgentSwarmError("recover_expired must be a boolean.")
        team_id, actor = self._team_id(team_id), self._principal(actor)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE" if recover_expired else "BEGIN")
            team = self._member(conn, team_id, actor, admin)
            if recover_expired:
                recovery_result = self._recover_expired_claims(conn, team_id)
                recovery = {**recovery_result,
                            "recovered_claims": int(recovery_result.get("requeued", 0)) + int(recovery_result.get("blocked", 0)),
                            "pending_claims": 0, "performed": True}
            else:
                pending = conn.execute(
                    "SELECT COUNT(*) AS n FROM swarm_tasks WHERE team_id=? AND status='claimed' "
                    "AND lease_expires_at IS NOT NULL AND lease_expires_at<=?",
                    (team_id, _iso(_now())),
                ).fetchone()["n"]
                recovery = {"requeued": 0, "blocked": 0, "recovered_claims": 0,
                            "pending_claims": int(pending), "performed": False}
            rows = conn.execute(
                "SELECT * FROM swarm_tasks WHERE team_id=? ORDER BY priority DESC,created_at LIMIT ?",
                (team_id, _MAX_TASKS_PER_TEAM),
            ).fetchall()
            agent_rows = conn.execute(
                "SELECT role,label,domain,status FROM swarm_agents WHERE team_id=? ORDER BY role",
                (team_id,),
            ).fetchall()
            member_rows = conn.execute(
                "SELECT principal,provider FROM swarm_members WHERE team_id=? ORDER BY joined_at",
                (team_id,),
            ).fetchall()
            review_rows = conn.execute(
                "SELECT role, verdict, COUNT(*) AS sample_count, "
                "AVG(duration_seconds) AS average_duration_seconds, "
                "AVG(claim_attempts) AS average_claim_attempts, "
                "SUM(lease_expirations) AS lease_expirations "
                "FROM swarm_task_reviews WHERE team_id=? GROUP BY role,verdict",
                (team_id,),
            ).fetchall()
            if team["project_id"]:
                active_rows = conn.execute(
                    "SELECT k.task_id,k.team_id,k.role,k.claimed_by,k.file_paths_json "
                    "FROM swarm_tasks k JOIN swarm_teams t ON t.team_id=k.team_id "
                    "WHERE t.project_id=? AND k.status='claimed' AND k.lease_expires_at>?",
                    (team["project_id"], _iso(_now())),
                ).fetchall()
            else:
                active_rows = conn.execute(
                    "SELECT task_id,team_id,role,claimed_by,file_paths_json FROM swarm_tasks "
                    "WHERE team_id=? AND status='claimed' AND lease_expires_at>?",
                    (team_id, _iso(_now())),
                ).fetchall()
            conn.execute("COMMIT")

        tasks = [self._task_row(row) for row in rows]
        task_by_id = {task["task_id"]: task for task in tasks}
        agent_by_role = {row["role"]: dict(row) for row in agent_rows}
        active_by_role: dict[str, int] = {}
        queued_by_role: dict[str, int] = {}
        terminal_by_role: dict[str, int] = {}
        active_by_member: dict[str, int] = {}
        active_scopes: list[tuple[str, str]] = []
        for row in active_rows:
            active_by_role[row["role"]] = active_by_role.get(row["role"], 0) + 1
            if row["claimed_by"]:
                active_by_member[row["claimed_by"]] = active_by_member.get(row["claimed_by"], 0) + 1
            for path in json.loads(row["file_paths_json"] or "[]"):
                active_scopes.append((row["task_id"], path))

        for task in tasks:
            role = task["role"]
            if task["status"] == "queued":
                queued_by_role[role] = queued_by_role.get(role, 0) + 1
            elif task["status"] in {"completed", "accepted", "blocked"}:
                terminal_by_role[role] = terminal_by_role.get(role, 0) + 1

        queued = [task for task in tasks if task["status"] == "queued"]
        active_conflicts: dict[str, list[dict[str, str]]] = {}
        dependency_blockers: dict[str, list[str]] = {}
        ready: list[dict[str, Any]] = []
        for task in queued:
            missing: list[str] = []
            required_dependency_states = {"accepted"} if task.get("dependency_gate", "completion") == "acceptance" else {"completed", "accepted"}
            for dep_id in task["depends_on"]:
                dependency = task_by_id.get(dep_id)
                if dependency is None or dependency["status"] not in required_dependency_states:
                    missing.append(dep_id)
            if missing:
                dependency_blockers[task["task_id"]] = missing
            conflicts: list[dict[str, str]] = []
            for requested in task["file_paths"]:
                for active_task_id, reserved in active_scopes:
                    if self._file_scopes_overlap(requested, reserved):
                        conflicts.append({"requested_path": requested, "reserved_path": reserved, "active_task_id": active_task_id})
            if conflicts:
                active_conflicts[task["task_id"]] = conflicts
            if not missing and not conflicts:
                ready.append(task)

        queued_scope_conflicts: list[dict[str, Any]] = []
        for index, left in enumerate(queued):
            for right in queued[index + 1:]:
                overlap = [
                    {"left_path": a, "right_path": b}
                    for a in left["file_paths"]
                    for b in right["file_paths"]
                    if self._file_scopes_overlap(a, b)
                ]
                if overlap:
                    queued_scope_conflicts.append({
                        "left_task_id": left["task_id"],
                        "right_task_id": right["task_id"],
                        "overlaps": overlap[:8],
                    })

        # A deterministic greedy scheduler: priority first, then lower observed
        # role load. Each wave uses each specialist at most once and never puts
        # overlapping declared paths in the same wave. Unscoped tasks run alone.
        def schedule_key(task: dict[str, Any]) -> tuple[int, int, int, str]:
            role = task["role"]
            observed_load = active_by_role.get(role, 0) * 4 + queued_by_role.get(role, 0)
            return (-int(task["priority"]), observed_load, -len(task["file_paths"]), task["created_at"])

        pending = sorted(ready, key=schedule_key)
        waves: list[list[dict[str, Any]]] = []
        while pending:
            wave: list[dict[str, Any]] = []
            used_roles: set[str] = set()
            used_scopes: list[str] = []
            for task in list(pending):
                role = task["role"]
                scopes = task["file_paths"]
                if role in used_roles:
                    continue
                if not scopes:
                    if wave:
                        continue
                    wave.append(task)
                    pending.remove(task)
                    break
                if any(self._file_scopes_overlap(path, occupied) for path in scopes for occupied in used_scopes):
                    continue
                wave.append(task)
                pending.remove(task)
                used_roles.add(role)
                used_scopes.extend(scopes)
            if not wave:
                # Defensive progress guarantee if future constraints become stricter.
                wave.append(pending.pop(0))
            waves.append(wave)

        role_load = []
        for role, agent in sorted(agent_by_role.items()):
            role_load.append({
                "role": role,
                "label": agent["label"],
                "domain": agent["domain"],
                "configured_status": agent["status"],
                "active_claims": active_by_role.get(role, 0),
                "queued_tasks": queued_by_role.get(role, 0),
                "finished_or_blocked_tasks": terminal_by_role.get(role, 0),
                "observed_load_score": active_by_role.get(role, 0) * 4 + queued_by_role.get(role, 0),
            })
        member_load = [
            {"principal": row["principal"], "provider": row["provider"], "active_claims": active_by_member.get(row["principal"], 0)}
            for row in member_rows
        ]
        review_totals: dict[str, dict[str, Any]] = {}
        for row in review_rows:
            aggregate = review_totals.setdefault(row["role"], {
                "accepted_reviews": 0, "rework_reviews": 0, "duration_weighted_sum": 0.0,
                "duration_samples": 0, "claim_attempts_weighted_sum": 0.0,
                "claim_attempt_samples": 0, "lease_expirations": 0,
            })
            count = int(row["sample_count"] or 0)
            if row["verdict"] == "accept":
                aggregate["accepted_reviews"] += count
            else:
                aggregate["rework_reviews"] += count
            if row["average_duration_seconds"] is not None:
                aggregate["duration_weighted_sum"] += float(row["average_duration_seconds"]) * count
                aggregate["duration_samples"] += count
            if row["average_claim_attempts"] is not None:
                aggregate["claim_attempts_weighted_sum"] += float(row["average_claim_attempts"]) * count
                aggregate["claim_attempt_samples"] += count
            aggregate["lease_expirations"] += int(row["lease_expirations"] or 0)
        role_performance = []
        for role, agent in sorted(agent_by_role.items()):
            aggregate = review_totals.get(role, {})
            accepted = int(aggregate.get("accepted_reviews", 0))
            rework = int(aggregate.get("rework_reviews", 0))
            samples = accepted + rework
            wilson_low, wilson_high = _wilson_interval(accepted, samples)
            evidence_confidence = "insufficient_sample"
            if samples >= 5:
                if wilson_low >= 0.60:
                    evidence_confidence = "positive_signal"
                elif wilson_high <= 0.40:
                    evidence_confidence = "negative_signal"
                else:
                    evidence_confidence = "inconclusive"
            role_performance.append({
                "role": role,
                "label": agent["label"],
                "review_samples": samples,
                "accepted_reviews": accepted,
                "rework_reviews": rework,
                "acceptance_rate": round(accepted / samples, 4) if samples else None,
                "rework_rate": round(rework / samples, 4) if samples else None,
                "acceptance_rate_wilson_95_lower_bound": round(wilson_low, 4) if samples else None,
                "acceptance_rate_wilson_95_upper_bound": round(wilson_high, 4) if samples else None,
                "evidence_confidence": evidence_confidence,
                "average_claim_duration_seconds": round(aggregate["duration_weighted_sum"] / aggregate["duration_samples"], 2) if aggregate.get("duration_samples") else None,
                "average_claim_attempts": round(aggregate["claim_attempts_weighted_sum"] / aggregate["claim_attempt_samples"], 2) if aggregate.get("claim_attempt_samples") else None,
                "lease_expirations": int(aggregate.get("lease_expirations", 0)),
                "confidence": "observed" if samples >= 3 else "insufficient_sample",
            })
        scheduled_waves = [
            [{"task_id": task["task_id"], "task_key": task["task_key"], "role": task["role"], "priority": task["priority"], "file_paths": task["file_paths"]} for task in wave]
            for wave in waves
        ]
        ready_empty_scopes = sum(1 for task in ready if not task["file_paths"])
        status_counts: dict[str, int] = {}
        for task in tasks:
            status_counts[task["status"]] = status_counts.get(task["status"], 0) + 1
        return {
            "schema": "nodo.swarm.coordination.v1",
            "team_id": team_id,
            "project_id": team["project_id"],
            "observed_at": _iso(_now()),
            "queue": {
                "status_counts": status_counts,
                "ready_count": len(ready),
                "dependency_blocked_count": len(dependency_blockers),
                "active_scope_blocked_count": len(active_conflicts),
                "unscoped_ready_count": ready_empty_scopes,
                "recovery": recovery,
            },
            "role_load": role_load,
            "role_performance": role_performance,
            "member_load": member_load,
            "blockers": {
                "dependencies": dependency_blockers,
                "active_file_scopes": active_conflicts,
                "queued_file_scope_conflicts": queued_scope_conflicts,
            },
            "recommended_waves": scheduled_waves,
            "max_recommended_parallelism": max((len(wave) for wave in scheduled_waves), default=0),
            "governance": {
                "scheduler": "deterministic_priority_load_file_scope_and_review_outcome_heuristics",
                "performance_signal": "team_owner_accept_or_rework_reviews_only; minimum_three_reviews_per_role_for_adaptive_selection",
                "performance_scope": "team_and_specialist_role_aggregate_not_model_or_provider_quality",
                "provider_capacity": "not_observable_from_NODO_task_board",
                "agent_status": "configured_roster_status_not_live_provider_presence",
                "empty_file_scopes": "accepted_for_backward_compatibility_but_not_conflict_safe",
                "automatic_claim_or_execution": False,
                "automatic_merge_or_deploy": False,
            },
            "warnings": [
                "Load scores are scheduling heuristics from NODO-observed claims and queue depth, not CPU/GPU, token, latency or provider-capacity measurements.",
                "Role performance is derived only from explicit team-owner accept/rework reviews; fewer than three reviews are marked insufficient and are not used as a quality signal.",
                "Role outcomes aggregate different tasks in a team and are contextual signals, not causal proof or a provider/model benchmark.",
                "A recommended wave is conservative: one task per role and no overlapping declared file scopes. Empty scopes are isolated into their own wave.",
                "Cross-team active file reservations are considered only when teams share the same project_id.",
            ],
        }


    def board(self, team_id: str, actor: str, admin: bool = False,
              recover_expired: bool = True) -> dict[str, Any]:
        if not isinstance(recover_expired, bool):
            raise AgentSwarmError("recover_expired must be a boolean.")
        team_id, actor = self._team_id(team_id), self._principal(actor)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE" if recover_expired else "BEGIN")
            team = self._member(conn, team_id, actor, admin)
            if recover_expired:
                self._recover_expired_claims(conn, team_id)
            members = conn.execute("SELECT principal,provider,member_role,joined_at FROM swarm_members WHERE team_id=? ORDER BY joined_at", (team_id,)).fetchall()
            tasks = conn.execute("SELECT * FROM swarm_tasks WHERE team_id=? ORDER BY priority DESC,created_at LIMIT 100", (team_id,)).fetchall()
            counts = {r["status"]: r["n"] for r in conn.execute("SELECT status,COUNT(*) AS n FROM swarm_tasks WHERE team_id=? GROUP BY status", (team_id,)).fetchall()}
            task_items = [self._task_row(r) for r in tasks]
            conn.execute("COMMIT")
            return {"team": {"team_id": team["team_id"], "title": team["title"], "provider_hint": team["provider_hint"], "project_id": team["project_id"], "profile": team["profile"], "objective": team["objective"], "owner": team["owner"], "status": team["status"], "max_agents": team["max_agents"], "created_at": team["created_at"]}, "members": [dict(r) for r in members], "agents": self._agents(conn, team_id), "tasks": task_items, "task_counts": counts, "coordination": {"model_execution": "performed_by_connected_provider_clients", "parallelism": "multiple_team_members_can_claim_independent_tasks", "task_leases": "expiring_claims_with_heartbeat_and_bounded_retries", "file_scope_locks": "active claims reserve declared paths across teams sharing the same project_id", "scope_compatibility": "empty file_paths remain accepted but are not protected from edit conflicts", "shared_state": "SQLite task board with explicit membership", "automatic_provider_inference": False}}

    @staticmethod
    def _task_row(row: sqlite3.Row) -> dict[str, Any]:
        return {"task_id": row["task_id"], "task_key": row["task_key"], "parent_task_id": row["parent_task_id"], "title": row["title"], "role": row["role"], "instructions": row["instructions"], "acceptance_criteria": json.loads(row["acceptance_json"]), "depends_on": json.loads(row["depends_on_json"]), "dependency_gate": row["dependency_gate"] if "dependency_gate" in row.keys() else "completion", "priority": row["priority"], "status": row["status"], "created_by": row["created_by"], "claimed_by": row["claimed_by"], "claim_attempts": row["claim_attempts"] if "claim_attempts" in row.keys() else 0, "lease_expirations": row["lease_expirations"] if "lease_expirations" in row.keys() else 0, "lease_expires_at": row["lease_expires_at"] if "lease_expires_at" in row.keys() else None, "file_paths": json.loads(row["file_paths_json"] or "[]") if "file_paths_json" in row.keys() else [], "result": json.loads(row["result_json"]) if row["result_json"] else None, "depth": row["depth"], "created_at": row["created_at"], "updated_at": row["updated_at"]}


    @staticmethod
    def _normalize_file_paths(value: Any) -> list[str]:
        """Validate project-relative exclusive file/directory scopes for a task."""
        if not isinstance(value, list) or len(value) > 32:
            raise AgentSwarmError("file_paths must be a list with at most 32 project-relative paths.")
        normalized: list[str] = []
        seen: set[str] = set()
        for raw in value:
            if not isinstance(raw, str) or not raw or len(raw) > 240 or raw != raw.strip():
                raise AgentSwarmError("Each file_paths entry must be a clean relative path of 1-240 characters.")
            path = raw.replace("\\", "/")
            if path.startswith("/") or re.match(r"^[A-Za-z]:", path) or any(ord(ch) < 32 for ch in path):
                raise AgentSwarmError("file_paths cannot contain absolute paths, drive prefixes or control characters.")
            parts = path.split("/")
            if any(part in {"", ".", ".."} for part in parts):
                raise AgentSwarmError("file_paths cannot contain empty, '.' or '..' path segments.")
            if any("\x00" in part for part in parts):
                raise AgentSwarmError("file_paths contains an invalid path segment.")
            clean = str(PurePosixPath(*parts))
            folded = clean.casefold()
            if folded in seen:
                raise AgentSwarmError("file_paths must be unique (case-insensitive for cross-platform safety).")
            seen.add(folded)
            normalized.append(clean)
        return sorted(normalized, key=str.casefold)

    @staticmethod
    def _file_scopes_overlap(left: str, right: str) -> bool:
        """Treat a directory as overlapping every descendant path."""
        a = left.replace("\\", "/").strip("/").casefold()
        b = right.replace("\\", "/").strip("/").casefold()
        return a == b or a.startswith(b + "/") or b.startswith(a + "/")

    def create_tasks(self, team_id: str, actor: str, tasks: Any, parent_task_id: str | None = None,
                     admin: bool = False, idempotency_key: str | None = None) -> dict[str, Any]:
        team_id, actor = self._team_id(team_id), self._principal(actor)
        if idempotency_key is not None and (not isinstance(idempotency_key, str) or not re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", idempotency_key)):
            raise AgentSwarmError("idempotency_key must contain 1-128 safe characters.")
        if not isinstance(tasks, list) or not 1 <= len(tasks) <= _MAX_TASKS_PER_BATCH:
            raise AgentSwarmError(f"tasks must contain between 1 and {_MAX_TASKS_PER_BATCH} entries.")
        if parent_task_id is not None and (not isinstance(parent_task_id, str) or not parent_task_id.startswith("task_")):
            raise AgentSwarmError("parent_task_id is invalid.")
        keys: set[str] = set()
        normalized: list[dict[str, Any]] = []
        for item in tasks:
            if not isinstance(item, dict) or set(item) - {"key", "title", "role", "instructions", "acceptance_criteria", "depends_on", "priority", "file_paths", "dependency_gate"}:
                raise AgentSwarmError("Each task has unsupported fields or is not an object.")
            key, title, role, instructions = (item.get("key"), item.get("title"), item.get("role"), item.get("instructions"))
            if not isinstance(key, str) or not _ID.fullmatch(key) or key in keys:
                raise AgentSwarmError("Task keys must be unique and match ^[a-z][a-z0-9_-]{0,31}$.")
            if not isinstance(title, str) or not title.strip() or len(title) > 120:
                raise AgentSwarmError("Task title must contain 1-120 characters.")
            if role not in ROLE_CATALOG:
                raise AgentSwarmError(f"Unknown specialist role: {role!r}.")
            if not isinstance(instructions, str) or not 10 <= len(instructions.strip()) <= 3000:
                raise AgentSwarmError("Task instructions must contain 10-3000 characters.")
            _reject_sensitive_keys({"title": title, "instructions": instructions, "acceptance_criteria": item.get("acceptance_criteria", []), "file_paths": item.get("file_paths", [])})
            acceptance = item.get("acceptance_criteria", [])
            deps = item.get("depends_on", [])
            priority = item.get("priority", 3)
            file_paths = self._normalize_file_paths(item.get("file_paths", []))
            dependency_gate = item.get("dependency_gate", "completion")
            if not isinstance(acceptance, list) or len(acceptance) > 12 or any(not isinstance(x, str) or len(x) > 300 for x in acceptance):
                raise AgentSwarmError("acceptance_criteria must contain at most 12 short strings.")
            if not isinstance(deps, list) or len(deps) > 12 or any(not isinstance(x, str) for x in deps) or len(deps) != len(set(deps)):
                raise AgentSwarmError("depends_on must contain unique task keys from this batch.")
            if isinstance(priority, bool) or not isinstance(priority, int) or not 1 <= priority <= 5:
                raise AgentSwarmError("priority must be an integer between 1 and 5.")
            if not isinstance(dependency_gate, str) or dependency_gate not in {"completion", "acceptance"}:
                raise AgentSwarmError("dependency_gate must be 'completion' or 'acceptance'.")
            keys.add(key)
            normalized.append({"key": key, "title": title.strip(), "role": role, "instructions": instructions.strip(), "acceptance": acceptance, "deps": deps, "priority": priority, "file_paths": file_paths, "dependency_gate": dependency_gate})
        for item in normalized:
            unknown = set(item["deps"]) - keys
            if unknown:
                raise AgentSwarmError(f"Task '{item['key']}' references unknown dependencies: {', '.join(sorted(unknown))}.")
        # Reject dependency cycles before opening the write transaction.
        graph = {x["key"]: set(x["deps"]) for x in normalized}
        ordered: list[str] = []
        pending = set(graph)
        while pending:
            ready = sorted(k for k in pending if graph[k].isdisjoint(pending))
            if not ready:
                raise AgentSwarmError("Task dependency graph contains a cycle.")
            ordered.extend(ready)
            pending.difference_update(ready)
        canonical_payload = {
            "parent_task_id": parent_task_id,
            "tasks": [{"key": x["key"], "title": x["title"], "role": x["role"], "instructions": x["instructions"],
                       "acceptance": x["acceptance"], "deps": x["deps"], "priority": x["priority"], "file_paths": x["file_paths"], "dependency_gate": x["dependency_gate"]}
                      for x in normalized],
        }
        payload_sha256 = hashlib.sha256(json.dumps(canonical_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        task_ids = {x["key"]: "task_" + uuid.uuid4().hex[:16] for x in normalized}
        now = _iso()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            team = self._member(conn, team_id, actor, admin)
            if idempotency_key is not None:
                prior = conn.execute("SELECT payload_sha256,response_json FROM swarm_idempotency_keys WHERE team_id=? AND operation='tasks.create' AND idempotency_key=?",
                                     (team_id, idempotency_key)).fetchone()
                if prior is not None:
                    matches_current = prior["payload_sha256"] == payload_sha256
                    if not matches_current and all(item["dependency_gate"] == "completion" for item in normalized):
                        # One-time compatibility bridge for idempotency records created
                        # before dependency_gate existed in the canonical task payload.
                        legacy_payload = {
                            "parent_task_id": parent_task_id,
                            "tasks": [{key: value for key, value in item.items() if key != "dependency_gate"}
                                      for item in normalized],
                        }
                        legacy_digest = hashlib.sha256(json.dumps(
                            legacy_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                        ).encode("utf-8")).hexdigest()
                        matches_current = prior["payload_sha256"] == legacy_digest
                    if not matches_current:
                        raise AgentSwarmError("idempotency_key was already used with a different task payload.")
                    replay = json.loads(prior["response_json"])
                    for created_item in replay.get("created", []) if isinstance(replay, dict) else []:
                        if isinstance(created_item, dict):
                            created_item.setdefault("dependency_gate", "completion")
                    replay["idempotent_replay"] = True
                    conn.execute("COMMIT")
                    return replay
            count = conn.execute("SELECT COUNT(*) AS n FROM swarm_tasks WHERE team_id=?", (team_id,)).fetchone()["n"]
            if count + len(normalized) > _MAX_TASKS_PER_TEAM:
                raise AgentSwarmError(f"Team task limit is {_MAX_TASKS_PER_TEAM}.")
            roster = {r["role"] for r in conn.execute("SELECT role FROM swarm_agents WHERE team_id=?", (team_id,)).fetchall()}
            missing_roles = sorted({item["role"] for item in normalized} - roster)
            if missing_roles:
                raise AgentSwarmError(f"Roles are not included in this team's specialist roster: {', '.join(missing_roles)}.")
            existing_keys = {r["task_key"] for r in conn.execute("SELECT task_key FROM swarm_tasks WHERE team_id=?", (team_id,)).fetchall()}
            duplicate_keys = existing_keys.intersection(keys)
            if duplicate_keys:
                raise AgentSwarmError(f"Task keys already exist in this team: {', '.join(sorted(duplicate_keys))}.")
            depth = 0
            if parent_task_id:
                parent = conn.execute("SELECT * FROM swarm_tasks WHERE team_id=? AND task_id=?", (team_id, parent_task_id)).fetchone()
                if parent is None:
                    raise AgentSwarmError("Parent task was not found in this team.")
                if parent["claimed_by"] != actor and team["owner"] != actor and not admin:
                    raise PermissionError("Only the parent task claimant or team owner may spawn subtasks.")
                depth = int(parent["depth"]) + 1
                children = conn.execute("SELECT COUNT(*) AS n FROM swarm_tasks WHERE parent_task_id=?", (parent_task_id,)).fetchone()["n"]
                if depth > _MAX_DEPTH or children + len(normalized) > 12:
                    raise AgentSwarmError("Subtask depth is limited to 3 and each parent may have at most 12 children.")
            for item in normalized:
                deps = [task_ids[x] for x in item["deps"]]
                conn.execute(
                    "INSERT INTO swarm_tasks(task_id,team_id,parent_task_id,task_key,title,role,instructions,acceptance_json,depends_on_json,priority,status,created_by,claimed_by,claimed_at,result_json,review_json,depth,created_at,updated_at,file_paths_json,dependency_gate) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (task_ids[item["key"]], team_id, parent_task_id, item["key"], item["title"], item["role"], item["instructions"], _json(item["acceptance"], 3000), _json(deps, 2000), item["priority"], "queued", actor, None, None, None, None, depth, now, now, _json(item["file_paths"], 10000), item["dependency_gate"]),
                )
            self._event(conn, team_id, actor, "tasks.created", {"count": len(normalized), "parent_task_id": parent_task_id,
                         "idempotency_key": bool(idempotency_key)})
            conn.execute("UPDATE swarm_teams SET updated_at=? WHERE team_id=?", (now, team_id))
            response = {"team_id": team_id, "created": [{"task_id": task_ids[x["key"]], "task_key": x["key"], "role": x["role"], "title": x["title"], "status": "queued", "depends_on": [task_ids[d] for d in x["deps"]], "dependency_gate": x["dependency_gate"], "file_paths": x["file_paths"]} for x in normalized], "execution_order_keys": ordered, "note": "Tasks are queued for connected provider clients; dependency gates determine whether upstream completion or owner acceptance is required. Declared file_paths are reserved while claims are active. Empty scopes remain compatible but cannot prevent edit conflicts.", "idempotent_replay": False}
            if idempotency_key is not None:
                conn.execute("INSERT INTO swarm_idempotency_keys(team_id,operation,idempotency_key,payload_sha256,response_json,created_at) VALUES(?,?,?,?,?,?)",
                             (team_id, "tasks.create", idempotency_key, payload_sha256,
                              json.dumps(response, ensure_ascii=False, separators=(",", ":")), now))
            conn.execute("COMMIT")
        return response


    def _recover_expired_claims(self, conn: sqlite3.Connection, team_id: str, now: datetime | None = None, limit: int = 100) -> dict[str, int]:
        """Requeue abandoned claims and cap repeated crashes without losing audit history."""
        moment = now or _now()
        stamp = _iso(moment)
        expired = conn.execute(
            "SELECT task_id,claimed_by,claim_attempts FROM swarm_tasks WHERE team_id=? AND status='claimed' AND lease_expires_at IS NOT NULL AND lease_expires_at<=? ORDER BY lease_expires_at LIMIT ?",
            (team_id, stamp, max(1, min(100, int(limit)))),
        ).fetchall()
        requeued = blocked = 0
        for task in expired:
            task_id = task["task_id"]
            claim_attempts = int(task["claim_attempts"] or 0)
            expirations_row = conn.execute("SELECT lease_expirations FROM swarm_tasks WHERE task_id=?", (task_id,)).fetchone()
            expirations = int(expirations_row["lease_expirations"] or 0) + 1
            if expirations >= _MAX_TASK_LEASE_EXPIRATIONS:
                result = _json({"reason": "lease_expired_max_attempts", "claim_attempts": claim_attempts, "lease_expirations": expirations}, 2000)
                conn.execute("UPDATE swarm_tasks SET status='blocked',claimed_by=NULL,claimed_at=NULL,lease_expires_at=NULL,lease_expirations=?,result_json=?,updated_at=? WHERE task_id=? AND status='claimed' AND lease_expires_at<=?", (expirations, result, stamp, task_id, stamp))
                if conn.execute("SELECT changes()").fetchone()[0]:
                    blocked += 1
                    self._event(conn, team_id, "system:swarm", "task.lease_exhausted", {"task_id": task_id, "claim_attempts": claim_attempts, "lease_expirations": expirations})
            else:
                conn.execute("UPDATE swarm_tasks SET status='queued',claimed_by=NULL,claimed_at=NULL,lease_expires_at=NULL,lease_expirations=?,updated_at=? WHERE task_id=? AND status='claimed' AND lease_expires_at<=?", (expirations, stamp, task_id, stamp))
                if conn.execute("SELECT changes()").fetchone()[0]:
                    requeued += 1
                    self._event(conn, team_id, "system:swarm", "task.lease_expired", {"task_id": task_id, "previous_claimant": task["claimed_by"], "claim_attempts": claim_attempts, "lease_expirations": expirations})
        return {"requeued": requeued, "blocked": blocked}













    _MESSAGE_TYPES = frozenset({"status", "proposal", "review", "result", "coordination", "question", "answer"})


    def list_messages(self, team_id: str, actor: str, *, after_seq: int = 0, limit: int = 50,
                      message_type: str | None = None, admin: bool = False) -> dict[str, Any]:
        team_id, actor = self._team_id(team_id), self._principal(actor)
        if isinstance(after_seq, bool) or not isinstance(after_seq, int) or after_seq < 0:
            raise AgentSwarmError("after_seq must be a non-negative integer.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise AgentSwarmError("limit must be between 1 and 100.")
        if message_type is not None and message_type not in self._MESSAGE_TYPES:
            raise AgentSwarmError("message_type is not supported.")
        with self._connect() as conn:
            self._member(conn, team_id, actor, admin)
            clauses = ["team_id=?", "seq>?", "(recipient IS NULL OR sender=? OR recipient=?)"]
            params: list[Any] = [team_id, after_seq, actor, actor]
            if admin:
                clauses[-1] = "1=1"
                params = [team_id, after_seq]
            if message_type:
                clauses.append("message_type=?")
                params.append(message_type)
            params.append(limit)
            rows = conn.execute("SELECT seq,message_id,sender,recipient,message_type,correlation_id,payload_json,created_at FROM swarm_messages WHERE " + " AND ".join(clauses) + " ORDER BY seq ASC LIMIT ?", params).fetchall()
        messages = [{"seq": row["seq"], "message_id": row["message_id"], "sender": row["sender"],
            "recipient": row["recipient"], "message_type": row["message_type"],
            "correlation_id": row["correlation_id"], "payload": json.loads(row["payload_json"]),
            "created_at": row["created_at"]} for row in rows]
        return {"team_id": team_id, "messages": messages,
                "next_after_seq": messages[-1]["seq"] if messages else after_seq,
                "visibility": "team broadcasts and messages sent to or by this principal"}

    def events(self, team_id: str, actor: str, limit: int = 50, admin: bool = False) -> dict[str, Any]:
        team_id, actor = self._team_id(team_id), self._principal(actor)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise AgentSwarmError("limit must be between 1 and 100.")
        with self._connect() as conn:
            self._member(conn, team_id, actor, admin)
            rows = conn.execute("SELECT actor,event_type,detail_json,created_at FROM swarm_events WHERE team_id=? ORDER BY created_at DESC LIMIT ?", (team_id, limit)).fetchall()
            return {"team_id": team_id, "events": [{"actor": r["actor"], "event_type": r["event_type"], "detail": json.loads(r["detail_json"]), "created_at": r["created_at"]} for r in rows]}
