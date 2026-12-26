"""Actionable map from recurring AI-production failures to real NODO tools.

The catalog distinguishes deterministic local checks from guided workflows and
problems that still need a visual model, editor, target engine, or human review.
It never claims that a tool can fix a gap merely because it can detect it.
"""
from __future__ import annotations

from typing import Any


DOMAINS = ("image", "code", "2d", "3d", "web_app", "audio", "video", "data_docs", "security", "workflow")

# Every tool identifier is validated against the live registry at assessment time.
GAPS: tuple[dict[str, Any], ...] = (
    # IMAGE / VISUAL OUTPUT
    {"id": "image_text_accuracy", "domain": "image", "problem": "Texto incrustado ilegible, mal escrito o inconsistente", "why": "Los modelos generativos no garantizan ortografía, tipografía exacta ni cadenas literales.", "diagnostic_tools": [], "repair_tools": ["dev_graphics_prompt_generate", "dev_file_write"], "verification_tools": [], "mode": "guided_change", "limits": "NODO puede separar texto en SVG/HTML editable y validar dimensiones; no hace OCR semántico ni corrige automáticamente cada palabra dentro de un bitmap."},
    {"id": "image_anatomy_geometry", "domain": "image", "problem": "Anatomía, manos, perspectiva o geometría visual incorrectas", "why": "Una imagen puede parecer plausible y aun así violar estructura espacial o anatomía.", "diagnostic_tools": [], "repair_tools": ["dev_graphics_prompt_generate", "dev_graphics_style_bible_generate"], "verification_tools": [], "mode": "external_required", "limits": "Las métricas de píxeles no entienden anatomía; requiere revisión visual experta o modelo de visión externo y, normalmente, regeneración/inpainting."},
    {"id": "image_identity_consistency", "domain": "image", "problem": "El personaje o producto cambia entre imágenes", "why": "La identidad visual puede derivar entre prompts, semillas, encuadres y generaciones.", "diagnostic_tools": [], "repair_tools": ["dev_graphics_style_bible_generate", "dev_graphics_prompt_generate"], "verification_tools": [], "mode": "external_required", "limits": "NODO puede construir una biblia visual y comparar entregables; no garantiza identidad biométrica/semántica ni controla por sí solo el generador externo."},
    {"id": "image_transparency_matte", "domain": "image", "problem": "Fondo no transparente, halos o bordes recortados", "why": "La imagen puede traer un fondo opaco o contaminación de color en el borde alfa.", "diagnostic_tools": [], "repair_tools": ["dev_file_write", "dev_2d_background_generate"], "verification_tools": [], "mode": "guided_change", "limits": "NODO comprueba canal alfa y cobertura; no segmenta objetos fotográficos complejos ni realiza matting neuronal."},
    {"id": "image_size_color_profile", "domain": "image", "problem": "Resolución, relación de aspecto o formato de salida incorrectos", "why": "La generación puede ignorar dimensiones exactas o exportar un formato inadecuado.", "diagnostic_tools": [], "repair_tools": ["dev_graphics_prompt_generate", "dev_file_write"], "verification_tools": [], "mode": "local_output", "limits": "La auditoría PNG mide dimensiones reales y alfa; no realiza un reescalado inteligente ni certifica perfiles ICC en esta versión."},
    {"id": "image_visual_artifacts", "domain": "image", "problem": "Ruido, artefactos, duplicaciones o detalles deformados", "why": "Los defectos de difusión pueden ser sutiles y depender del contexto de la imagen.", "diagnostic_tools": [], "repair_tools": ["dev_graphics_prompt_generate"], "verification_tools": [], "mode": "external_required", "limits": "El análisis local detecta estructura, integridad y alfa; no clasifica artefactos perceptuales sin un evaluador de visión."},
    {"id": "image_style_color_drift", "domain": "image", "problem": "Paleta, iluminación o estilo inconsistentes", "why": "Las generaciones separadas no comparten necesariamente una dirección de arte estable.", "diagnostic_tools": [], "repair_tools": ["dev_graphics_style_bible_generate", "dev_graphics_prompt_generate", "dev_material_texture_generate"], "verification_tools": [], "mode": "guided_change", "limits": "NODO define referencias y presets; la aprobación estética sigue siendo humana y la comparación no implica similitud semántica."},
    {"id": "image_editability_layers", "domain": "image", "problem": "Imagen final no editable o sin capas/vector", "why": "La salida raster aplana objetos, texto y efectos.", "diagnostic_tools": [], "repair_tools": ["dev_2d_background_generate", "dev_file_write"], "verification_tools": [], "mode": "local_output", "limits": "NODO crea SVG vectoriales y fuentes editables para piezas compatibles; no reconstruye automáticamente un PSD/AI complejo desde un PNG."},

    # CODE
    {"id": "code_syntax_errors", "domain": "code", "problem": "Errores de sintaxis, JSON inválido o CSS mal balanceado", "why": "La generación de código puede producir delimitadores, bloques o estructuras incompletas.", "diagnostic_tools": [], "repair_tools": ["dev_patch_apply", "viewcode_change_propose"], "verification_tools": [], "mode": "guided_change", "limits": "La validación es estática; cualquier parche requiere revisión y aprobación explícita."},
    {"id": "code_hallucinated_api", "domain": "code", "problem": "APIs, métodos, paquetes o parámetros inventados", "why": "El modelo puede mezclar versiones o generar interfaces inexistentes.", "diagnostic_tools": [], "repair_tools": ["dev_patch_apply", "viewcode_change_propose"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "external_required", "limits": "La revisión estática no conoce todos los contratos externos; la verificación necesita documentación/versiones y ejecución controlada del proyecto."},
    {"id": "code_missing_imports_types", "domain": "code", "problem": "Imports ausentes, nombres no definidos o incompatibilidades de tipos", "why": "Los fragmentos generados pueden omitir contexto del proyecto o dependencias.", "diagnostic_tools": [], "repair_tools": ["dev_patch_apply", "viewcode_change_propose"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "guided_change", "limits": "AST y chequeos sintácticos no reemplazan type-checkers ni un build del stack real."},
    {"id": "code_logic_bugs", "domain": "code", "problem": "Lógica incorrecta, estados imposibles o errores de borde", "why": "El código puede compilar pero implementar reglas equivocadas.", "diagnostic_tools": [], "repair_tools": ["dev_patch_apply"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "guided_change", "limits": "La caza estática encuentra señales; no demuestra corrección semántica sin tests y criterios de aceptación."},
    {"id": "code_security_vulnerabilities", "domain": "code", "problem": "Secretos, inyección, rutas inseguras o controles de acceso débiles", "why": "Los modelos pueden priorizar funcionalidad sobre el modelo de amenazas.", "diagnostic_tools": ["cyber_static_code_audit", "cyber_threat_model"], "repair_tools": ["cyber_patch_preview", "dev_patch_apply"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "guided_change", "limits": "Los hallazgos estáticos no equivalen a pentest ni certificación; usar únicamente activos propios/autorizados."},
    {"id": "code_regressions", "domain": "code", "problem": "Un arreglo rompe funciones que antes funcionaban", "why": "Los cambios locales pueden afectar contratos y dependencias indirectas.", "diagnostic_tools": [], "repair_tools": ["dev_patch_apply", "dev_patch_restore"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "guided_change", "limits": "Los backups y diffs protegen cambios; la regresión completa depende de cobertura de pruebas real."},
    {"id": "code_runtime_environment", "domain": "code", "problem": "Funciona en un entorno y falla en otro", "why": "Versiones, sistema operativo, variables y dependencias divergen.", "diagnostic_tools": ["dev_environment_probe"], "repair_tools": ["dev_prompt_generate", "dev_patch_apply"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "external_required", "limits": "NODO puede comparar diagnósticos aportados; no reproduce todo hardware, OS ni servicio de producción por defecto."},
    {"id": "code_performance", "domain": "code", "problem": "Lentitud, consumo alto o bloqueos", "why": "El modelo no dispone necesariamente de perfiles reales ni datos representativos.", "diagnostic_tools": ["nodo_tool_registry_health"], "repair_tools": ["dev_patch_apply"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "external_required", "limits": "No se inventan mejoras de rendimiento: se requiere perfilado medido en el hardware y carga objetivo."},

    # 2D
    {"id": "2d_sprite_frame_jitter", "domain": "2d", "problem": "Sprites que saltan, vibran o cambian de escala entre frames", "why": "Pivotes, centroides, siluetas y tiempos no permanecen coherentes.", "diagnostic_tools": [], "repair_tools": ["dev_2d_sprite_sheet_generate", "dev_2d_animation_pipeline_generate"], "verification_tools": [], "mode": "guided_change", "limits": "Las métricas de centroides/bounds son señales geométricas; movimientos intencionales pueden parecer saltos."},
    {"id": "2d_bad_pivots_hitboxes", "domain": "2d", "problem": "Pivotes o hitboxes desalineados", "why": "Las cajas de colisión no siguen la silueta ni el punto de apoyo.", "diagnostic_tools": [], "repair_tools": ["dev_2d_sprite_sheet_generate", "dev_2d_animation_pipeline_generate"], "verification_tools": [], "mode": "guided_change", "limits": "La herramienta puede proponer y validar geometría declarada; la sensación final se prueba con el controller del juego."},
    {"id": "2d_tiles_seams", "domain": "2d", "problem": "Tiles con costuras, conexiones incorrectas o autotiling roto", "why": "Las reglas vecinales, márgenes o padding del atlas pueden no coincidir.", "diagnostic_tools": [], "repair_tools": ["dev_2d_autotile_generate", "dev_2d_blob_autotile_generate", "dev_2d_atlas_layout_generate"], "verification_tools": [], "mode": "local_output", "limits": "NODO genera atlas y manifest; el import y las reglas del motor deben probarse en el juego destino."},
    {"id": "2d_level_unplayable", "domain": "2d", "problem": "Saltos imposibles, spawn atrapado o salida inalcanzable", "why": "La topología del nivel no garantiza una ruta jugable.", "diagnostic_tools": [], "repair_tools": ["dev_2d_level_layout_generate", "dev_2d_tiled_map_package_generate"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "guided_change", "limits": "La alcanzabilidad es heurística; gravedad, aceleración, coyote time y controller real requieren prueba in-engine."},
    {"id": "2d_atlas_overflow", "domain": "2d", "problem": "Atlas demasiado grande, padding insuficiente o recursos duplicados", "why": "La composición puede ignorar límites de textura y filtrado.", "diagnostic_tools": [], "repair_tools": ["dev_2d_atlas_layout_generate", "dev_2d_atlas_generate"], "verification_tools": [], "mode": "local_output", "limits": "El layout valida posiciones y padding; el filtrado, compresión y memoria final dependen del importador de destino."},
    {"id": "2d_collision_errors", "domain": "2d", "problem": "Colisiones falsas, huecos o solapamientos", "why": "Las cajas y shapes pueden no coincidir con el arte o el terreno.", "diagnostic_tools": [], "repair_tools": ["studio_scene_edit", "dev_2d_level_layout_generate"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "guided_change", "limits": "El análisis es broad-phase; el motor debe confirmar colisión estrecha y física real."},
    {"id": "2d_visual_inconsistency", "domain": "2d", "problem": "Escala, paleta o estilo visual desparejos", "why": "Assets generados por separado no comparten restricciones visuales.", "diagnostic_tools": [], "repair_tools": ["dev_graphics_style_bible_generate", "dev_graphics_prompt_generate"], "verification_tools": [], "mode": "guided_change", "limits": "La consistencia de estilo necesita revisión perceptual humana o modelo de visión."},

    # 3D
    {"id": "3d_bad_topology", "domain": "3d", "problem": "Malla con agujeros, degenerados o edges no-manifold", "why": "La geometría puede verse bien en una vista pero fallar en subdivisión, colisión o impresión.", "diagnostic_tools": [], "repair_tools": ["dev_3d_mesh_repair"], "verification_tools": [], "mode": "guided_change", "limits": "La reparación conservadora solo cubre OBJ y no resuelve retopología artística o topología anatómica compleja."},
    {"id": "3d_rig_weight_errors", "domain": "3d", "problem": "Pesos que no suman 1, joints inválidos o vértices sin influencia", "why": "El skin puede tener referencias rotas o pesos exportados incorrectamente.", "diagnostic_tools": [], "repair_tools": ["dev_3d_rig_blueprint_generate", "dev_3d_rig_pipeline_export"], "verification_tools": [], "mode": "guided_change", "limits": "NODO detecta y prepara un blueprint/starter; no normaliza vertex groups ni reescribe pesos de rigs en esta versión."},
    {"id": "3d_joint_deformation_pops", "domain": "3d", "problem": "Articulaciones que se colapsan, estiran o saltan", "why": "Pesos, escalas, jerarquías, bind poses o claves pueden ser inconsistentes.", "diagnostic_tools": [], "repair_tools": ["dev_3d_rig_blueprint_generate", "dev_3d_rig_pipeline_export"], "verification_tools": [], "mode": "external_required", "limits": "Bounds y topología no detectan todos los cruces de piel, anatomía ni IK; requiere revisión de poses en DCC/motor."},
    {"id": "3d_animation_timing", "domain": "3d", "problem": "Clips con keyframes desordenados, interpolación incorrecta o pops", "why": "Canales, tiempos, quaternion y morph weights pueden exportarse mal.", "diagnostic_tools": [], "repair_tools": [], "verification_tools": [], "mode": "guided_change", "limits": "La auditoría soporta canales TRS, morph weights y skinning CPU acotado; no valida retargeting ni constraints del motor."},
    {"id": "3d_uv_texture_errors", "domain": "3d", "problem": "UV ausentes, texturas mal referenciadas o materiales inconsistentes", "why": "Mapas PBR y coordenadas pueden perderse o apuntar a rutas inválidas.", "diagnostic_tools": [], "repair_tools": ["dev_3d_uv_projection_generate", "dev_material_texture_generate"], "verification_tools": [], "mode": "guided_change", "limits": "La proyección UV es starter box/planar; no equivale a unwrap artístico, painting o corrección automática de seams."},
    {"id": "3d_normals_shading", "domain": "3d", "problem": "Normales invertidas, shading roto o superficies raras", "why": "Winding, smoothing groups y transforms de escala pueden alterar la iluminación.", "diagnostic_tools": [], "repair_tools": ["dev_3d_mesh_repair"], "verification_tools": [], "mode": "guided_change", "limits": "La reparación actual es conservadora y OBJ; el shading final depende del shader y del motor."},
    {"id": "3d_collision_mismatch", "domain": "3d", "problem": "Collider que atraviesa el modelo o bloquea zonas vacías", "why": "Colliders complejos o bounds orientados pueden diferir de la malla visible.", "diagnostic_tools": [], "repair_tools": ["studio_scene_edit", "dev_3d_scene_blockout_generate"], "verification_tools": [], "mode": "external_required", "limits": "Las detecciones son broad-phase y bounds; se necesitan shape casts y pruebas físicas en el motor real."},
    {"id": "3d_performance_budget", "domain": "3d", "problem": "Demasiados polígonos, materiales, texturas o carga de escena", "why": "Un asset puede exceder límites de dispositivo y generar demasiados draw calls.", "diagnostic_tools": ["dev_graphics_budget_plan"], "repair_tools": ["dev_model_lod_plan", "dev_3d_lod_manifest_generate", "dev_graphics_profile_generate"], "verification_tools": [], "mode": "guided_change", "limits": "NODO estima presupuesto desde assets; no mide VRAM, GPU, draw calls ni FPS reales sin el profiler del motor/hardware."},

    # WEB / APP
    {"id": "web_dead_controls", "domain": "web_app", "problem": "Botones que no hacen nada, enlaces vacíos o IDs inexistentes", "why": "El markup puede no estar conectado a los handlers correctos.", "diagnostic_tools": [], "repair_tools": ["dev_patch_apply"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "guided_change", "limits": "La inspección estática busca contratos rotos; no sustituye una sesión E2E real en navegador."},
    {"id": "web_responsive_layout", "domain": "web_app", "problem": "Diseño roto en móvil, scroll bloqueado o elementos superpuestos", "why": "Breakpoints, overflow y viewport pueden comportarse distinto en dispositivos.", "diagnostic_tools": ["dev_preview_capture"], "repair_tools": ["dev_patch_apply", "viewcode_change_propose"], "verification_tools": ["dev_preview_capture", "dev_android_ui_test"], "mode": "guided_change", "limits": "El mapa DOM offline no ejecuta CSS/JS como un browser; la prueba final necesita navegador/dispositivo real."},
    {"id": "web_accessibility_semantics", "domain": "web_app", "problem": "Falta de labels, foco, teclado o semántica accesible", "why": "Los generadores priorizan apariencia y pueden omitir estructura de accesibilidad.", "diagnostic_tools": [], "repair_tools": ["dev_patch_apply", "dev_file_write"], "verification_tools": ["dev_android_ui_test", "dev_project_qa_sandbox_run"], "mode": "guided_change", "limits": "La verificación completa requiere lector de pantalla, teclado y pruebas de accesibilidad reales."},
    {"id": "web_api_contract", "domain": "web_app", "problem": "Frontend y backend no coinciden en rutas, payloads o auth", "why": "El código generado puede asumir contratos API no existentes.", "diagnostic_tools": [], "repair_tools": ["dev_patch_apply", "viewcode_change_propose"], "verification_tools": ["dev_project_qa_sandbox_run"], "mode": "external_required", "limits": "Se necesita el contrato API y el backend disponible en un entorno de prueba; no se infieren endpoints reales."},

    # AUDIO
    {"id": "audio_clipping_levels", "domain": "audio", "problem": "Audio saturado, silencio accidental o niveles desbalanceados", "why": "La síntesis o mezcla puede exceder rango o dejar señal demasiado baja.", "diagnostic_tools": [], "repair_tools": [], "verification_tools": [], "mode": "local_output", "limits": "El análisis mide pico/RMS/clipping de WAV PCM; no evalúa gusto, timbre ni calidad perceptual."},
    {"id": "audio_format_mismatch", "domain": "audio", "problem": "Sample rate, canales o formato incompatibles", "why": "Los archivos pueden venir con codificación o canales diferentes.", "diagnostic_tools": [], "repair_tools": [], "verification_tools": [], "mode": "guided_change", "limits": "El mezclador exige WAV PCM 16-bit con formatos coincidentes; no es un DAW ni un conversor universal."},
    {"id": "audio_perceptual_quality", "domain": "audio", "problem": "Audio artificial, ruidoso o con mala mezcla perceptual", "why": "Las métricas numéricas no describen timbre, emoción o inteligibilidad.", "diagnostic_tools": [], "repair_tools": [], "verification_tools": [], "mode": "external_required", "limits": "Requiere escucha y, si corresponde, procesamiento especializado externo."},

    # VIDEO / CINEMATIC
    {"id": "video_story_timing", "domain": "video", "problem": "Storyboard o timeline con duración y ritmo inconsistentes", "why": "Los planos y transiciones pueden no sumar la duración ni respetar el ritmo deseado.", "diagnostic_tools": [], "repair_tools": ["dev_story_animation_plan", "dev_storyboard_generate"], "verification_tools": [], "mode": "guided_change", "limits": "NODO planifica secuencias y entrega manifests; no renderiza un vídeo final completo en esta ruta."},
    {"id": "video_visual_continuity", "domain": "video", "problem": "Personajes, vestuario, objetos o escenarios cambian entre planos", "why": "La generación por plano puede perder continuidad visual y espacial.", "diagnostic_tools": [], "repair_tools": ["dev_story_visual_prompt_generate", "dev_graphics_style_bible_generate"], "verification_tools": [], "mode": "external_required", "limits": "La continuidad semántica necesita imágenes de cada plano y revisión visual; no se corrige con metadata solamente."},
    {"id": "video_render_delivery", "domain": "video", "problem": "Exportación final, codec, audio o frame rate incorrectos", "why": "El plan puede no coincidir con ajustes reales de render y codificación.", "diagnostic_tools": [], "repair_tools": ["dev_cinematic_delivery_package_generate"], "verification_tools": [], "mode": "external_required", "limits": "El paquete de entrega prepara configuración; la renderización/encoding y playback requieren Blender/editor y herramientas externas."},

    # DATA / DOCS
    {"id": "data_schema_mismatch", "domain": "data_docs", "problem": "CSV/JSON con esquemas, tipos o campos incorrectos", "why": "El modelo puede asumir nombres o tipos y transformar silenciosamente datos.", "diagnostic_tools": ["pro_workflow_preview"], "repair_tools": ["dev_patch_apply", "dev_file_write"], "verification_tools": ["pro_workflow_preview"], "mode": "guided_change", "limits": "No se cambia el significado de datos sin esquema/contrato aportado por el usuario."},
    {"id": "docs_factual_traceability", "domain": "data_docs", "problem": "Documentos con afirmaciones sin fuente, cifras o citas inconsistentes", "why": "Un texto fluido no garantiza trazabilidad ni exactitud factual.", "diagnostic_tools": ["nodo_capability_benchmark_run"], "repair_tools": ["dev_file_write"], "verification_tools": [], "mode": "external_required", "limits": "NODO puede imponer estructura y revisar consistencia de archivos; la verificación factual necesita fuentes fiables y revisión de contenido."},
    {"id": "data_pipeline_errors", "domain": "data_docs", "problem": "Transformaciones que pierden filas, duplican registros o alteran unidades", "why": "Los agentes pueden omitir checks de invariantes y reconciliación.", "diagnostic_tools": ["pro_workflow_preview"], "repair_tools": ["dev_patch_apply"], "verification_tools": ["pro_workflow_preview", "dev_project_qa_sandbox_run"], "mode": "guided_change", "limits": "Los datos deben traer reglas de negocio y totales de control; el resultado se valida contra la fuente."},

    # SECURITY / ORCHESTRATION
    {"id": "security_unsafe_generated_actions", "domain": "security", "problem": "Agente propone comandos destructivos o acciones sin permisos mínimos", "why": "La generación no implica que la acción sea segura ni autorizada.", "diagnostic_tools": ["nodo_tool_registry_health", "nodo_capability_benchmark_run"], "repair_tools": [], "verification_tools": ["nodo_tool_registry_health"], "mode": "guided_change", "limits": "NODO debe mantener aprobaciones, permisos y sandbox; ninguna política de la lista autoriza ejecutar acciones arbitrarias."},
    {"id": "workflow_context_loss", "domain": "workflow", "problem": "Agentes pierden contexto, duplican trabajo o contradicen entregas anteriores", "why": "La memoria de contexto puede quedar fragmentada entre tareas y proveedores.", "diagnostic_tools": [], "repair_tools": [], "verification_tools": ["nodo_tool_registry_health"], "mode": "guided_change", "limits": "La memoria y la coordinación son heurísticas; requieren control de acceso, frescura y confirmación humana para cambios de estado."},
    {"id": "workflow_tool_selection", "domain": "workflow", "problem": "Agente usa herramientas irrelevantes o repite pasos sin evidencia", "why": "El modelo puede escoger capacidades por nombre y no por resultado verificable.", "diagnostic_tools": ["nodo_tool_registry_health", "nodo_capability_benchmark_run"], "repair_tools": ["nodo_objective_plan"], "verification_tools": ["nodo_tool_registry_health", "nodo_capability_benchmark_run"], "mode": "local_output", "limits": "El mapa recomienda rutas y tests; no garantiza que un modelo remoto siga el plan ni produzca una salida correcta."},
)


def catalog_summary() -> dict[str, Any]:
    counts = {domain: sum(1 for item in GAPS if item["domain"] == domain) for domain in DOMAINS}
    return {
        "schema": "nodo.capability-gap-catalog.v1",
        "domains": [{"id": domain, "gap_count": counts[domain]} for domain in DOMAINS],
        "gap_count": len(GAPS),
        "resolution_modes": {
            "local_output": "NODO genera o valida artefactos localmente dentro del alcance descrito.",
            "guided_change": "NODO prepara diagnósticos, planes o parches; se requiere revisión/aprobación antes de modificar.",
            "external_required": "NODO prepara y verifica parte del flujo, pero se necesita modelo, editor, motor, hardware o revisión externa.",
        },
        "catalog": [{key: value for key, value in gap.items() if key not in {"why"}} for gap in GAPS],
    }


def assess_gaps(domain: Any, symptom_ids: Any, available_tools: set[str]) -> dict[str, Any]:
    """Return only tool-backed remediation routes, preserving unsupported limits."""
    if domain not in {*DOMAINS, "all"}:
        raise ValueError(f"domain must be one of: {', '.join((*DOMAINS, 'all'))}.")
    if symptom_ids is None:
        selected_ids: list[str] = []
    elif not isinstance(symptom_ids, list) or len(symptom_ids) > 32 or any(not isinstance(item, str) or len(item) > 80 for item in symptom_ids):
        raise ValueError("symptom_ids must be an array of at most 32 identifiers.")
    else:
        selected_ids = list(dict.fromkeys(symptom_ids))
    domain_gaps = [item for item in GAPS if domain == "all" or item["domain"] == domain]
    if selected_ids:
        known_ids = {item["id"] for item in domain_gaps}
        unknown = sorted(set(selected_ids) - known_ids)
        if unknown:
            raise ValueError("Unknown symptom ids for selected domain: " + ", ".join(unknown[:8]))
        domain_gaps = [item for item in domain_gaps if item["id"] in set(selected_ids)]
    planned = []
    for gap in domain_gaps:
        keys = ("diagnostic_tools", "repair_tools", "verification_tools")
        resolved = {key: [tool for tool in gap[key] if tool in available_tools] for key in keys}
        missing = sorted({tool for key in keys for tool in gap[key] if tool not in available_tools})
        planned.append({
            "id": gap["id"], "domain": gap["domain"], "problem": gap["problem"], "why": gap["why"],
            "mode": gap["mode"], "tools": resolved, "unavailable_tool_ids": missing,
            "tool_coverage": round(100 * sum(len(resolved[key]) for key in keys) / max(1, sum(len(gap[key]) for key in keys)), 1),
            "limits": gap["limits"],
            "workflow": [
                {"stage": "diagnose", "tools": resolved["diagnostic_tools"]},
                {"stage": "repair_or_assist", "tools": resolved["repair_tools"]},
                {"stage": "verify", "tools": resolved["verification_tools"]},
            ],
        })
    counts = {mode: sum(1 for item in planned if item["mode"] == mode) for mode in ("local_output", "guided_change", "external_required")}
    repair_cycle_tools = {
        "generate_candidate": "nodo_repair_candidate_generate",
        "prepare": "nodo_repair_cycle_prepare",
        "validate": "nodo_repair_cycle_validate",
        "compare": "nodo_repair_cycle_compare",
        "apply": "nodo_repair_cycle_apply",
        "rollback": "nodo_repair_cycle_rollback",
    }
    controlled_cycle = {stage: tool for stage, tool in repair_cycle_tools.items() if tool in available_tools}
    return {
        "schema": "nodo.capability-gap-assessment.v1", "domain": domain,
        "selected_symptom_count": len(planned), "coverage_summary": counts,
        "assessments": planned,
        "controlled_repair_cycle": {
            "available_stages": controlled_cycle,
            "complete": len(controlled_cycle) == len(repair_cycle_tools),
            "safety": ["La generación local solo habilita tres transformaciones deterministas documentadas; no llama modelos ni ejecuta código.", "El candidato se escribe en un archivo nuevo y luego se copia a snapshots privados; el original no cambia.", "Hashes SHA-256 se revalidan antes de aplicar.", "La validación está separada de la aprobación humana.", "El reemplazo es atómico y genera backup privado.", "Rollback exige el hash exacto del candidato aplicado."],
            "generation_strategies": {"json_trailing_commas": "Elimina solo comas inmediatamente antes de } o ] fuera de strings y un BOM UTF-8; exige parseo JSON estricto sin claves duplicadas.", "text_bom_newlines": "Elimina BOM UTF-8 y normaliza CRLF/CR a LF; no reescribe tokens.", "obj_conservative_mesh": "Suelda posiciones dentro de epsilon y elimina caras degeneradas/duplicadas preservando atributos OBJ declarados."},
            "applies_to": "JSON y texto UTF-8 en extensiones y dominios admitidos, más mallas OBJ; imagen semántica, rigging, audio, vídeo y otros formatos siguen requiriendo herramientas especializadas/modelo o motor externo.",
        },
        "execution": {"tools_executed": False, "files_modified": False, "provider_calls": 0, "network_requests": 0},
        "next_step": "Diagnosticar; cuando una estrategia determinista sea aplicable, generar un candidato en un archivo nuevo que se incorpora al ciclo privado; en otros casos, crear el candidato con una herramienta/proveedor especializado y preparar el ciclo; validar y comparar; revisar limitaciones; aprobar explícitamente; ejecutar pruebas de regresión y validar en el destino real.",
        "truthfulness": "Una herramienta puede detectar o asistir un problema sin repararlo completamente. Los límites por brecha forman parte del contrato y no deben omitirse.",
    }
