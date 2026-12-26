from __future__ import annotations

import re
import unicodedata
from typing import Any

from .security import Policy


# This subsystem recommends read-only or synthetic capabilities only. It never
# creates, approves, or executes a workflow.
RECOMMENDABLE_TOOLS = frozenset({
    "list_devices", "read_temperature", "read_device_status", "get_history",
    "detect_anomaly", "list_mqtt_devices", "read_mqtt_device", "list_connectors",
    "get_device_health", "get_runtime_diagnostics", "get_device_twin",
    "verify_trust_chain", "replay_mqtt_history", "list_modbus_devices",
    "read_modbus_device", "search_knowledge_graph",
    # Owner-scoped, non-executing integration and application discovery.
    "nodo_integration_list", "nodo_integration_describe", "nodo_integration_history",
    "nodo_integration_contract_test_plan",
    "nodo_integration_compatibility_diff", 
    
    
    # Agent Runtime observation and benchmark comparison are read-only; execution/bind/revoke stay blocked.
    "nodo_agent_runtime_status", "nodo_agent_runtime_runs", "nodo_agent_runtime_benchmarks",
    "nodo_agent_runtime_benchmark_compare",
    # Private staging only: prepare snapshots a candidate without modifying the source.
    "nodo_repair_cycle_prepare",
    
    "nodo_environment_capability_probe", "nodo_task_readiness_assess",
    # Tool Evolution Lab: inspect, benchmark synthetic contracts, and compare owner-scoped runs.
    "nodo_tool_evolution_assess", "nodo_tool_evolution_benchmark_run",
    "nodo_tool_evolution_history", "nodo_tool_evolution_compare",
})

_SAFE_DYNAMIC_SUFFIXES = (
    "_list", "_describe", "_history", "_snapshot", "_report", "_plan",
    "_recommend", "_search", "_inspect", "_audit", "_contract_test_plan",
    "_compatibility_diff", "_benchmark_compare", "_validate", "_compare",
    "_profile", "_calculate", "_verify", "_diagnose", "_estimate",
    "_budget", "_assess", "_review", "_triage", "_inventory", "_scan",
    "_summary", "_outline", "_schedule", "_hash", "_preview", "_read",
    "_get", "_analyze", "_check", "_stats", "_metrics", "_diff",
)
_BLOCKED_EFFECT_WORDS = (
    "create", "delete", "remove", "publish", "execute", "dispatch", "approve",
    "prepare", "run", "write", "send", "import", "install", "rollback",
    "set_enabled", "update", "promote", "export_package", "apply", "commit",
    "mutate", "transfer", "share", "revoke", "launch", "deploy",
)
_SAFE_TOOL_FAMILIES = ("nodo_", "dev_", "cyber_", "study_", "utility_", "pro_", "studio_")


def _is_safe_candidate(name: str) -> bool:
    # Recommend only read-only/local-analysis contracts. Prefix and suffix are
    # allowlisted; any effect marker wins over the allowlist.
    if name == "nodo_tool_intelligence_recommend":
        return False
    if name in RECOMMENDABLE_TOOLS:
        return True
    if not name.startswith(_SAFE_TOOL_FAMILIES) or any(word in name for word in _BLOCKED_EFFECT_WORDS):
        return False
    # Flashcards/quizzes/citation formatting create ephemeral response content,
    # not files or external side effects; keep this exception study-only.
    if name.startswith("study_") and name.endswith(("_flashcards_generate", "_quiz_generate", "_citation_format")):
        return True
    return name.endswith(_SAFE_DYNAMIC_SUFFIXES)


def _tool_category(name: str) -> str:
    if name.startswith("studio_"):
        return "production_studio"
    if name.startswith("dev_"):
        return "development"
    if name.startswith("cyber_"):
        return "cybersecurity"
    if name.startswith("study_"):
        return "education"
    if name.startswith("utility_"):
        return "utilities"
    if name.startswith("pro_"):
        return "professional"
    if "integration" in name or "connector" in name:
        return "integrations"
    if "event" in name or "workflow" in name or "flow" in name:
        return "automation"
    if "ai_app" in name or "app_factory" in name:
        return "ai_applications"
    if "agent" in name or "swarm" in name or "runtime" in name:
        return "agents"
    if "memory" in name or "knowledge" in name or "evidence" in name:
        return "knowledge"
    if "android" in name or "dev_" in name:
        return "development"
    return "platform"


_FAMILY_TERMS: dict[str, tuple[str, ...]] = {
    "studio_": ("escena", "escenas", "3d", "2d", "malla", "colision", "colisión", "solapamiento", "motor", "viewport"),
    "dev_": ("codigo", "código", "programacion", "programación", "software", "bug", "depurar", "desarrollo", "repositorio", "api"),
    "cyber_": ("ciberseguridad", "seguridad", "vulnerabilidad", "vulnerabilidades", "secretos", "dependencias", "amenazas", "hardening", "riesgo"),
    "study_": ("estudio", "estudiar", "universidad", "universitario", "examen", "apuntes", "aprendizaje", "materia", "dataset", "investigacion", "investigación"),
    "utility_": ("calcular", "conversion", "conversión", "unidad", "unidades", "analisis", "análisis", "estadistica", "estadística", "formato"),
    "pro_": ("profesional", "empresa", "negocio", "operaciones", "finanzas", "gestion", "gestión", "proyecto", "presupuesto", "riesgo"),
    "nodo_": ("agentes", "herramientas", "workflow", "automatizacion", "automatización", "nodo", "orquestacion", "orquestación"),
}


_SPECIALTY_TERMS: dict[str, tuple[str, ...]] = {
    "accounting": ("contabilidad", "factura", "facturas", "facturacion", "facturación", "impuestos", "libro mayor", "asientos"),
    "agriculture": ("agricultura", "cultivos", "cosecha", "riego", "ganaderia", "ganadería", "suelo"),
    "architecture": ("arquitectura", "planos", "diseño edilicio", "espacios", "construccion", "construcción"),
    "construction": ("obra", "obras", "construccion", "construcción", "presupuesto de obra", "materiales", "seguridad laboral"),
    "education": ("educacion", "educación", "docencia", "alumnos", "estudiantes", "curricula", "currícula"),
    "engineering": ("ingenieria", "ingeniería", "calculos", "cálculos", "diseño técnico", "sistemas"),
    "healthcare": ("salud", "clinica", "clínica", "pacientes", "turnos", "consultorio", "administracion sanitaria", "administración sanitaria"),
    "hospitality": ("hotel", "hoteleria", "hotelería", "reservas", "habitaciones", "turismo", "restaurante"),
    "hr": ("recursos humanos", "personal", "empleados", "reclutamiento", "nomina", "nómina", "seleccion", "selección"),
    "it": ("informatica", "informática", "infraestructura", "servidores", "soporte tecnico", "soporte técnico", "redes"),
    "legal": ("legal", "juridico", "jurídico", "contrato", "contratos", "clausulas", "cláusulas", "normativa"),
    "logistics": ("logistica", "logística", "envios", "envíos", "inventario", "almacen", "almacén", "cadena de suministro"),
    "manufacturing": ("manufactura", "fabricacion", "fabricación", "produccion", "producción", "calidad industrial", "mantenimiento"),
    "real": ("inmobiliaria", "propiedades", "alquileres", "alquiler", "ventas inmobiliarias", "tasacion", "tasación"),
    "research": ("investigacion", "investigación", "papers", "bibliografia", "bibliografía", "fuentes", "experimento"),
    "retail": ("comercio", "ventas", "productos", "stock", "tienda", "clientes", "catalogo", "catálogo"),
    "workflow": ("procesos", "procedimientos", "operaciones", "tareas", "circuito de trabajo", "automatizacion", "automatización"),
}


_TOOL_TERMS: dict[str, tuple[str, ...]] = {
    "list_devices": ("dispositivo", "dispositivos", "equipo", "equipos", "inventario", "maquinas", "máquinas"),
    "read_temperature": ("temperatura", "termica", "térmica", "calor", "frio", "frío"),
    "read_device_status": ("estado", "status", "detalle", "identidad", "metadatos"),
    "get_history": ("historial", "historico", "histórico", "muestras", "tendencia", "serie", "series"),
    "detect_anomaly": ("anomalia", "anomalía", "anormal", "desviacion", "desviación", "umbral"),
    "list_mqtt_devices": ("mqtt", "telemetria", "telemetría", "publicados", "broker"),
    "read_mqtt_device": ("mqtt", "lectura", "medicion", "medición", "telemetria", "telemetría"),
    "list_connectors": ("conector", "conectores", "integracion", "integración", "protocolo"),
    "get_device_health": ("salud", "disponibilidad", "frescura", "online", "offline"),
    "get_runtime_diagnostics": ("diagnostico", "diagnóstico", "runtime", "sistema", "servicio"),
    "get_device_twin": ("sombra", "gemelo", "digital", "twin", "estado reportado"),
    "verify_trust_chain": ("integridad", "procedencia", "confianza", "hash", "cadena"),
    "replay_mqtt_history": ("reproducir", "replay", "analizar historial", "estadistica", "estadística"),
    "list_modbus_devices": ("modbus", "plc", "industrial", "registros"),
    "read_modbus_device": ("modbus", "plc", "leer registros", "industrial"),
    "search_knowledge_graph": ("conocimiento", "relaciones", "grafo", "documentacion", "documentación", "contexto"),
    "nodo_agent_runtime_status": ("runtime de agentes", "implementaciones firmadas", "sandbox de agentes", "estado de agentes"),
    "nodo_agent_runtime_runs": ("ejecuciones de agentes", "historial runtime", "sandbox runs", "agentes ejecutados"),
    "nodo_agent_runtime_benchmarks": ("benchmarks de agentes", "evaluaciones de agentes", "pruebas de adaptadores"),
    "nodo_agent_runtime_benchmark_compare": ("comparar benchmarks de agentes", "comparación de implementaciones", "regresión de agentes"),
    "nodo_repair_candidate_generate": ("generar candidato de reparación", "reparar json con comas finales", "normalizar bom utf8", "normalizar saltos de línea", "reparar malla obj", "soldar vértices obj", "crear candidato local de reparación"),
    "nodo_repair_cycle_prepare": ("preparar reparación", "preparar candidato de reparación", "crear candidato de reparación", "preparar una copia para reparar", "staging de asset", "reparar en una copia", "before after de código", "ciclo de reparación"),
    "nodo_repair_cycle_apply": ("aprobar reparación", "aplicar candidato aprobado", "aplicar con aprobación", "reemplazar asset con aprobación"),
    "nodo_repair_cycle_rollback": ("deshacer reparación", "restaurar antes de reparación", "rollback de asset"),
    "nodo_tool_evolution_assess": ("analizar calidad de herramientas", "evaluar herramientas de nodo", "detectar herramientas débiles", "priorizar mejoras del catálogo", "auditar contratos del catálogo"),
    "nodo_tool_evolution_benchmark_run": ("probar todos los contratos", "canaries de herramientas", "benchmark individual de herramientas", "probar todas las herramientas", "benchmark del catálogo nativo"),
    "nodo_tool_evolution_history": ("historial de evolución de herramientas", "ejecuciones del laboratorio de herramientas", "historial de canaries"),
    "nodo_tool_evolution_compare": ("comparar evolución de herramientas", "comparar benchmarks del catálogo", "regresión de contratos de herramientas", "comparar dos ejecuciones del laboratorio"),
    "study_flashcards_generate": ("tarjetas", "tarjetas de estudio", "flashcards", "repaso activo"),
    "study_quiz_generate": ("cuestionario", "preguntas de examen", "quiz", "autoevaluacion", "autoevaluación"),
    "study_citation_format": ("citas", "referencias", "bibliografia", "bibliografía", "apa", "mla", "chicago"),
}


def _fold(text: str) -> str:
    normalized = unicodedata.normalize("NFKD", text.casefold())
    return "".join(char for char in normalized if not unicodedata.combining(char))


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_]{2,48}", _fold(text)))


class WorkflowIntelligenceError(ValueError):
    pass


class WorkflowIntelligenceService:
    """Explainable, deterministic capability recommendations under current policy."""

    def __init__(self, tool_definitions: list[dict[str, Any]], policy: Policy,
                 policy_engine: Any | None = None, *,
                 reliability_provider: Any | None = None,
                 quality_provider: Any | None = None) -> None:
        self.tool_definitions = {
            item["name"]: item for item in tool_definitions
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        }
        self.policy = policy
        self.policy_engine = policy_engine
        self.reliability_provider = reliability_provider
        self.quality_provider = quality_provider

    def evaluate_outcomes(self, tool_names: list[str], principal: str,
                          scopes: frozenset[str]) -> dict[str, Any]:
        """Return explainable post-execution health signals for authorized tools.

        The report never stores or returns tool arguments/results and cannot change
        routing, policy, permissions, or code. Global telemetry remains explicitly
        labelled as aggregate evidence, not principal-specific quality.
        """
        if not isinstance(tool_names, list) or not 1 <= len(tool_names) <= 30:
            raise WorkflowIntelligenceError("tool_names must contain 1 to 30 tool names.")
        if not isinstance(principal, str) or not principal or len(principal) > 120:
            raise WorkflowIntelligenceError("principal is invalid.")
        normalized = []
        for name in tool_names:
            if not isinstance(name, str) or name not in self.tool_definitions or name in normalized:
                raise WorkflowIntelligenceError("tool_names contains an unknown or duplicate tool.")
            normalized.append(name)
        visible: list[str] = []
        denied = 0
        for name in normalized:
            authorized, _ = self.policy.authorize(name, scopes)
            if authorized and self.policy_engine is not None:
                authorized, _, _ = self.policy_engine.authorize(name, principal)
            if authorized:
                visible.append(name)
            else:
                denied += 1
        reliability_report: dict[str, Any] = {"status": "not_configured", "tools": []}
        quality_report: dict[str, Any] = {"status": "not_configured", "tools": []}
        if self.reliability_provider is not None:
            try:
                reliability_report = self.reliability_provider(visible)
            except Exception:
                reliability_report = {"status": "unavailable", "tools": []}
        if self.quality_provider is not None:
            try:
                quality_report = self.quality_provider(visible)
            except Exception:
                quality_report = {"status": "unavailable", "tools": []}
        reliability = {item.get("tool"): item for item in reliability_report.get("tools", []) if isinstance(item, dict)}
        quality = {item.get("tool"): item for item in quality_report.get("tools", []) if isinstance(item, dict)}
        evaluations = []
        for name in visible:
            rel = reliability.get(name, {})
            qual = quality.get(name, {})
            calls = int(rel.get("recent_calls", 0) or 0)
            errors = int(rel.get("recent_errors", 0) or 0)
            error_rate = rel.get("recent_error_rate")
            feedback = int(qual.get("feedback_count", 0) or 0)
            average = qual.get("average_score")
            alerts = list(rel.get("alerts", []) or [])
            if calls >= 5 and isinstance(error_rate, (int, float)) and error_rate >= 0.4:
                decision = "investigate_before_critical_reuse"
                reason = "Elevated observed error rate with at least five recent calls."
            elif feedback >= 3 and isinstance(average, (int, float)) and average <= 2.8:
                decision = "collect_reproducible_failure_evidence"
                reason = "Human usefulness feedback is low; this is not proof that output is incorrect."
            elif calls >= 5 and errors == 0 and feedback >= 5 and isinstance(average, (int, float)) and average >= 4.0:
                decision = "observed_positive_not_certified"
                reason = "Recent calls and user feedback are positive, but do not constitute a formal correctness certification."
            elif calls == 0 and feedback == 0:
                decision = "collect_more_evidence"
                reason = "No retained telemetry or quality feedback is available for this tool."
            else:
                decision = "monitor_and_gather_evidence"
                reason = "Available evidence is incomplete or below the minimum threshold for a stronger recommendation."
            evaluations.append({
                "tool": name, "decision": decision, "reason": reason,
                "recent_calls": calls, "recent_errors": errors,
                "recent_error_rate": round(float(error_rate), 4) if isinstance(error_rate, (int, float)) else None,
                "recent_health": rel.get("health", "no_observation"),
                "reliability_alerts": alerts[:5],
                "quality_feedback_count": feedback,
                "average_quality_score": round(float(average), 2) if isinstance(average, (int, float)) else None,
                "quality_confidence": qual.get("confidence", "no_observation"),
                "minimum_samples_for_positive_reuse_signal": {"recent_calls": 5, "quality_feedback": 5},
            })
        evaluations.sort(key=lambda item: (item["decision"] not in {"investigate_before_critical_reuse", "collect_reproducible_failure_evidence"}, item["tool"]))
        return {
            "schema": "nodo.tool-intelligence.outcome-evaluation.v1",
            "principal": principal,
            "evaluated_tools": len(evaluations),
            "filtered_by_permissions": denied,
            "evaluations": evaluations,
            "evidence": {
                "reliability_status": reliability_report.get("status", "unknown"),
                "quality_status": quality_report.get("status", "unknown"),
                "scope": "global_aggregate_telemetry_not_principal_specific",
                "telemetry_sources": ["tool_call_status_duration_exception_class", "human_controlled_quality_ratings"],
            },
            "actions": {"automatic_rerouting": False, "automatic_tool_disable": False,
                        "permission_changes": False, "code_changes": False,
                        "model_invoked": False, "tool_executed": False},
            "privacy": {"arguments_stored": False, "outputs_stored": False,
                        "prompts_stored": False, "principal_ids_in_quality_store": False},
            "note": "La evaluación orienta pruebas y selección; no demuestra corrección ni reemplaza una prueba de contrato. Las métricas son agregadas y no identifican la calidad de un usuario concreto.",
        }

    def tool_lab_plan(self, tool_names: list[str], principal: str,
                      scopes: frozenset[str]) -> dict[str, Any]:
        """Prepare a permission-filtered, explainable test matrix; never execute tools."""
        if not isinstance(tool_names, list) or not 1 <= len(tool_names) <= 20:
            raise WorkflowIntelligenceError("tool_names must contain 1 to 20 tool names.")
        if not isinstance(principal, str) or not principal or len(principal) > 120:
            raise WorkflowIntelligenceError("principal is invalid.")
        if len(set(tool_names)) != len(tool_names) or any(not isinstance(name, str) or name not in self.tool_definitions for name in tool_names):
            raise WorkflowIntelligenceError("tool_names contains an unknown or duplicate tool.")
        plans: list[dict[str, Any]] = []
        denied = 0
        for name in tool_names:
            allowed, _ = self.policy.authorize(name, scopes)
            if allowed and self.policy_engine is not None:
                allowed, _, _ = self.policy_engine.authorize(name, principal)
            if not allowed:
                denied += 1
                continue
            definition = self.tool_definitions[name]
            schema = definition.get("inputSchema") if isinstance(definition, dict) else None
            schema_ok = isinstance(schema, dict) and schema.get("type") == "object" and isinstance(schema.get("properties", {}), dict)
            properties = schema.get("properties", {}) if schema_ok else {}
            required = schema.get("required", []) if schema_ok else []
            schema_ok = schema_ok and isinstance(required, list) and all(isinstance(key, str) and key in properties for key in required)
            required_scopes = sorted(self.policy.TOOL_SCOPES.get(name, set()))
            effect_words = ("create", "delete", "publish", "execute", "dispatch", "approve", "write", "send", "update", "run", "install", "rollback")
            lower_name = name.casefold()
            effect_risk = "high" if any(word in lower_name for word in effect_words) else "medium" if any(word in lower_name for word in ("set_", "prepare", "build", "generate", "import")) else "low"
            tests = [
                {"id": "schema_required_and_types", "kind": "contract", "execution": "local_contract_check", "priority": "critical"},
                {"id": "invalid_bounds_and_enum_values", "kind": "negative_contract", "execution": "local_contract_check", "priority": "high"},
                {"id": "permission_denial", "kind": "authorization", "execution": "isolated_test_principal", "priority": "critical"},
                {"id": "secret_and_private_data_redaction", "kind": "security", "execution": "synthetic_secrets_only", "priority": "high"},
            ]
            if effect_risk != "low":
                tests.extend([
                    {"id": "approval_and_idempotency", "kind": "governance", "execution": "isolated_test_database", "priority": "critical"},
                    {"id": "rollback_and_partial_failure", "kind": "recovery", "execution": "isolated_test_database", "priority": "high"},
                ])
            if any(token in lower_name for token in ("memory", "project", "workspace", "share")):
                tests.append({"id": "cross_owner_and_cross_project_isolation", "kind": "tenant_isolation", "execution": "two_synthetic_owners", "priority": "critical"})
            if any(token in lower_name for token in ("swarm", "agent", "team", "objective")):
                tests.append({"id": "concurrent_claim_and_stale_revision", "kind": "concurrency", "execution": "multi_connection_sqlite_test", "priority": "high"})
            plans.append({
                "tool": name, "contract_preflight": "passed" if schema_ok else "attention",
                "required_scopes": required_scopes, "effect_risk": effect_risk,
                "tests": tests, "test_count": len(tests),
                "observed_evidence": {"reliability": "query separately with nodo_tool_intelligence_evaluate",
                                      "human_quality": "requires explicit feedback; not inferred"},
                "comparisons": {"paired_baseline_nodo": "Use nodo_performance_benchmark_report after recording matched runs.",
                                "capability_checks": "Use nodo_capability_benchmark_run for supported deterministic capability areas.",
                                "multimodal_gap_map": "Use nodo_capability_gap_assess to map known image/code/2D/3D/web/audio/video/data/security/workflow symptoms to registered diagnostic, assisted-repair and verification tools; its output is a plan and does not execute them."},
            })
        return {
            "schema": "nodo.tool-lab.plan.v1", "principal": principal,
            "requested_tools": len(tool_names), "authorized_tools": len(plans),
            "filtered_by_permissions": denied, "plans": plans,
            "execution": {"tests_executed": False, "tools_executed": False,
                          "provider_requests_sent": 0, "code_modified": False,
                          "model_invoked": False},
            "release_gate": {"requires_contract_tests": True, "requires_security_tests": True,
                             "requires_behavioral_tests_in_isolated_environment": True,
                             "requires_human_review_before_promotion": True},
            "note": "This is a test plan plus a local tool-schema preflight, not a behavioral test run or a security certification. Run generated cases only in isolated test databases/projects; compare real baseline/candidate samples separately.",
        }

    def recommend(self, goal: str, principal: str, scopes: frozenset[str], limit: int = 5) -> dict[str, Any]:
        if not isinstance(goal, str) or not 3 <= len(goal.strip()) <= 500:
            raise WorkflowIntelligenceError("goal must contain 3 to 500 characters.")
        if not isinstance(principal, str) or not principal or len(principal) > 120:
            raise WorkflowIntelligenceError("principal is invalid.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 8:
            raise WorkflowIntelligenceError("limit must be an integer between 1 and 8.")

        normalized_goal = _fold(goal)
        goal_tokens = _tokens(goal)
        candidates: list[dict[str, Any]] = []
        denied: list[str] = []
        visible: list[tuple[str, dict[str, Any]]] = []
        for tool_name, definition in sorted(self.tool_definitions.items()):
            if not _is_safe_candidate(tool_name) or not isinstance(definition, dict):
                continue
            authorized, _ = self.policy.authorize(tool_name, scopes)
            if authorized and self.policy_engine is not None:
                authorized, _, _ = self.policy_engine.authorize(tool_name, principal)
            if not authorized:
                denied.append(tool_name)
            else:
                visible.append((tool_name, definition))

        visible_names = [name for name, _ in visible]
        reliability_by_tool: dict[str, dict[str, Any]] = {}
        quality_by_tool: dict[str, dict[str, Any]] = {}
        reliability_status = "not_configured"
        quality_status = "not_configured"
        if self.reliability_provider is not None:
            try:
                report = self.reliability_provider(visible_names)
                reliability_by_tool = {item.get("tool"): item for item in report.get("tools", [])
                                       if isinstance(item, dict) and isinstance(item.get("tool"), str)}
                reliability_status = str(report.get("status", "observed"))
            except Exception:
                reliability_status = "unavailable"
        if self.quality_provider is not None:
            try:
                report = self.quality_provider(visible_names)
                quality_by_tool = {item.get("tool"): item for item in report.get("tools", [])
                                   if isinstance(item, dict) and isinstance(item.get("tool"), str)}
                quality_status = str(report.get("status", "observed"))
            except Exception:
                quality_status = "unavailable"

        for tool_name, definition in visible:
            # Known domain synonyms improve recall; unknown read-only tools are
            # discoverable from their names and descriptions without widening effects.
            terms = _TOOL_TERMS.get(tool_name, ())
            if not terms:
                terms = next((values for prefix, values in _FAMILY_TERMS.items() if tool_name.startswith(prefix)), ())
                if tool_name.startswith("pro_"):
                    segments = tool_name.split("_")
                    if len(segments) > 1:
                        terms = tuple(terms) + _SPECIALTY_TERMS.get(segments[1], ())
            matched: list[str] = []
            score = 0
            for term in terms:
                folded_term = _fold(term)
                term_tokens = _tokens(term)
                if " " in folded_term and folded_term in normalized_goal:
                    matched.append(term)
                    score += 3
                elif term_tokens and term_tokens.issubset(goal_tokens):
                    matched.append(term)
                    score += 2 if len(term_tokens) > 1 else 1
            name_tokens = _tokens(tool_name.replace("_", " "))
            description_tokens = _tokens(str(definition.get("description", "")))
            name_overlap = goal_tokens & name_tokens
            description_overlap = goal_tokens & description_tokens
            score += min(3, len(name_overlap) * 2) + min(3, len(description_overlap))
            if score <= 0:
                continue

            schema = definition.get("inputSchema", {})
            properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
            required = schema.get("required", []) if isinstance(schema, dict) else []
            required_arguments = [
                {"name": key, "schema": properties.get(key, {})}
                for key in required if isinstance(key, str) and isinstance(properties, dict)
            ]
            candidates.append({
                "tool": tool_name,
                "description": str(definition.get("description", ""))[:300],
                "score": score,
                "confidence": "high" if score >= 4 else "medium" if score >= 2 else "low",
                "matched_terms": sorted(set(matched))[:8],
                "required_scopes": sorted(self.policy.TOOL_SCOPES.get(tool_name, set())),
                "required_arguments": required_arguments,
                "input_schema": schema,
                "effect": "read_only_or_local_analysis",
                "category": _tool_category(tool_name),
                "risk": "low",
                "recommendation_reason": "Matched goal terms against the tool name, domain synonyms and published contract description.",
            })

            reliability = reliability_by_tool.get(tool_name, {})
            quality = quality_by_tool.get(tool_name, {})
            observed_calls = int(reliability.get("recent_calls", 0) or 0)
            error_rate = float(reliability.get("recent_error_rate", 0.0) or 0.0)
            feedback_count = int(quality.get("feedback_count", 0) or 0)
            average_quality = quality.get("average_score")
            reliability_penalty = min(3.0, round(error_rate * 3.0, 3)) if observed_calls >= 5 else 0.0
            quality_adjustment = 0.0
            if feedback_count >= 5 and isinstance(average_quality, (int, float)):
                quality_adjustment = max(-2.0, min(0.5, (float(average_quality) - 3.0) * 0.5))
            ranking_score = max(0.0, round(float(score) - reliability_penalty + quality_adjustment, 3))
            candidate = candidates[-1]
            candidate.update({
                "relevance_score": score,
                "reliability_penalty": reliability_penalty,
                "quality_adjustment": round(quality_adjustment, 3),
                "score": ranking_score,
                "operational_evidence": {
                    "reliability": {
                        "recent_calls": observed_calls,
                        "recent_error_rate": round(error_rate, 4) if observed_calls else None,
                        "health": reliability.get("health", "no_observation"),
                        "confidence": reliability.get("confidence", "no_observation"),
                        "used_in_ranking": observed_calls >= 5,
                    },
                    "user_outcome_feedback": {
                        "feedback_count": feedback_count,
                        "average_score": round(float(average_quality), 2) if isinstance(average_quality, (int, float)) else None,
                        "confidence": quality.get("confidence", "no_observation"),
                        "used_in_ranking": feedback_count >= 5 and isinstance(average_quality, (int, float)),
                    },
                },
            })
        candidates.sort(key=lambda item: (-item["score"], -item["relevance_score"], item["tool"]))
        selected = candidates[:limit]
        return {
            "principal": principal,
            "recommendations": selected,
            "candidate_count": len(candidates),
            "filtered_by_permissions": len(denied),
            "filtered_tools": denied,
            "workflow_created": False,
            "workflow_executed": False,
            "model_invoked": False,
            "method": "deterministic_catalog_relevance_and_observed_quality_v3",
            "operational_evidence": {
                "reliability_status": reliability_status,
                "quality_feedback_status": quality_status,
                "reliability_tools_observed": len(reliability_by_tool),
                "quality_tools_observed": len(quality_by_tool),
                "minimum_samples_for_adjustment": 5,
                "global_aggregates_only": True,
            },
            "catalog_size": len(self.tool_definitions),
            "note": "Las recomendaciones combinan coincidencia semántica determinista con telemetría de fiabilidad y feedback agregado cuando hay al menos cinco muestras. La ausencia de datos no penaliza herramientas nuevas. Solo se incluyen herramientas clasificadas como lectura/análisis local y autorizadas por scopes/políticas. No generan argumentos, planes ni ejecutan herramientas.",
        }
