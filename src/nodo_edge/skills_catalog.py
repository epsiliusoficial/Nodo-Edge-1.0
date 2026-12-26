"""Large, capability-aware library of reusable professional skill playbooks.

The 2,048 entries are structured workflows, not 2,048 external app integrations.
Each recipe carries required capabilities and a safety gate so it can be reused
across models while honestly reporting missing connectors.
"""
from __future__ import annotations

from typing import Any

_DOMAINS: tuple[tuple[str, str, str, str], ...] = (
("software-engineering", "Ingeniería de software", "repositorios, arquitectura, código, compilación y mantenimiento", "código mantenible, pruebas reproducibles y compatibilidad"),
("frontend", "Desarrollo frontend", "interfaces web, componentes, estado, rendimiento y diseño adaptable", "interfaz accesible, responsive y sin regresiones"),
("backend", "Desarrollo backend", "servicios, APIs, concurrencia, autenticación y persistencia", "contratos correctos, seguridad y observabilidad"),
("mobile-apps", "Aplicaciones móviles", "aplicaciones Android/iOS, navegación, ciclo de vida y dispositivos", "comportamiento real en los dispositivos objetivo"),
("web-development", "Desarrollo web", "sitios, aplicaciones web, renderizado, SEO técnico y accesibilidad", "funcionamiento en navegadores y dispositivos soportados"),
("api-engineering", "Ingeniería de APIs", "contratos REST, OpenAPI, autenticación, límites y versionado", "contratos verificables y errores previsibles"),
("devops", "DevOps", "CI/CD, infraestructura declarativa, despliegues y automatización", "despliegues reproducibles y reversibles"),
("cloud-platforms", "Plataformas cloud", "recursos cloud, redes, almacenamiento, observabilidad y costes", "cambios limitados, presupuestados y auditables"),
("cybersecurity-defense", "Ciberseguridad defensiva", "inventario, configuración segura, vulnerabilidades y controles", "hallazgos verificables y mitigaciones defensivas"),
("incident-response", "Respuesta a incidentes", "alertas, cronologías, contención, evidencias y recuperación", "acciones proporcionadas y preservación de evidencias"),
("qa-testing", "QA y testing", "pruebas funcionales, automatizadas, regresión y accesibilidad", "criterios de aceptación observables y repetibles"),
("data-engineering", "Ingeniería de datos", "pipelines, calidad, esquemas, linaje y procesamiento", "datos trazables, completos y reproducibles"),
("data-analytics", "Analítica de datos", "consultas, métricas, segmentación, visualización y reporting", "métricas bien definidas y conclusiones no engañosas"),
("machine-learning", "Machine learning", "datasets, entrenamiento, evaluación, inferencia y drift", "evaluación fuera de muestra y límites explícitos"),
("ai-agents", "Agentes de IA", "herramientas, memoria, planificación, evaluación y orquestación", "acciones gobernadas, trazables y con fallback"),
("databases", "Bases de datos", "modelado, consultas, índices, migraciones y recuperación", "integridad transaccional y planes de reversión"),
("game-development", "Desarrollo de videojuegos", "escenas, gameplay, assets, física, UI y builds", "juego ejecutable, estable y probado"),
("game-design", "Diseño de videojuegos", "loops, progresión, balance, niveles y experiencia del jugador", "objetivos claros y pruebas de jugabilidad"),
("3d-modeling", "Modelado 3D", "topología, silueta, anatomía, UVs, materiales, rig y exportación", "malla limpia, escala coherente y revisión multiángulo"),
("2d-art", "Arte 2D", "ilustración, sprites, composición, color, capas y exportación", "silueta legible, consistencia visual y tamaños correctos"),
("animation", "Animación", "timing, poses, rigs, curvas, deformación y ciclos", "movimiento legible, sin pops ni poses duplicadas"),
("visual-effects", "Efectos visuales", "composición, partículas, simulaciones, tracking y render", "efectos controlables y render consistente"),
("cad-engineering", "Diseño CAD", "geometría paramétrica, tolerancias, ensamblajes y planos", "dimensiones verificadas y fabricación factible"),
("architecture", "Arquitectura", "espacios, circulación, documentación y coordinación de modelos", "propuesta funcional y normativa a verificar por profesionales"),
("mechanical-design", "Diseño mecánico", "mecanismos, cargas, materiales, tolerancias y fabricación", "supuestos de ingeniería explícitos y revisión experta"),
("electronics", "Electrónica", "esquemáticos, PCB, componentes, señales y pruebas", "límites eléctricos y seguridad documentados"),
("robotics", "Robótica", "sensores, control, navegación, simulación e integración", "pruebas primero en simulación y límites físicos seguros"),
("iot", "Internet de las cosas", "dispositivos, telemetría, eventos, gateways y firmware", "conectividad segura y operación observable"),
("gis-mapping", "GIS y cartografía", "capas geográficas, proyecciones, geoprocesamiento y mapas", "CRS correcto y procedencia de datos"),
("scientific-research", "Investigación científica", "preguntas, bibliografía, métodos, análisis y reproducibilidad", "separación entre datos, hipótesis e interpretación"),
("mathematics", "Matemáticas", "modelado, demostraciones, cálculos, simulación y verificación", "pasos verificables y comprobación independiente"),
("education", "Educación", "currículos, clases, ejercicios, evaluación y adaptación didáctica", "objetivos medibles y explicación por nivel"),
("technical-writing", "Documentación técnica", "manuales, especificaciones, API docs y procedimientos", "exactitud, estructura y ejemplos comprobables"),
("translation", "Traducción y localización", "traducción, glosarios, tono, formatos y QA lingüístico", "fidelidad semántica y consistencia terminológica"),
("marketing", "Marketing", "posicionamiento, campañas, contenidos, canales y métricas", "afirmaciones comprobables y atribución clara"),
("seo", "SEO", "estructura, indexación, contenido, rendimiento y medición", "cambios medibles sin prometer rankings"),
("ecommerce", "Comercio electrónico", "catálogos, fichas, inventario, conversión y operaciones", "precios, stock y condiciones comprobados"),
("sales-ops", "Operaciones comerciales", "CRM, pipeline, pronósticos, propuestas y seguimiento", "datos actualizados y comunicaciones autorizadas"),
("customer-support", "Atención al cliente", "tickets, clasificación, respuestas, escalado y base de conocimiento", "respuestas correctas y escalado de casos sensibles"),
("product-management", "Gestión de producto", "roadmaps, requisitos, priorización, discovery y métricas", "decisiones trazables a evidencia"),
("project-management", "Gestión de proyectos", "alcance, hitos, dependencias, riesgos y reportes", "responsables, fechas y bloqueos explícitos"),
("ux-research", "Investigación UX", "entrevistas, estudios, síntesis, journeys y pruebas", "hallazgos sin sesgo y privacidad de participantes"),
("ui-design", "Diseño UI", "sistemas visuales, componentes, prototipos y estados", "consistencia, accesibilidad y responsive"),
("accessibility", "Accesibilidad", "WCAG, teclado, lectores, contraste y contenido", "barreras reproducibles y criterios medibles"),
("video-production", "Producción de video", "guion, montaje, color, audio, subtítulos y exportación", "continuidad, sincronía y especificaciones de entrega"),
("audio-production", "Producción de audio", "grabación, edición, mezcla, loudness y masterización", "picos, ruido, balance y formatos controlados"),
("podcasting", "Podcasting", "guion, edición, voz, capítulos y distribución", "inteligibilidad, continuidad y metadatos"),
("photography", "Fotografía", "captura, selección, edición, color y archivo", "preservación del original y exportación correcta"),
("document-production", "Producción documental", "informes, formularios, PDFs, estructura y control de versiones", "legibilidad, referencias y contenido íntegro"),
("presentations", "Presentaciones", "narrativa, diapositivas, visuales y exposición", "jerarquía, ritmo y datos verificables"),
("spreadsheets", "Hojas de cálculo", "modelos, fórmulas, validación, tablas y visualización", "fórmulas comprobadas y supuestos visibles"),
("finance-ops", "Operaciones financieras", "presupuestos, conciliaciones, reportes y controles", "cálculos reconciliados; no sustituye asesoramiento financiero"),
("legal-ops", "Operaciones legales", "gestión documental, cláusulas, plazos y evidencia", "no emitir asesoramiento jurídico ni sustituir a un profesional"),
("hr-ops", "Operaciones de RR. HH.", "procesos, documentación, capacitación y análisis administrativo", "privacidad, equidad y revisión humana"),
("recruiting", "Selección de personal", "descripciones, entrevistas estructuradas y coordinación", "decisiones humanas, criterios relacionados con el trabajo"),
("logistics", "Logística", "inventario, rutas, demanda, almacenes y seguimiento", "restricciones físicas y datos actualizados"),
("manufacturing", "Manufactura", "procesos, órdenes, calidad, mantenimiento y trazabilidad", "seguridad industrial y validación en planta"),
("quality-management", "Gestión de calidad", "no conformidades, CAPA, auditorías y procedimientos", "evidencia, responsables y verificación de eficacia"),
("healthcare-admin", "Administración sanitaria", "agenda, documentación y flujos administrativos", "no diagnosticar ni modificar decisiones clínicas"),
("agriculture", "Agricultura", "lotes, campañas, sensores, riego e inventario", "condiciones locales y supervisión agronómica"),
("energy-management", "Gestión energética", "medición, demanda, eficiencia y reportes", "no manipular instalaciones eléctricas sin profesional"),
("sustainability", "Sostenibilidad", "inventarios, indicadores, impactos y reportes", "metodologías y factores de emisión explícitos"),
("personal-productivity", "Productividad personal", "organización, notas, agenda, objetivos y hábitos", "confirmar antes de modificar calendarios o datos personales"),
("supply-chain", "Cadena de suministro", "abastecimiento, proveedores, compras, inventario y planificación de demanda", "trazabilidad, continuidad y riesgos de abastecimiento"),
)

_WORKFLOWS: tuple[tuple[str, str, str, str, str], ...] = (
("audit", "Auditar", "revisar sistemáticamente", "Hallazgos priorizados, evidencia y severidad", "read"),
("diagnose", "Diagnosticar", "localizar la causa probable", "Hipótesis, pruebas de descarte y causa respaldada", "read"),
("assess", "Evaluar", "medir el estado frente a criterios", "Matriz de criterios, estado y brechas", "read"),
("plan", "Planificar", "descomponer el objetivo", "Plan secuenciado con dependencias, riesgos y aceptación", "read"),
("architect", "Diseñar arquitectura", "definir estructura y límites", "Diagrama, contratos, decisiones y trade-offs", "write"),
("research", "Investigar", "reunir y contrastar evidencia", "Fuentes, fecha, incertidumbre y síntesis", "read"),
("compare", "Comparar", "comparar alternativas bajo iguales condiciones", "Tabla homogénea, criterios y conclusión condicionada", "read"),
("create", "Crear", "producir un artefacto nuevo", "Artefacto editable y reporte de validación", "write"),
("prototype", "Prototipar", "construir una prueba acotada", "Prototipo aislado, hipótesis y próximos pasos", "write"),
("design", "Diseñar", "resolver los requisitos de diseño", "Especificación, variantes y revisión", "write"),
("implement", "Implementar", "incorporar el cambio solicitado", "Cambios mínimos, diff y pruebas", "write"),
("edit", "Editar", "modificar el artefacto existente", "Versión revisada y lista de cambios", "write"),
("refactor", "Refactorizar", "mejorar estructura sin alterar comportamiento", "Diff pequeño y pruebas de equivalencia", "write"),
("repair", "Reparar", "corregir defectos confirmados", "Reproducción, parche y prueba de regresión", "write"),
("debug", "Depurar", "aislar fallos con evidencia", "Pasos reproducibles, logs relevantes y causa", "read"),
("test", "Probar", "ejecutar verificaciones definidas", "Resultados por caso y limitaciones de entorno", "execute"),
("validate", "Validar", "comprobar el contrato de entrega", "Checklist de aceptación y evidencia", "execute"),
("regression", "Probar regresiones", "buscar efectos secundarios", "Comparación antes/después y pruebas afectadas", "execute"),
("benchmark", "Evaluar rendimiento", "medir bajo condiciones controladas", "Protocolo, mediciones y desviaciones", "execute"),
("optimize", "Optimizar", "mejorar un indicador sin degradar otros", "Baseline, cambios, medición y trade-offs", "write"),
("secure", "Reforzar seguridad", "reducir superficie de ataque", "Amenazas, mitigaciones y pruebas defensivas", "write"),
("privacy", "Revisar privacidad", "minimizar exposición de datos", "Flujos de datos, retención y controles", "read"),
("migrate", "Migrar", "trasladar datos o proyecto", "Plan, compatibilidad, verificación y rollback", "write"),
("integrate", "Integrar", "conectar sistemas y contratos", "Mapa de interfaces, permisos y pruebas de contrato", "write"),
("automate", "Automatizar", "reducir trabajo repetitivo", "Workflow idempotente, límites y paso de aprobación", "execute"),
("monitor", "Monitorear", "observar señales importantes", "Indicadores, umbrales y alertas sin ruido", "read"),
("document", "Documentar", "dejar instrucciones mantenibles", "Manual, ejemplos, supuestos y troubleshooting", "write"),
("teach", "Enseñar", "explicar progresivamente", "Objetivos, explicación, práctica y feedback", "read"),
("deploy", "Preparar despliegue", "publicar una versión controlada", "Preflight, artefactos, aprobación y verificación", "execute"),
("rollback", "Revertir", "restaurar una versión conocida", "Punto de retorno, diff y smoke test", "write"),
("backup", "Respaldar", "crear una copia verificable", "Manifiesto, hashes y prueba de restauración", "write"),
("handoff", "Preparar entrega", "transferir el trabajo a otra persona/equipo", "Resumen, artefactos, pendientes y riesgos", "read"),
)


def _caps(kind: str, domain_id: str) -> list[str]:
    values = ["workspace.read", "evidence.record"]
    if kind in {"write", "execute"}:
        values.append("workspace.write")
    if kind == "execute":
        values.append("task.execute")
    if domain_id in {"3d-modeling", "2d-art", "animation", "visual-effects", "cad-engineering", "architecture"}:
        values.extend(["artifact.preview", "artifact.export"])
    if domain_id in {"software-engineering", "frontend", "backend", "web-development", "api-engineering", "devops", "mobile-apps", "game-development"}:
        values.extend(["code.workspace", "test.run"])
    if domain_id in {"cybersecurity-defense", "incident-response"}:
        values.extend(["security.scan.defensive", "security.evidence"])
    return list(dict.fromkeys(values))


def _build_catalog() -> tuple[dict[str, Any], ...]:
    rows: list[dict[str, Any]] = []
    for domain_id, domain_name, focus, quality in _DOMAINS:
        for workflow_id, action, objective, output, risk in _WORKFLOWS:
            skill_id = f"{domain_id}.{workflow_id}"
            required = _caps(risk, domain_id)
            approval = "Revisión humana obligatoria antes de ejecutar cambios externos, publicar, desplegar, enviar mensajes o alterar dispositivos." if risk == "execute" else "Aprobar el diff antes de modificar el artefacto." if risk == "write" else "Solo lectura; no ejecutar cambios externos."
            rows.append({
                "skill_id": skill_id,
                "name": f"{action}: {domain_name}",
                "domain_id": domain_id,
                "domain": domain_name,
                "workflow_id": workflow_id,
                "workflow": action,
                "summary": f"{action} tareas de {domain_name.lower()} con foco en {focus}; {objective}.",
                "when_to_use": f"Cuando el objetivo requiera {objective} dentro de {focus}.",
                "required_capabilities": required,
                "inputs": ["objective", "project_or_workspace", "constraints", "acceptance_criteria"],
                "procedure": [
                    f"Aclarar el objetivo, el alcance y las restricciones del trabajo de {domain_name.lower()}; no inferir datos ausentes.",
                    f"Inspeccionar únicamente los artefactos y fuentes autorizados relacionados con {focus}; registrar versión, estado inicial y evidencia.",
                    f"{action} según el objetivo: {objective}. Mantener trazabilidad entre cada decisión y la evidencia disponible.",
                    f"Validar el resultado con foco en {quality}; comparar contra el estado inicial cuando exista una baseline.",
                    f"Entregar {output.lower()}, archivos modificados, resultados de pruebas, incertidumbres y próximos pasos concretos.",
                ],
                "quality_gates": [quality, "No afirmar una prueba si no se ejecutó.", "No ocultar timeouts, dependencias ausentes ni resultados parciales."],
                "safety_gate": approval,
                "risk_class": risk,
                "execution_mode": "plan_orchestrated" if risk == "execute" else "tool_assisted",
                "status": "recipe_ready_connector_dependent",
                "limitations": "Es una receta de trabajo estructurada. La ejecución real depende de modelos, herramientas, permisos y conectores disponibles en el entorno.",
                "tags": [domain_id, workflow_id, risk, "nodo-skill-v2.1"],
            })
    return tuple(rows)


SKILL_CATALOG = _build_catalog()
_SKILL_BY_ID = {item["skill_id"]: item for item in SKILL_CATALOG}


def skill_stats() -> dict[str, Any]:
    return {"total_skills": len(SKILL_CATALOG), "domain_count": len(_DOMAINS), "workflow_count": len(_WORKFLOWS),
            "generation": f"{len(_DOMAINS)} curated domains × {len(_WORKFLOWS)} curated workflows",
            "status": "structured_playbooks_not_external_integrations", "domains": [{"id": d[0], "name": d[1], "skills": len(_WORKFLOWS)} for d in _DOMAINS]}


def search_skills(query: str = "", domain: str | None = None, limit: int = 25) -> dict[str, Any]:
    if not isinstance(query, str) or len(query) > 500:
        raise ValueError("query must be text up to 500 characters.")
    if domain is not None and (not isinstance(domain, str) or len(domain) > 80):
        raise ValueError("domain is invalid.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100.")
    terms = [x for x in query.casefold().split() if x]
    domain_key = domain.casefold().strip() if domain else None
    rows: list[tuple[int, dict[str, Any]]] = []
    for item in SKILL_CATALOG:
        if domain_key and domain_key not in {item["domain_id"], item["domain"].casefold()}:
            continue
        haystack = " ".join([item["skill_id"], item["name"], item["summary"], item["when_to_use"], *item["tags"], *item["required_capabilities"]]).casefold()
        score = sum(6 if term in item["name"].casefold() else 3 if term in item["domain_id"] else 1 for term in terms if term in haystack)
        if terms and not score:
            continue
        rows.append((score, item))
    rows.sort(key=lambda pair: (-pair[0], pair[1]["domain_id"], pair[1]["workflow_id"]))
    return {"total_matches": len(rows), "returned": min(limit, len(rows)), "items": [dict(x, relevance_score=s) for s, x in rows[:limit]],
            "note": "Los playbooks indican capacidades requeridas y límites. NODO solo puede ejecutarlos cuando las herramientas, permisos y conectores correspondientes estén disponibles."}


def get_skill(skill_id: str) -> dict[str, Any] | None:
    item = _SKILL_BY_ID.get(skill_id)
    return dict(item) if item else None
