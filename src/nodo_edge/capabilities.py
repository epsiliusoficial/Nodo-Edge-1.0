from __future__ import annotations

from typing import Any


CAPABILITY_CONTRACT_VERSION = "1.15.0"


def build_capability_catalog(connectors: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
    tool_names = {item["name"] for item in tools}
    definitions = [
        {"id": "telemetry.read", "version": "1.0.0", "effect": "read_only", "description": "Leer mediciones validadas de fuentes simuladas, MQTT o Modbus TCP permitido.", "tools": sorted(tool_names & {"list_devices", "read_temperature", "get_history", "read_mqtt_device", "list_mqtt_devices", "read_modbus_device", "list_modbus_devices"})},
        {"id": "device.health.inspect", "version": "1.0.0", "effect": "read_only", "description": "Evaluar frescura, estado y umbrales mediante reglas explícitas.", "tools": sorted(tool_names & {"get_device_health", "detect_anomaly"})},
        {"id": "connector.discover", "version": "1.0.0", "effect": "read_only", "description": "Descubrir conectores disponibles y su estado declarado.", "tools": sorted(tool_names & {"list_connectors"})},
        {"id": "simulation.run", "version": "1.0.0", "effect": "synthetic_only", "description": "Ejecutar escenarios deterministas sin interactuar con hardware.", "tools": sorted(tool_names & {"list_simulation_scenarios", "run_simulation"})},
        {"id": "alerts.create", "version": "1.0.0", "effect": "local_record_only", "description": "Crear alertas locales para revisión humana.", "tools": sorted(tool_names & {"create_alert"})},
        {"id": "runtime.diagnostics", "version": "1.0.0", "effect": "read_only", "description": "Consultar salud de SQLite, almacenamiento y conectores opcionales.", "tools": sorted(tool_names & {"get_runtime_diagnostics"})},
        {"id": "platform.tool.reliability", "version": "1.0.0", "effect": "read_only_metadata", "description": "Auditar contratos/permisos y detectar tendencias persistentes de errores y latencia por herramienta, sin almacenar argumentos ni resultados.", "tools": sorted(tool_names & {"nodo_tool_registry_health"})},
        {"id": "approval.request", "version": "1.0.0", "effect": "human_review_only", "description": "Solicitar revisión humana; aprobar no ejecuta acciones físicas ni externas.", "tools": sorted(tool_names & {"request_approval"})},
        {"id": "device.twin.read", "version": "1.0.0", "effect": "read_only", "description": "Consultar sombra digital de solo lectura y frescura de la telemetría.", "tools": sorted(tool_names & {"get_device_twin"})},
        {"id": "telemetry.trust.verify", "version": "1.0.0", "effect": "read_only", "description": "Verificar integridad de la cadena hash local de procedencia.", "tools": sorted(tool_names & {"verify_trust_chain"})},
        {"id": "telemetry.replay.analyze", "version": "1.0.0", "effect": "read_only", "description": "Analizar historial MQTT de manera reproducible sin publicar comandos.", "tools": sorted(tool_names & {"replay_mqtt_history"})},
        {"id": "industrial.modbus.read", "version": "1.0.0", "effect": "read_only", "description": "Consultar puntos Modbus TCP preautorizados mediante funciones de lectura 1-4, sin funciones de escritura.", "tools": sorted(tool_names & {"list_modbus_devices", "read_modbus_device"})},
        {"id": "connector.identity.verify", "version": "1.0.0", "effect": "verification_only", "description": "Verificar firmas Ed25519 de publicadores de conectores contra claves confiadas localmente; no habilita ejecución de paquetes.", "tools": sorted(tool_names & {"verify_connector_identity"})},
        {"id": "workflow.plan.propose", "version": "1.0.0", "effect": "plan_only", "description": "Proponer workflows declarativos de lectura/simulación; ejecución requiere validación y aprobación administrativa.", "tools": sorted(tool_names & set())},
        {"id": "knowledge.graph.search", "version": "1.0.0", "effect": "read_only", "description": "Buscar nodos del Knowledge Graph dentro de la visibilidad del principal autenticado.", "tools": sorted(tool_names & {"search_knowledge_graph"})},
        {"id": "agent.swarm.coordinate", "version": "1.0.0", "effect": "coordination_only", "description": "Coordinar equipos de especialistas y subagentes por tareas dependientes, invitaciones, claims atómicos y revisión. La inferencia LLM ocurre en clientes/proveedores conectados; NODO no inventa ejecución de modelos.", "tools": sorted(tool_names & set())},
        {"id": "development.quality.inspect", "version": "1.0.0", "effect": "static_analysis_only", "description": "Buscar bugs UI y pequeños fallos de código, combinar auditoría de seguridad, validación y calidad de modelos 3D en un gate estático.", "tools": sorted(tool_names & set())},
        {"id": "development.runtime.diagnose", "version": "1.0.0", "effect": "operator_supplied_runtime_evidence", "description": "Generar un probe manual de navegador y analizar evidencia entregada por el operador; NODO no controla automáticamente un navegador real.", "tools": sorted(tool_names & {"dev_runtime_probe_script"})},
        {"id": "execution.environment.probe", "version": "1.0.0", "effect": "read_only_local_diagnostics", "description": "Comprobar la presencia en PATH de una allowlist de herramientas, módulos Python y espacio del workspace sin invocar binarios, conectar a la red ni leer credenciales.", "tools": sorted(tool_names & {"nodo_environment_capability_probe"})},
        {"id": "execution.task.readiness", "version": "1.0.0", "effect": "read_only_preflight", "description": "Comparar requisitos de la tarea, host NODO y herramientas visibles; informa bloqueos, brechas opcionales y límites de verificación sin ejecutar ni modificar el proyecto.", "tools": sorted(tool_names & {"nodo_task_readiness_assess"})},
    ]
    visible = [item for item in definitions if item["tools"]]
    return {
        "contract_version": CAPABILITY_CONTRACT_VERSION,
        "principles": ["least_privilege", "explicit_effects", "versioned_contracts", "no_implicit_actuation", "explicit_workflow_approval", "deny_only_policy_overlay", "explicit_agent_federation", "expiring_scoped_shared_context", "bounded_observability", "principal_scoped_knowledge_graph", "self_reported_agent_evaluation", "bounded_multi_agent_coordination", "static_bug_hunting", "operator_supplied_runtime_diagnostics", "runtime_tool_contract_validation", "bounded_tool_reliability_metrics", "persistent_tool_reliability_intelligence", "structural_tool_result_assurance", "bounded_environment_capability_probe", "task_readiness_preflight", "explicit_host_device_boundary"],
        "agent_interfaces": ["REST", "MCP stdio", "MCP Streamable HTTP remote"],
        "governance_services": [
            {"id": "policy.deny_overlay", "effect": "restrict_only", "note": "Administrative rules can deny a built-in capability but cannot grant scopes."},
            {"id": "context.shared_json", "effect": "owner_and_explicit_audience", "max_ttl_seconds": 604800, "max_value_bytes": 16384},
            {"id": "agent.federation_inbox", "effect": "signed_proposals_only", "auto_execution": False},
            {"id": "observability.traces", "effect": "metadata_only", "stores_arguments": False, "stores_outputs": False},
            {"id": "knowledge.graph", "effect": "owner_and_explicit_audience", "max_query_depth": 2, "max_attributes_bytes": 8192},
            {"id": "agent.evaluation", "effect": "self_reported_behavioral_grading", "executes_agent": False, "stores_argument_values": False},
            {"id": "agent.swarm", "effect": "bounded_task_coordination", "max_connected_principals": 12, "max_specialist_profiles_per_team": 14, "max_tasks_per_team": 160, "provider_inference": "performed_by_connected_clients"},
            {"id": "tool.result.assurance", "effect": "read_only_metadata", "applies_to": "externally_returned_tool_results", "verification": "structural_only_not_semantic_correctness", "stores_arguments": False, "stores_outputs": False, "executes_follow_up_tools": False, "changes_permissions": False},
        ],
        "connectors": connectors,
        "capabilities": visible,
        "physical_actuation_enabled": False,
        "note": "El catálogo refleja solo capacidades visibles para la credencial autenticada. Las capacidades de simulación son sintéticas; los equipos coordinan clientes IA conectados y no lanzan inferencias de proveedores por sí solos; los diagnósticos de navegador dependen de evidencia aportada por el operador.",
    }
