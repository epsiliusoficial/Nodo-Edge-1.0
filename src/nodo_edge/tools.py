from __future__ import annotations

from collections import Counter, deque
from datetime import datetime, timezone
from secrets import token_hex
from threading import Lock
from time import perf_counter
import uuid
from typing import Any

from .connectors.mqtt import MQTTConnector
from .connectors.modbus_tcp import ModbusTCPConnector
from .connectors.registry import ConnectorRegistry
from .diagnostics import RuntimeDiagnostics
from .digital_twin import DigitalTwinService
from .replay import ReplayService
from .scenarios import ScenarioEngine
from .security import ADMIN_SCOPES, Policy, Principal
from .simulator import analyze_anomaly
from .storage import Store
from .dev_workbench import DevelopmentWorkbench
from .android_studio import AndroidAppStudio
from .android_remote import AndroidRemoteRunner
from .tool_catalog import TOOL_DEFINITIONS
from .tool_contracts import audit_tool_registry, summarize_tool_contract_quality, validate_tool_arguments
from .superate import SuperateService
from .integration_hub import IntegrationHubService
from .device_bridge import configure_device_bridge, device_agent_status, execute_device_action, device_agent_catalog, device_agent_action_status, register_local_application
from .apps_catalog import search_apps
from .skills_catalog import search_skills, get_skill, skill_stats
from .sense_tools import SenseToolkit
from .specialist_tools import SpecialistToolkit
from .professional_ops import ProfessionalOps
from .tool_reliability import ToolReliabilityIntelligence
from .tool_quality import ToolOutcomeQualityIntelligence
from .tool_evolution import ToolEvolutionLab
from .metoll import MetollService
from .tool_metadata import enrich_tool_definitions, public_tool_summary
from .mcp_discovery import search_tools
from .tool_result_assurance import ToolResultAssurance
from .mcp_errors import sanitize_tool_result_errors
from .capability_benchmarks import ToolCapabilityBenchmarkSuite
from .task_readiness import TaskReadinessAssessor


class ToolService:
    def __init__(
        self,
        store: Store,
        policy: Policy | None = None,
        mqtt_connector: MQTTConnector | None = None,
        connector_registry: ConnectorRegistry | None = None,
        scenario_engine: ScenarioEngine | None = None,
        diagnostics: RuntimeDiagnostics | None = None,
        modbus_connector: ModbusTCPConnector | None = None,
        plugin_inspector: Any | None = None,
        knowledge_graph: Any | None = None,
    ) -> None:
        self.store = store
        self.policy = policy or Policy()
        self.mqtt_connector = mqtt_connector
        self.connector_registry = connector_registry or ConnectorRegistry()
        self.scenario_engine = scenario_engine or ScenarioEngine(store)
        self.diagnostics = diagnostics
        self.modbus_connector = modbus_connector
        self.plugin_inspector = plugin_inspector
        self.knowledge_graph = knowledge_graph
        self.digital_twin = DigitalTwinService(store)
        self.replay = ReplayService(store)
        self._definitions = {item["name"]: item for item in TOOL_DEFINITIONS}
        self.superate = SuperateService(store.db_path.parent / "superate.db", TOOL_DEFINITIONS, self.policy.TOOL_SCOPES)
        self.metoll = MetollService(store.db_path.parent / "metoll.db", self.superate, TOOL_DEFINITIONS, self.policy.TOOL_SCOPES)
        self.superate_extensions = None
        self.policy_engine = None
        self.observability = None
        self.dev_workbench = DevelopmentWorkbench(data_dir=store.db_path.parent)
        self.specialist_tools = SpecialistToolkit(self.dev_workbench)
        self.sense_tools = SenseToolkit(self.dev_workbench)
        self.professional_ops = ProfessionalOps(store.db_path.parent / "professional_ops.db")
        self.android_studio = AndroidAppStudio(self.dev_workbench.root, data_dir=store.db_path.parent)
        self.android_remote = AndroidRemoteRunner(self.android_studio)
        self.ahorro = None
        self.agent_swarm = None
        self.intelligence_core = None
        self.trust_network = None
        self.office = None
        self.viewcode = None
        self.performance_lab = None
        self.project_memory = None
        self.project_context_federation = None
        self.project_relations = None
        self.project_operational_graph = None
        self.response_learning = None
        self.blind_evaluation = None
        self.workflow_intelligence = None
        self.objective_orchestrator = None
        self.workflow_dispatcher = None
        self.project_qa_sandbox = None
        self.integration_hub = IntegrationHubService(store.db_path.parent / "integration-hub.db")
        # Sandbox-backed universal agent adapter runtime; configured by the API composition root.
        self.agent_runtime = None
        self.agent_benchmarks = None
        self._metric_lock = Lock()
        self._call_samples: deque[dict[str, Any]] = deque(maxlen=500)
        self._instrumentation_errors = 0
        self.reliability_intelligence = ToolReliabilityIntelligence(store.db_path.parent / "tool-reliability.db")
        self.quality_intelligence = ToolOutcomeQualityIntelligence(store.db_path.parent / "tool-quality.db")
        self.result_assurance = ToolResultAssurance()
        self.capability_benchmarks = ToolCapabilityBenchmarkSuite()
        self.tool_evolution = ToolEvolutionLab(store.db_path.parent / "tool-evolution.db", self.policy.TOOL_SCOPES)
        self.task_readiness = TaskReadinessAssessor(self.dev_workbench.root)
        self._enriched_definitions: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}

    def definitions(self, scopes: frozenset[str] | None = None, principal_name: str | None = None, principal_id: str | None = None) -> list[dict[str, Any]]:
        available = []
        denied_tools = (
            self.policy_engine.denied_tools_for(principal_name)
            if self.policy_engine is not None and principal_name is not None else frozenset()
        )
        deny_all = "*" in denied_tools
        for item in TOOL_DEFINITIONS:
            name = item["name"]
            if name in {"list_modbus_devices", "read_modbus_device"} and self.modbus_connector is None:
                continue
            if name == "verify_connector_identity" and self.plugin_inspector is None:
                continue
            if name == "search_knowledge_graph" and self.knowledge_graph is None:
                continue
            if name.startswith("nodo_superate_extension_") and self.superate_extensions is None:
                continue
            if name == "dev_project_qa_sandbox_run" and self.project_qa_sandbox is None:
                continue
            if scopes is None:
                if name in self.policy.ALLOWED_TOOLS:
                    available.append(item)
            elif self.policy.authorize(name, scopes)[0]:
                if deny_all or name in denied_tools:
                    continue
                available.append(item)
        if scopes is not None and principal_id and "superate:run" in scopes:
            dynamic = self.superate.list_published_definitions(principal_id, scopes)
            for item in dynamic:
                if deny_all or item["name"] in denied_tools:
                    continue
                available.append(item)
        return [self._enriched(item) for item in available]

    def _enriched(self, definition: dict[str, Any]) -> dict[str, Any]:
        """Describe each registered tool once: rebuilding all of them took most of every request.

        The result is shared between requests, so callers must not edit what is inside it.
        """
        known = self._enriched_definitions.get(id(definition))
        if known is None or known[0] is not definition:
            known = (definition, enrich_tool_definitions([definition], self.policy.TOOL_SCOPES)[0])
            if definition["name"] in self.policy.TOOL_SCOPES:  # tools published by users change
                self._enriched_definitions[id(definition)] = known
        return dict(known[1])

    def _safe_event(self, level: str, event_type: str, message: str, metadata: dict[str, Any]) -> None:
        """Telemetry is best-effort and must not turn a completed tool action into a failure."""
        try:
            self.store.add_event(level, event_type, message, metadata)
        except Exception:
            with self._metric_lock:
                self._instrumentation_errors += 1

    def _record_sample(self, name: str, status: str, duration_ms: float, error_type: str | None = None) -> None:
        sample = {
            "tool": name if isinstance(name, str) and len(name) <= 64 else "invalid_name",
            "status": status,
            "duration_ms": round(max(0.0, float(duration_ms)), 2),
            "recorded_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "error_type": (error_type or "")[:80],
        }
        # Only bounded metadata is retained. Arguments, prompts, credentials and outputs are never sampled.
        with self._metric_lock:
            self._call_samples.append(sample)
        try:
            self.reliability_intelligence.record(
                sample["tool"], sample["status"], sample["duration_ms"], sample["error_type"] or None
            )
        except Exception:
            # Persistent diagnostics are best-effort; they must never turn a
            # completed tool operation into a failed operation.
            with self._metric_lock:
                self._instrumentation_errors += 1

    @staticmethod
    def _percentile(values: list[float], percentile: float) -> float | None:
        if not values:
            return None
        ordered = sorted(values)
        index = min(len(ordered) - 1, max(0, int((len(ordered) - 1) * percentile + 0.5)))
        return round(ordered[index], 2)

    def reliability_report(self, scopes: frozenset[str] | None = None, principal_name: str | None = None) -> dict[str, Any]:
        registry = audit_tool_registry(TOOL_DEFINITIONS, self.policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
        visible_tools = self.definitions(scopes, principal_name) if scopes is not None else self.definitions()
        with self._metric_lock:
            samples = list(self._call_samples)
            instrumentation_errors = self._instrumentation_errors
        status_counts = Counter(item["status"] for item in samples)
        error_count = status_counts.get("error", 0)
        error_rate = round(error_count / len(samples), 4) if samples else 0.0
        by_tool: dict[str, list[dict[str, Any]]] = {}
        for item in samples:
            by_tool.setdefault(item["tool"], []).append(item)
        tool_metrics = []
        for tool_name, entries in sorted(by_tool.items()):
            durations = [float(item["duration_ms"]) for item in entries]
            tool_metrics.append({
                "tool": tool_name,
                "calls": len(entries),
                "successes": sum(1 for item in entries if item["status"] == "ok"),
                "errors": sum(1 for item in entries if item["status"] == "error"),
                "denials": sum(1 for item in entries if item["status"] == "denied"),
                "p50_ms": self._percentile(durations, 0.50),
                "p95_ms": self._percentile(durations, 0.95),
                "max_ms": round(max(durations), 2) if durations else None,
                "last_status": entries[-1]["status"],
            })
        visible_names = [item["name"] for item in visible_tools]
        try:
            persistent_intelligence = self.reliability_intelligence.report(visible_names)
        except Exception as exc:
            persistent_intelligence = {
                "schema": "nodo.tool-reliability-intelligence.v1", "status": "unavailable",
                "error_type": type(exc).__name__, "automation": {"automatic_remediation": False},
            }
            instrumentation_errors += 1
        try:
            quality_intelligence = self.quality_intelligence.report(visible_names)
        except Exception as exc:
            quality_intelligence = {
                "schema": "nodo.tool-outcome-quality.v1", "status": "unavailable",
                "error_type": type(exc).__name__,
                "summary": {"visible_tools": len(visible_names), "rated_tools": 0, "feedback_count": 0, "average_score": None, "tools_needing_improvement": 0},
                "alerts": [], "tools": [], "subsystems": [],
                "privacy": {"arguments_stored": False, "outputs_stored": False, "principal_ids_stored": False},
                "automation": {"code_modified": False, "permissions_changed": False, "automatic_remediation": False},
            }
            instrumentation_errors += 1
        contract_quality = summarize_tool_contract_quality(visible_tools, self.policy.TOOL_SCOPES)
        return {
            "schema": "nodo.tool-reliability.report.v1",
            "contract_quality": contract_quality,
            "status": "degraded" if (not registry["healthy"] or instrumentation_errors or persistent_intelligence.get("status") == "degraded") else ("warning" if error_count or persistent_intelligence.get("status") == "attention" else "healthy"),
            "registry": registry,
            "persistent_intelligence": persistent_intelligence,
            "quality_intelligence": quality_intelligence,
            "visible_tool_count": len(visible_tools),
            "sample_count": len(samples),
            "sample_window_capacity": self._call_samples.maxlen,
            "status_counts": dict(status_counts),
            "error_rate": error_rate,
            "denial_rate": round(status_counts.get("denied", 0) / len(samples), 4) if samples else 0.0,
            "tools": tool_metrics,
            "instrumentation_errors": instrumentation_errors,
            "privacy": {"stores_arguments": False, "stores_outputs": False, "stores_secrets": False, "retention": "in-memory last 500 call metadata samples"},
        }

    def record_tool_quality_feedback(
        self, tool_name: str, score: int, issue_codes: list[str],
        scopes: frozenset[str], principal_name: str, principal_id: str | None = None,
    ) -> dict[str, Any]:
        """Accept feedback only for tools the caller is currently allowed to discover."""
        visible_names = {
            item["name"] for item in self.definitions(scopes, principal_name, principal_id)
        }
        if tool_name not in visible_names:
            raise PermissionError("No tenés acceso de descubrimiento a esa herramienta.")
        return self.quality_intelligence.record(tool_name, score, issue_codes)

    def call(self, name: str, arguments: dict[str, Any], principal: Principal, *, apply_ahorro: bool = True) -> dict[str, Any]:
        started = perf_counter()
        started_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        trace_id = None
        try:
            from .observability import current_trace_id
            trace_id = current_trace_id()
        except Exception:
            pass
        ahorro_owner = principal.credential_id or principal.name
        if self.ahorro is not None and apply_ahorro and not name.startswith(("nodo_agent_runtime_", "nodo_objective_", "cyber_", "study_", "utility_", "pro_")) and name not in set():
            try:
                self.ahorro.preflight(name, arguments, owner=ahorro_owner)
            except Exception:
                # Optimization is best-effort; authorization and tool validation remain authoritative.
                pass
        try:
            result = self._call_impl(name, arguments, principal)
            if self.ahorro is not None and apply_ahorro and not name.startswith(("nodo_agent_runtime_", "nodo_objective_", "cyber_", "study_", "utility_", "pro_")) and name not in {"nodo_ai_response_council", "nodo_ai_blind_eval_review_report", "nodo_ai_debate_execute", "nodo_ai_claim_review_dispatch", "nodo_integration_list", "nodo_integration_describe", "nodo_integration_prepare", "nodo_integration_approve", "nodo_integration_execute", "nodo_integration_history", "nodo_integration_records_search", "nodo_project_context_federated_search", "nodo_project_relations_list", "nodo_project_knowledge_graph_query", "nodo_project_knowledge_graph_provenance", "nodo_project_knowledge_graph_health", "nodo_integration_changes_list", "nodo_integration_contract_test_plan", "nodo_integration_compatibility_diff", "nodo_tool_evolution_assess", "nodo_tool_evolution_benchmark_run", "nodo_tool_evolution_history", "nodo_tool_evolution_compare", "nodo_tool_quality_feedback"}:
                try:
                    original_result = result
                    if name in self.ahorro.EVIDENCE_TOOLS:
                        metadata = result.get("_nodo_ahorro", {}) if isinstance(result, dict) else {}
                        if metadata.get("compacted") and metadata.get("result_ref"):
                            self.ahorro.remember_evidence_reference(name, arguments, metadata["result_ref"], owner=ahorro_owner)
                        else:
                            self.ahorro.remember_evidence(name, arguments, original_result, owner=ahorro_owner)
                except Exception:
                    # Never turn a successful tool result into a failure because of optimization.
                    pass
            # Redact absolute server paths from error-like fields in public tool
            # payloads without touching legitimate project-relative success paths.
            if isinstance(result, (dict, list)):
                result = sanitize_tool_result_errors(result)
            # Add a structural assurance handoff for external AI clients. Internal
            # workflow calls intentionally keep the original dependency payload.
            if apply_ahorro and isinstance(result, dict):
                try:
                    visible_names = {item["name"] for item in self.definitions(
                        principal.scopes, principal.name, principal.credential_id
                    )}
                    result = self.result_assurance.attach(name, result, visible_names)
                except Exception:
                    # Assurance is advisory and must never break a completed tool call.
                    with self._metric_lock:
                        self._instrumentation_errors += 1
        except Exception as exc:
            status = "denied" if isinstance(exc, PermissionError) else "error"
            duration_ms = round((perf_counter() - started) * 1000, 2)
            self._record_sample(name, status, duration_ms, type(exc).__name__)
            if self.ahorro is not None and apply_ahorro:
                try:
                    self.ahorro.record_tool_call(name, False)
                except Exception:
                    pass
            if self.viewcode is not None:
                try:
                    self.viewcode.record_activity(principal.name, name, f"Tool call {status}: {type(exc).__name__}",
                        target=str(arguments.get("file_path") or arguments.get("project_id") or arguments.get("scene_id") or "")[:240],
                        team_id=arguments.get("team_id") if isinstance(arguments.get("team_id"), str) else None,
                        status=status)
                except Exception:
                    pass
            self._safe_event(
                "warning" if isinstance(exc, PermissionError) else "error",
                "tool.execution_failed", f"Falló la ejecución de {name if isinstance(name, str) else 'invalid_name'}.",
                {"tool": name if isinstance(name, str) else "invalid_name", "principal": principal.name,
                 "credential_id": principal.credential_id, "error_type": type(exc).__name__, "duration_ms": duration_ms},
            )
            if self.observability is not None:
                try:
                    self.observability.record_span(trace_id, principal.name, "tool.call", status, duration_ms,
                        {"tool": name if isinstance(name, str) else "invalid_name", "credential_id": principal.credential_id or "", "error_type": type(exc).__name__}, started_at=started_at)
                except Exception:
                    pass
            raise
        duration_ms = round((perf_counter() - started) * 1000, 2)
        operation_ok = not (isinstance(result, dict) and result.get("ok") is False)
        operation_status = "ok" if operation_ok else "error"
        self._record_sample(name, operation_status, duration_ms, None if operation_ok else "composed_tool_failed")
        if self.ahorro is not None and apply_ahorro:
            try:
                self.ahorro.record_tool_call(name, operation_ok)
            except Exception:
                pass
        if self.viewcode is not None:
            try:
                self.viewcode.record_activity(principal.name, name, f"NODO tool execution {'completed' if operation_ok else 'incomplete'}.",
                    target=str(arguments.get("file_path") or arguments.get("project_id") or arguments.get("scene_id") or "")[:240],
                    team_id=arguments.get("team_id") if isinstance(arguments.get("team_id"), str) else None,
                    status="observed" if operation_ok else "failed")
            except Exception:
                pass
        self._safe_event("info" if operation_ok else "warning", "tool.executed" if operation_ok else "tool.execution_incomplete", f"Se ejecutó {name}.", {
            "tool": name, "principal": principal.name, "credential_id": principal.credential_id,
            "duration_ms": duration_ms, "result": "success" if operation_ok else "failed",
        })
        if self.observability is not None:
            try:
                self.observability.record_span(trace_id, principal.name, "tool.call", operation_status, duration_ms,
                    {"tool": name, "credential_id": principal.credential_id or ""}, started_at=started_at)
            except Exception:
                pass
        return result

    def call_internal(self, name: str, arguments: dict[str, Any], principal: Principal) -> dict[str, Any]:
        """Execute an internal workflow step without compacting its dependency output."""
        return self.call(name, arguments, principal, apply_ahorro=False)

    def _call_impl(self, name: str, arguments: dict[str, Any], principal: Principal) -> dict[str, Any]:
        if not isinstance(name, str) or not name:
            raise ValueError("Tool name must be a non-empty string.")
        allowed, reason = self.policy.authorize(name, principal.scopes)
        if not allowed:
            self._safe_event("warning", "tool.denied", f"Acceso denegado a {name}.", {"tool": name, "principal": principal.name, "reason": reason})
            raise PermissionError(reason)
        if self.policy_engine is not None:
            overlay_allowed, overlay_reason, rule_id = self.policy_engine.authorize(name, principal.name, principal.credential_id)
            if not overlay_allowed:
                self._safe_event("warning", "policy.tool_denied", f"La política administrativa bloqueó {name}.", {"tool": name, "principal": principal.name, "rule_id": rule_id})
                raise PermissionError(overlay_reason)
        if not isinstance(arguments, dict):
            raise ValueError("Tool arguments must be an object.")
        dynamic_superate = isinstance(name, str) and name.startswith("superate_") and name not in self._definitions
        if dynamic_superate:
            definition = self.superate.definition_by_name(name, principal.governance_owner)
            if not definition:
                raise ValueError("Unknown or unpublished Superate command.")
            validate_tool_arguments(name, arguments, definition)
            result = self.superate.execute_by_name(
                name, principal.governance_owner, arguments, principal.scopes,
                lambda child_name, child_args: self.call_internal(child_name, child_args, principal),
            )
            return {"tool": name, "ok": result.get("status") == "completed", "result": result}
        if name not in self._definitions:
            raise ValueError("Unknown tool.")
        validate_tool_arguments(name, arguments, self._definitions[name])

        if name.startswith("pro_"):
            result = self.professional_ops.execute(name, arguments, principal.credential_id or principal.name)
        elif name.startswith(("cyber_", "study_", "utility_")):
            result = self.specialist_tools.execute(name, arguments)
        elif name.startswith("sense_"):
            result = self.sense_tools.execute(name, arguments)
        elif name == "nodo_metoll_inspect":
            self._require_keys(arguments, {"session_id"}, {"session_id"})
            result = self.metoll.inspect_session(principal.governance_owner, arguments["session_id"])
        elif name == "nodo_metoll_history":
            self._require_keys(arguments, {"limit"}, set())
            result = self.metoll.history(principal.governance_owner, arguments.get("limit", 30))
        elif name == "nodo_metoll_audit_verify":
            self._require_no_extra(arguments, set())
            result = self.metoll.verify_audit(principal.governance_owner)
        elif name == "nodo_superate_list":
            self._require_keys(arguments, {"status", "limit"}, set())
            result = {"tools": self.superate.list_tools(principal.governance_owner, arguments.get("status"), arguments.get("limit", 50))}
        elif name == "nodo_superate_run":
            self._require_keys(arguments, {"tool_id", "inputs"}, {"tool_id", "inputs"})
            result = self.superate.execute(arguments["tool_id"], principal.governance_owner, arguments["inputs"], principal.scopes,
                lambda child_name, child_args: self.call_internal(child_name, child_args, principal))
        elif name == "nodo_superate_history":
            self._require_keys(arguments, {"tool_id", "limit"}, {"tool_id"})
            result = {"runs": self.superate.history(arguments["tool_id"], principal.governance_owner, arguments.get("limit", 20))}
        elif name == "nodo_superate_capability_plan":
            self._require_keys(arguments, {"goal", "limit"}, {"goal"})
            result = self.superate.capability_plan(arguments["goal"], arguments.get("limit", 8))
        elif name == "nodo_superate_audit_verify":
            self._require_no_extra(arguments, set())
            result = self.superate.verify_audit(principal.governance_owner)
        elif name == "nodo_superate_evolution_plan":
            self._require_keys(arguments, {"goal", "limit"}, {"goal"})
            result = self.superate.evolution_plan(arguments["goal"], arguments.get("limit", 8))
        elif name == "nodo_superate_evolution_report":
            self._require_keys(arguments, {"tool_id", "limit"}, {"tool_id"})
            result = self.superate.evolution_report(arguments["tool_id"], principal.governance_owner, arguments.get("limit", 20))
        elif name == "nodo_superate_version_diff":
            self._require_keys(arguments, {"tool_id", "from_version", "to_version"}, {"tool_id", "from_version", "to_version"})
            result = self.superate.version_diff(arguments["tool_id"], principal.governance_owner,
                                                arguments["from_version"], arguments["to_version"])
        elif name == "nodo_superate_evolution_benchmark_compare":
            self._require_keys(arguments, {"tool_id", "reference_evaluation_id", "candidate_evaluation_id"},
                               {"tool_id", "reference_evaluation_id", "candidate_evaluation_id"})
            result = self.superate.compare_evaluations(
                arguments["tool_id"], principal.governance_owner,
                arguments["reference_evaluation_id"], arguments["candidate_evaluation_id"],
            )
        elif name == "nodo_superate_extension_compare_versions":
            self._require_keys(arguments, {"extension_id", "base_version", "candidate_version", "cases"}, {"extension_id", "base_version", "candidate_version", "cases"})
            if self.superate_extensions is None:
                raise ValueError("Superate Extensions no está configurado.")
            result = self.superate_extensions.compare_versions(principal.governance_owner, arguments["extension_id"], arguments["base_version"], arguments["candidate_version"], arguments["cases"])
        elif name == "nodo_superate_extension_test_history":
            self._require_keys(arguments, {"extension_id", "limit"}, set())
            if self.superate_extensions is None:
                raise ValueError("Superate Extensions no está configurado.")
            result = self.superate_extensions.test_history(principal.governance_owner, arguments.get("extension_id"), arguments.get("limit", 20))
        elif name == "nodo_superate_extension_adversarial_history":
            self._require_keys(arguments, {"extension_id", "limit"}, set())
            if self.superate_extensions is None:
                raise ValueError("Superate Extensions no está configurado.")
            result = self.superate_extensions.adversarial_probe_history(principal.governance_owner, arguments.get("extension_id"), arguments.get("limit", 20))
        elif name == "nodo_superate_extension_run":
            self._require_keys(arguments, {"extension_id", "inputs"}, {"extension_id", "inputs"})
            if self.superate_extensions is None:
                raise ValueError("Superate Extensions no está configurado.")
            result = self.superate_extensions.run(principal.governance_owner, arguments["extension_id"], arguments["inputs"])
        elif name == "nodo_superate_extension_list":
            self._require_keys(arguments, {"limit"}, set())
            if self.superate_extensions is None:
                raise ValueError("Superate Extensions no está configurado.")
            result = self.superate_extensions.list(principal.governance_owner, arguments.get("limit", 50))
        elif name == "nodo_superate_extension_audit_verify":
            self._require_no_extra(arguments, set())
            if self.superate_extensions is None:
                raise ValueError("Superate Extensions no está configurado.")
            result = self.superate_extensions.verify_audit(principal.governance_owner)
        elif name == "nodo_project_context_federated_search":
            self._require_keys(arguments, {"project_id", "query", "limit", "include_memory", "include_integrations", "objective_id", "task_id"}, {"project_id", "query"})
            if arguments.get("objective_id") and "swarm:read" not in principal.scopes:
                raise PermissionError("This search requires swarm:read when objective/task relationships are requested.")
            if arguments.get("task_id") and not arguments.get("objective_id"):
                raise ValueError("task_id requires objective_id.")
            if self.project_context_federation is None:
                raise ValueError("Project Context Federation is not configured.")
            result = self.project_context_federation.search(
                owner=principal.credential_id or principal.name, **arguments,
            )
        elif name == "nodo_project_relations_list":
            self._require_keys(arguments, {"project_id", "objective_id", "task_id", "limit"}, {"project_id"})
            if self.project_relations is None:
                raise ValueError("Project record relations are not configured.")
            result = self.project_relations.list(owner=principal.credential_id or principal.name, **arguments)
        elif name == "nodo_project_knowledge_graph_query":
            self._require_keys(arguments, {"project_id", "limit", "depth"}, {"project_id"})
            if self.project_operational_graph is None:
                raise ValueError("Project Operational Knowledge Graph is not configured.")
            result = self.project_operational_graph.query(owner=principal.credential_id or principal.name, **arguments)
        elif name == "nodo_project_knowledge_graph_provenance":
            self._require_keys(arguments, {"project_id", "limit"}, {"project_id"})
            if self.project_operational_graph is None:
                raise ValueError("Project Operational Knowledge Graph is not configured.")
            result = self.project_operational_graph.provenance(owner=principal.credential_id or principal.name, **arguments)
        elif name == "nodo_project_knowledge_graph_health":
            self._require_keys(arguments, {"project_id"}, {"project_id"})
            if self.project_operational_graph is None:
                raise ValueError("Project Operational Knowledge Graph is not configured.")
            result = self.project_operational_graph.health(owner=principal.credential_id or principal.name, **arguments)
        elif name == "nodo_project_memory_share":
            self._require_keys(arguments, {"project_id", "grantee_id", "permission", "ttl_days"}, {"project_id", "grantee_id"})
            if self.project_memory is None:
                raise ValueError("Project Memory is not configured.")
            active_ids = {item["credential_id"] for item in self.store.list_api_credentials() if item.get("status") == "active"}
            if arguments.get("grantee_id") not in active_ids:
                raise ValueError("grantee_id must identify an active NODO credential.")
            result = self.project_memory.grant(owner=principal.credential_id or principal.name, **arguments)
        elif name == "nodo_project_memory_unshare":
            self._require_keys(arguments, {"project_id", "grantee_id"}, {"project_id", "grantee_id"})
            if self.project_memory is None:
                raise ValueError("Project Memory is not configured.")
            result = self.project_memory.revoke(owner=principal.credential_id or principal.name, **arguments)
        elif name == "nodo_project_memory_share_list":
            self._require_keys(arguments, {"project_id"}, {"project_id"})
            if self.project_memory is None:
                raise ValueError("Project Memory is not configured.")
            result = self.project_memory.list_shares(owner=principal.credential_id or principal.name, **arguments)
        elif name == "nodo_tool_intelligence_recommend":
            self._require_keys(arguments, {"goal", "limit"}, {"goal"})
            if self.workflow_intelligence is None:
                raise ValueError("NODO Tool Intelligence is not configured.")
            result = self.workflow_intelligence.recommend(
                arguments["goal"], principal.name, principal.scopes, arguments.get("limit", 5))
        elif name == "nodo_tool_intelligence_evaluate":
            self._require_keys(arguments, {"tool_names"}, {"tool_names"})
            if self.workflow_intelligence is None:
                raise ValueError("NODO Tool Intelligence is not configured.")
            result = self.workflow_intelligence.evaluate_outcomes(
                arguments["tool_names"], principal.name, principal.scopes)
        elif name == "nodo_tool_quality_feedback":
            self._require_keys(arguments, {"tool_name", "score", "issue_codes"}, {"tool_name", "score"})
            feedback = self.record_tool_quality_feedback(
                arguments["tool_name"], arguments["score"], arguments.get("issue_codes", []),
                principal.scopes, principal.name, principal.credential_id or principal.name,
            )
            visible_names = [item["name"] for item in self.definitions(
                principal.scopes, principal.name, principal.credential_id or principal.name
            )]
            result = {
                "schema": "nodo.tool-quality-feedback-result.v1",
                "feedback": feedback,
                "quality_intelligence": self.quality_intelligence.report(visible_names),
                "limitations": [
                    "La puntuación es una observación del agente o evaluador, no una certificación de corrección.",
                    "No se almacenan prompts, argumentos, outputs, comentarios ni identificadores de principal.",
                    "Las señales agregadas orientan nuevas pruebas; no cambian automáticamente permisos, código o enrutamiento.",
                ],
            }
        elif name == "nodo_tool_lab_plan":
            self._require_keys(arguments, {"tool_names"}, {"tool_names"})
            if self.workflow_intelligence is None:
                raise ValueError("NODO Tool Intelligence is not configured.")
            result = self.workflow_intelligence.tool_lab_plan(
                arguments["tool_names"], principal.name, principal.scopes)
        elif name == "nodo_objective_plan":
            self._require_keys(arguments, {"team_id", "goal", "max_tasks", "ttl_hours", "idempotency_key", "dependency_gate"}, {"team_id", "goal"})
            if self.objective_orchestrator is None or self.intelligence_core is None or self.agent_swarm is None:
                raise ValueError("NODO Objective Orchestrator is not configured.")
            result = self.objective_orchestrator.create_plan(
                owner=principal.name, team_id=arguments["team_id"], goal=arguments["goal"],
                intelligence=self.intelligence_core, swarm=self.agent_swarm,
                max_tasks=arguments.get("max_tasks", 7), ttl_hours=arguments.get("ttl_hours", 72),
                idempotency_key=arguments.get("idempotency_key"),
                dependency_gate=arguments.get("dependency_gate", "completion"),
                admin="credentials:manage" in principal.scopes,
            )
        elif name == "nodo_objective_get":
            self._require_keys(arguments, {"objective_id"}, {"objective_id"})
            if self.objective_orchestrator is None or self.agent_swarm is None:
                raise ValueError("NODO Objective Orchestrator is not configured.")
            result = self.objective_orchestrator.get_objective(
                principal.name, arguments["objective_id"], swarm=self.agent_swarm,
                admin="credentials:manage" in principal.scopes,
            )
            if result is None:
                raise ValueError("Objective not found for this authenticated principal.")
        elif name == "nodo_apps_connector_search":
            self._require_keys(arguments, {"query", "category", "limit"}, set())
            result = search_apps(arguments.get("query", ""), arguments.get("category"), arguments.get("limit", 30))
        elif name == "nodo_skills_search":
            self._require_keys(arguments, {"query", "domain", "limit"}, set())
            result = search_skills(arguments.get("query", ""), arguments.get("domain"), arguments.get("limit", 25))
        elif name == "nodo_skills_get":
            self._require_keys(arguments, {"skill_id"}, {"skill_id"})
            result = get_skill(arguments["skill_id"])
            if result is None:
                raise ValueError("Skill not found in the built-in catalogue.")
        elif name == "nodo_skills_stats":
            self._require_no_extra(arguments, set())
            result = skill_stats()
        elif name == "dev_device_agent_configure":
            self._require_keys(arguments, {"port", "rotate_token", "enable_gui_control", "enable_mobile_control", "enable_app_launch", "enable_app_discovery", "enable_command_execution"}, set())
            result = configure_device_bridge(port=arguments.get("port", 8766), rotate_token=arguments.get("rotate_token", False),
                enable_gui_control=arguments.get("enable_gui_control", False), enable_mobile_control=arguments.get("enable_mobile_control", False),
                enable_app_launch=arguments.get("enable_app_launch", True), enable_app_discovery=arguments.get("enable_app_discovery", False),
                enable_command_execution=arguments.get("enable_command_execution", False))
        elif name == "dev_device_agent_status":
            self._require_no_extra(arguments, set())
            result = device_agent_status()
        elif name == "dev_device_agent_catalog":
            self._require_no_extra(arguments, set())
            result = device_agent_catalog()
        elif name == "dev_device_agent_register_app":
            self._require_keys(arguments, {"app_id", "display_name", "executable_path", "confirmed"}, {"app_id", "display_name", "executable_path", "confirmed"})
            result = register_local_application(arguments["app_id"], arguments["display_name"], arguments["executable_path"], confirmed=arguments["confirmed"])
        elif name == "dev_device_agent_execute":
            self._require_keys(arguments, {"action", "arguments", "confirmed"}, {"action"})
            result = execute_device_action(arguments["action"], arguments.get("arguments", {}), confirmed=arguments.get("confirmed", False))
        elif name == "dev_device_agent_action_status":
            self._require_keys(arguments, {"approval_id"}, {"approval_id"})
            result = device_agent_action_status(arguments["approval_id"])
        elif name == "nodo_integration_list":
            self._require_keys(arguments, {"limit"}, set())
            result = self.integration_hub.list(principal.credential_id or principal.name, arguments.get("limit", 100))
        elif name == "nodo_integration_describe":
            self._require_keys(arguments, {"connector_id", "operation_id"}, {"connector_id"})
            result = self.integration_hub.describe(principal.credential_id or principal.name,
                arguments["connector_id"], arguments.get("operation_id"))
        elif name == "nodo_integration_prepare":
            self._require_keys(arguments, {"connector_id", "operation_id", "path_params", "query", "headers", "body"}, {"connector_id", "operation_id"})
            result = self.integration_hub.prepare(principal.credential_id or principal.name,
                arguments["connector_id"], arguments["operation_id"], path_params=arguments.get("path_params"),
                query=arguments.get("query"), headers=arguments.get("headers"), body=arguments.get("body"))
        elif name == "nodo_integration_approve":
            self._require_keys(arguments, {"approval_id", "decision"}, {"approval_id", "decision"})
            result = self.integration_hub.decide(arguments["approval_id"], arguments["decision"], principal.name)
        elif name == "nodo_integration_execute":
            self._require_keys(arguments, {"connector_id", "operation_id", "path_params", "query", "headers", "body", "approval_id"}, {"connector_id"})
            result = self.integration_hub.execute(owner=principal.credential_id or principal.name,
                connector_id=arguments["connector_id"], operation_id=arguments.get("operation_id"),
                path_params=arguments.get("path_params"), query=arguments.get("query"), headers=arguments.get("headers"),
                body=arguments.get("body"), approval_id=arguments.get("approval_id"), scopes=principal.scopes)
        elif name == "nodo_integration_records_search":
            self._require_keys(arguments, {"connector_id", "query", "record_type", "include_deleted", "limit", "offset"}, {"connector_id"})
            result = self.integration_hub.list_records(
                principal.credential_id or principal.name, arguments["connector_id"],
                query=arguments.get("query"), record_type=arguments.get("record_type"),
                include_deleted=arguments.get("include_deleted", False),
                limit=arguments.get("limit", 50), offset=arguments.get("offset", 0), byte_budget=64 * 1024,
            )
        elif name == "nodo_integration_changes_list":
            self._require_keys(arguments, {"connector_id", "limit", "before_change_id"}, {"connector_id"})
            result = self.integration_hub.list_record_changes(
                principal.credential_id or principal.name, arguments["connector_id"],
                limit=arguments.get("limit", 50), before_change_id=arguments.get("before_change_id"),
            )
        elif name == "nodo_integration_history":
            self._require_keys(arguments, {"limit"}, set())
            result = self.integration_hub.history(principal.credential_id or principal.name, arguments.get("limit", 50))
        elif name == "nodo_integration_contract_test_plan":
            self._require_keys(arguments, {"connector_id"}, {"connector_id"})
            result = self.integration_hub.contract_test_plan(principal.credential_id or principal.name, arguments["connector_id"])
        elif name == "nodo_integration_compatibility_diff":
            self._require_keys(arguments, {"connector_id", "candidate_spec"}, {"connector_id", "candidate_spec"})
            result = self.integration_hub.compatibility_diff(principal.credential_id or principal.name,
                arguments["connector_id"], arguments["candidate_spec"])
        elif name.startswith("nodo_agent_runtime_"):
            if self.agent_runtime is None:
                raise ValueError("NODO Agent Runtime is not configured.")
            if name == "nodo_agent_runtime_status":
                self._require_no_extra(arguments, set())
                result = self.agent_runtime.list_bindings(100)
            elif name == "nodo_agent_runtime_run":
                self._require_keys(arguments, {"agent_package_key", "input"}, {"agent_package_key", "input"})
                result = self.agent_runtime.run(arguments["agent_package_key"], arguments["input"])
            elif name == "nodo_agent_runtime_runs":
                self._require_keys(arguments, {"agent_package_key", "limit"}, set())
                result = {"runs": self.agent_runtime.list_runs(arguments.get("agent_package_key"), arguments.get("limit", 50))}
            elif name == "nodo_agent_runtime_benchmark":
                self._require_keys(arguments, {"agent_package_key", "cases"}, {"agent_package_key", "cases"})
                if self.agent_benchmarks is None:
                    raise ValueError("NODO Agent Runtime benchmarks are not configured.")
                result = self.agent_benchmarks.run(arguments["agent_package_key"], arguments["cases"])
            elif name == "nodo_agent_runtime_benchmarks":
                self._require_keys(arguments, {"limit"}, set())
                if self.agent_benchmarks is None:
                    raise ValueError("NODO Agent Runtime benchmarks are not configured.")
                result = {"runs": self.agent_benchmarks.list_runs(arguments.get("limit", 50))}
            elif name == "nodo_agent_runtime_benchmark_compare":
                self._require_keys(arguments, {"first_id", "second_id"}, {"first_id", "second_id"})
                if self.agent_benchmarks is None:
                    raise ValueError("NODO Agent Runtime benchmarks are not configured.")
                result = self.agent_benchmarks.compare(arguments["first_id"], arguments["second_id"])
            else:
                raise ValueError("Unknown NODO Agent Runtime operation.")
        elif name == "nodo_ai_workflow_dispatch":
            self._require_keys(arguments, {"tasks", "max_parallel", "timeout_seconds", "fail_fast", "idempotency_key",
                "max_cost_usd", "reuse_identical_tasks"}, {"tasks"})
            if self.workflow_dispatcher is None:
                raise ValueError("AI Workflow Dispatcher is not configured.")
            owner = principal.governance_owner
            dispatch_arguments = dict(arguments)
            dispatch_arguments["idempotency_key"] = dispatch_arguments.get("idempotency_key") or ("mcpwf-" + uuid.uuid4().hex)
            result = self.workflow_dispatcher.dispatch(owner=owner, **dispatch_arguments)
        elif name == "nodo_ai_response_council":
            self._require_keys(arguments, {"question", "context", "evidence", "constraints", "provider", "model", "reviewer_provider", "reviewer_model", "mode", "timeout_seconds", "max_cost_usd", "idempotency_key"}, {"question", "provider", "model"})
            from .response_intelligence import dispatch_response_council
            result = dispatch_response_council(self.workflow_dispatcher, principal.credential_id or principal.name, **arguments)
        elif name == "nodo_ai_blind_eval_review_report":
            self._require_keys(arguments, {"trial_id"}, {"trial_id"})
            if self.blind_evaluation is None:
                raise ValueError("Blind Evaluation Lab is not configured.")
            result = self.blind_evaluation.review_report(owner=principal.credential_id or principal.name, **arguments)
        elif name == "nodo_ai_debate_execute":
            self._require_keys(arguments, {"question", "provider", "model", "reviewer_provider", "reviewer_model", "task_class", "context", "evidence", "constraints", "mode", "timeout_seconds", "max_cost_usd", "idempotency_key"}, {"question", "provider", "model"})
            from .cognitive_execution import dispatch_debate
            result = dispatch_debate(self.workflow_dispatcher, principal.credential_id or principal.name, **arguments)
        elif name == "nodo_ai_claim_review_dispatch":
            self._require_keys(arguments, {"claims", "sources", "provider", "model", "reviewer_provider", "reviewer_model", "timeout_seconds", "max_cost_usd", "idempotency_key"}, {"claims", "sources", "provider", "model"})
            from .cognitive_execution import dispatch_claim_reviews
            result = dispatch_claim_reviews(self.workflow_dispatcher, principal.credential_id or principal.name, **arguments)
        elif name == "list_devices":
            self._require_no_extra(arguments, set())
            result: Any = self.store.list_devices()
        elif name == "read_temperature":
            self._require_keys(arguments, {"device_id"}, {"device_id"})
            device = self._device(arguments["device_id"])
            readings = self.store.get_readings(device["id"], 1)
            result = {"device_id": device["id"], "name": device["name"], "temperature": readings[-1]["temperature"] if readings else None, "unit": device["unit"], "recorded_at": readings[-1]["recorded_at"] if readings else None, "simulated": device["simulated"]}
        elif name == "read_device_status":
            self._require_keys(arguments, {"device_id"}, {"device_id"})
            device = self._device(arguments["device_id"])
            result = {key: device[key] for key in ("id", "name", "kind", "location", "status", "simulated", "temperature_warning", "unit")}
        elif name == "get_history":
            self._require_keys(arguments, {"device_id", "limit"}, {"device_id"})
            device = self._device(arguments["device_id"])
            raw_limit = arguments.get("limit", 30)
            if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or not 1 <= raw_limit <= 200:
                raise ValueError("limit must be an integer between 1 and 200.")
            result = {"device_id": device["id"], "readings": self.store.get_readings(device["id"], raw_limit)}
        elif name == "detect_anomaly":
            self._require_keys(arguments, {"device_id"}, {"device_id"})
            device = self._device(arguments["device_id"])
            readings = self.store.get_readings(device["id"], 1)
            result = {"device_id": device["id"], **analyze_anomaly(readings, float(device["temperature_warning"]))}
        elif name == "list_mqtt_devices":
            self._require_no_extra(arguments, set())
            result = {"connector": self.mqtt_connector.health() if self.mqtt_connector else None, "devices": self.store.list_mqtt_devices()}
        elif name == "read_mqtt_device":
            self._require_keys(arguments, {"device_id"}, {"device_id"})
            device_id = self._valid_id(arguments["device_id"])
            reading = self.store.get_mqtt_latest_reading(device_id)
            if not reading:
                raise ValueError(f"No MQTT telemetry found for device '{device_id}'.")
            result = reading
        elif name == "create_alert":
            self._require_keys(arguments, {"title", "message"}, {"title", "message"})
            if not isinstance(arguments["title"], str) or not isinstance(arguments["message"], str):
                raise ValueError("title and message must be strings.")
            title, message = arguments["title"].strip(), arguments["message"].strip()
            if not title or not message or len(title) > 120 or len(message) > 2000:
                raise ValueError("title and message must be non-empty and within their length limits.")
            result = self.store.create_alert(title, message, source="agent-tool")
        elif name == "list_connectors":
            self._require_no_extra(arguments, set())
            result = self.connector_registry.list_connectors(
                self.mqtt_connector.health() if self.mqtt_connector else None,
                self.modbus_connector.health() if self.modbus_connector else None,
            )
        elif name == "get_device_health":
            self._require_keys(arguments, {"device_id", "stale_after_seconds"}, {"device_id"})
            device = self._device(arguments["device_id"])
            stale_after = arguments.get("stale_after_seconds", 60)
            if isinstance(stale_after, bool) or not isinstance(stale_after, int) or not 5 <= stale_after <= 3600:
                raise ValueError("stale_after_seconds must be an integer between 5 and 3600.")
            readings = self.store.get_readings(device["id"], 1)
            latest = readings[-1] if readings else None
            age_seconds = None
            if latest:
                observed = datetime.fromisoformat(latest["recorded_at"])
                age_seconds = max(0, int((datetime.now(timezone.utc) - observed).total_seconds()))
            reasons = []
            if not latest:
                reasons.append("no_readings")
            elif float(latest["temperature"]) >= float(device["temperature_warning"]):
                reasons.append("temperature_threshold_exceeded")
            if age_seconds is not None and age_seconds > stale_after:
                reasons.append("reading_stale")
            if device["status"] != "online":
                reasons.append("device_not_online")
            result = {"device_id": device["id"], "status": "attention" if reasons else "healthy", "reasons": reasons, "latest_reading": latest, "age_seconds": age_seconds, "stale_after_seconds": stale_after, "simulated": device["simulated"], "note": "Reglas simples sobre telemetría; no es diagnóstico industrial."}
        elif name == "list_simulation_scenarios":
            self._require_no_extra(arguments, set())
            result = self.scenario_engine.list_scenarios()
        elif name == "run_simulation":
            self._require_keys(arguments, {"scenario_id"}, {"scenario_id"})
            scenario_id = arguments["scenario_id"]
            if not isinstance(scenario_id, str) or len(scenario_id) > 80:
                raise ValueError("scenario_id must be a string of at most 80 characters.")
            result = self.scenario_engine.run(scenario_id)
        elif name == "get_runtime_diagnostics":
            self._require_no_extra(arguments, set())
            result = self.diagnostics.snapshot() if self.diagnostics else {"status": "not_configured"}
        elif name == "nodo_tool_search":
            self._require_keys(arguments, {"query", "category", "limit"}, {"query"})
            query = arguments["query"]
            if not isinstance(query, str) or not 1 <= len(query.strip()) <= 240:
                raise ValueError("query must contain 1-240 non-whitespace characters.")
            limit = arguments.get("limit", 20)
            if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
                raise ValueError("limit must be an integer from 1 to 50.")
            category = arguments.get("category")
            if category is not None and (not isinstance(category, str) or len(category) > 48):
                raise ValueError("category must be a short tool family label.")
            visible = self.definitions(principal.scopes, principal.name, principal.credential_id or principal.name)
            matches = search_tools(visible, query, category, limit)
            result = {"schema": "nodo.tool-search.v1", "query": query.strip(), "count": len(matches),
                      "matches": [public_tool_summary(item) for item in matches],
                      "next_steps": ["Llamá nodo_tool_describe con el nombre exacto para obtener esquema, ejemplos y permisos.", "Elegí solo herramientas cuyo scope esté concedido a esta credencial."],
                      "limitations": ["La búsqueda solo incluye herramientas visibles para el principal autenticado.", "La coincidencia es léxica sobre nombres/descripciones; no ejecuta ni demuestra la idoneidad semántica."],
                      "evidence": {"visible_catalogue_size": len(visible), "matched_tool_names": [item.get("name") for item in matches]}}
        elif name == "nodo_tool_describe":
            self._require_keys(arguments, {"name"}, {"name"})
            target = arguments["name"]
            if not isinstance(target, str) or not target or len(target) > 120:
                raise ValueError("name must be a registered tool name up to 120 characters.")
            visible = self.definitions(principal.scopes, principal.name, principal.credential_id or principal.name)
            found = next((item for item in visible if item.get("name") == target), None)
            if found is None:
                raise PermissionError("La herramienta no existe o no está disponible para esta credencial.")
            result = {"schema": "nodo.tool-description.v1", "tool": found,
                      "next_steps": ["Comprobá que los scopes de la credencial cubran la acción antes de invocarla."],
                      "limitations": ["La descripción refleja el contrato registrado; no garantiza disponibilidad de dependencias externas ni éxito de ejecución."],
                      "evidence": {"catalogue_name": found.get("name"), "input_schema_present": isinstance(found.get("inputSchema"), dict), "annotations_present": isinstance(found.get("annotations"), dict)}}
        elif name == "nodo_tool_registry_health":
            self._require_no_extra(arguments, set())
            result = self.reliability_report(principal.scopes, principal.name)
        elif name == "nodo_environment_capability_probe":
            self._require_no_extra(arguments, set())
            result = self.task_readiness.probe()
        elif name == "nodo_task_readiness_assess":
            self._require_keys(arguments, {"task_type", "objective"}, {"task_type", "objective"})
            environment = self.task_readiness.probe()
            visible_names = {item["name"] for item in self.definitions(principal.scopes, principal.name, principal.credential_id)}
            result = self.task_readiness.assess(arguments["task_type"], arguments["objective"], environment, visible_names)
            result["environment_summary"] = environment["summary"]
            result["host"] = environment["host"]
        elif name == "nodo_capability_benchmark_run":
            self._require_keys(arguments, {"domains"}, set())
            result = self.capability_benchmarks.run(arguments.get("domains"))
        elif name == "nodo_tool_evolution_assess":
            self._require_no_extra(arguments, set())
            names = [item["name"] for item in TOOL_DEFINITIONS]
            quality = self.quality_intelligence.report(names)
            result = self.tool_evolution.assess(TOOL_DEFINITIONS, quality_report=quality)
        elif name == "nodo_tool_evolution_benchmark_run":
            self._require_keys(arguments, {"tool_names"}, set())
            result = self.tool_evolution.benchmark(TOOL_DEFINITIONS, principal.credential_id or principal.name, arguments.get("tool_names"))
        elif name == "nodo_tool_evolution_history":
            self._require_keys(arguments, {"limit"}, set())
            result = self.tool_evolution.history(principal.credential_id or principal.name, arguments.get("limit", 20))
        elif name == "nodo_tool_evolution_compare":
            self._require_keys(arguments, {"reference_run_id", "candidate_run_id"}, {"reference_run_id", "candidate_run_id"})
            result = self.tool_evolution.compare(principal.credential_id or principal.name, arguments["reference_run_id"], arguments["candidate_run_id"])
        elif name == "request_approval":
            self._require_keys(arguments, {"action_kind", "target_id", "reason"}, {"action_kind", "reason"})
            allowed_kinds = {"maintenance.inspection", "maintenance.schedule", "operator.review", "data.export"}
            action_kind = arguments["action_kind"]
            reason_text = arguments["reason"]
            target_id = arguments.get("target_id")
            if not isinstance(action_kind, str) or action_kind not in allowed_kinds:
                raise ValueError(f"action_kind must be one of: {', '.join(sorted(allowed_kinds))}.")
            if not isinstance(reason_text, str) or not 5 <= len(reason_text.strip()) <= 1000:
                raise ValueError("reason must contain 5 to 1000 characters.")
            if target_id is not None and (
                not isinstance(target_id, str) or not target_id.strip() or len(target_id) > 80
                or any(ord(char) < 32 for char in target_id)
            ):
                raise ValueError("target_id must be a non-empty string of at most 80 characters without control characters.")
            result = self.store.create_approval_request(
                request_id="apr_" + token_hex(8),
                requester_id=principal.credential_id or "local-admin",
                requester_name=principal.name,
                action_kind=action_kind,
                target_id=target_id.strip() if isinstance(target_id, str) else None,
                reason=reason_text.strip(),
            )
            self._safe_event(
                "warning", "approval.requested", "Un agente solicitó una revisión humana.",
                {"request_id": result["request_id"], "requester": principal.name, "action_kind": action_kind},
            )
        elif name == "get_device_twin":
            self._require_keys(arguments, {"device_id", "stale_after_seconds"}, {"device_id"})
            stale_after = arguments.get("stale_after_seconds", 300)
            if isinstance(stale_after, bool) or not isinstance(stale_after, int):
                raise ValueError("stale_after_seconds must be an integer.")
            result = self.digital_twin.get_twin(self._valid_id(arguments["device_id"]), stale_after)
            if result is None:
                raise ValueError("Device twin not found.")
        elif name == "verify_trust_chain":
            self._require_no_extra(arguments, set())
            result = self.store.verify_trust_chain()
        elif name == "replay_mqtt_history":
            self._require_keys(arguments, {"device_id", "metric_key", "sample_count"}, {"device_id", "metric_key"})
            sample_count = arguments.get("sample_count", 100)
            result = self.replay.analyze(self._valid_id(arguments["device_id"]), arguments["metric_key"], sample_count)
        elif name == "list_modbus_devices":
            self._require_no_extra(arguments, set())
            result = {"connector": self.modbus_connector.health() if self.modbus_connector else {"status": "not_configured"},
                      "devices": self.modbus_connector.list_devices() if self.modbus_connector else []}
        elif name == "read_modbus_device":
            self._require_keys(arguments, {"device_id"}, {"device_id"})
            if self.modbus_connector is None:
                raise ValueError("Modbus TCP connector is not configured.")
            result = self.modbus_connector.read_device(self._valid_id(arguments["device_id"]))
        elif name == "verify_connector_identity":
            self._require_keys(arguments, {"package_id"}, {"package_id"})
            if self.plugin_inspector is None:
                raise ValueError("Connector package inspector is not configured.")
            package_id = arguments["package_id"]
            if not isinstance(package_id, str) or not package_id.strip() or len(package_id) > 80:
                raise ValueError("package_id must contain 1-80 characters.")
            inspection = self.plugin_inspector.inspect(package_id)
            result = {
                "package_id": inspection.get("package_id"),
                "manifest": inspection.get("manifest"),
                "publisher_signature": inspection.get("publisher_signature", {"status": "unsigned", "trusted": False}),
                "declared_integrity": inspection.get("declared_integrity"),
                "static_risk": inspection.get("static_risk"),
                "execution_enabled": False,
                "trust_note": "Una firma válida autentica la clave publicadora confiada y el contenido firmado; no certifica seguridad del código.",
            }
        elif name == "search_knowledge_graph":
            self._require_keys(arguments, {"query", "node_type", "limit"}, {"query"})
            if self.knowledge_graph is None:
                raise ValueError("NODO Knowledge Graph is not configured.")
            query = arguments["query"]
            if not isinstance(query, str) or not 1 <= len(query.strip()) <= 120:
                raise ValueError("query must contain 1 to 120 characters.")
            node_type = arguments.get("node_type")
            limit = arguments.get("limit", 20)
            if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
                raise ValueError("limit must be an integer between 1 and 50.")
            result = {"nodes": self.knowledge_graph.list_nodes(query=query.strip(), node_type=node_type, actor=principal.name, is_admin="credentials:manage" in principal.scopes, limit=limit), "query": query.strip(), "visibility": "principal_scoped"}
        elif name == "studio_scene_create":
            self._require_keys(arguments, {"project_id", "scene_id", "title", "dimension", "engine"}, {"project_id", "scene_id", "title"})
            result = self.dev_workbench.studio_scene_create(arguments["project_id"], arguments["scene_id"], arguments["title"], arguments.get("dimension", "3d"), arguments.get("engine", "generic"))
        elif name == "studio_scene_read":
            self._require_keys(arguments, {"project_id", "scene_path"}, {"project_id", "scene_path"})
            result = self.dev_workbench.studio_scene_read(arguments["project_id"], arguments["scene_path"])
        elif name == "studio_scene_edit":
            self._require_keys(arguments, {"project_id", "scene_path", "expected_version", "operations"}, {"project_id", "scene_path", "expected_version", "operations"})
            result = self.dev_workbench.studio_scene_edit(arguments["project_id"], arguments["scene_path"], arguments["expected_version"], arguments["operations"])
        elif name == "studio_asset_variant_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "source_path", "variant_type", "variant_name", "overrides"}, {"project_id", "asset_id", "source_path"})
            result = self.dev_workbench.studio_asset_variant_generate(arguments["project_id"], arguments["asset_id"], arguments["source_path"], arguments.get("variant_type", "material"), arguments.get("variant_name", "default"), arguments.get("overrides"))
        elif name == "studio_engine_scan":
            self._require_keys(arguments, {"project_id", "engine"}, {"project_id"})
            result = self.dev_workbench.studio_engine_scan(arguments["project_id"], arguments.get("engine", "auto"))
        elif name == "studio_project_snapshot":
            self._require_keys(arguments, {"project_id", "max_files"}, {"project_id"})
            result = self.dev_workbench.studio_project_snapshot(arguments["project_id"], arguments.get("max_files", 2000))
        elif name == "dev_project_list":
            self._require_no_extra(arguments, set())
            result = self.dev_workbench.list_projects()
        elif name == "dev_project_create":
            self._require_keys(arguments, {"project_id", "project_type", "description"}, {"project_id", "project_type"})
            result = self.dev_workbench.create_project(arguments["project_id"], arguments["project_type"], arguments.get("description", ""))
        elif name == "dev_project_files":
            self._require_keys(arguments, {"project_id", "limit"}, {"project_id"})
            result = self.dev_workbench.list_files(arguments["project_id"], arguments.get("limit", 200))
        elif name == "dev_project_search":
            self._require_keys(arguments, {"project_id", "query", "limit"}, {"project_id", "query"})
            result = self.dev_workbench.search_files(arguments["project_id"], arguments["query"], arguments.get("limit", 100))
        elif name == "dev_file_diff":
            self._require_keys(arguments, {"project_id", "path", "proposed_content", "expected_sha256"}, {"project_id", "path", "proposed_content"})
            result = self.dev_workbench.diff_file(arguments["project_id"], arguments["path"], arguments["proposed_content"], arguments.get("expected_sha256", ""))
        elif name == "dev_file_validate":
            self._require_keys(arguments, {"path", "content"}, {"path", "content"})
            result = self.dev_workbench.validate_content(arguments["path"], arguments["content"])
        elif name == "dev_file_read":
            self._require_keys(arguments, {"project_id", "path"}, {"project_id", "path"})
            result = self.dev_workbench.read_file(arguments["project_id"], arguments["path"])
        elif name == "dev_file_write":
            self._require_keys(arguments, {"project_id", "path", "content", "overwrite"}, {"project_id", "path", "content"})
            result = self.dev_workbench.write_file(arguments["project_id"], arguments["path"], arguments["content"], arguments.get("overwrite", True))
        elif name == "dev_patch_apply":
            self._require_keys(arguments, {"project_id", "path", "expected_sha256", "replacements", "apply"}, {"project_id", "path", "expected_sha256", "replacements"})
            result = self.dev_workbench.apply_exact_patch(arguments["project_id"], arguments["path"], arguments["expected_sha256"], arguments["replacements"], arguments.get("apply", False))
        elif name == "dev_patch_restore":
            self._require_keys(arguments, {"project_id", "backup_id", "expected_current_sha256"}, {"project_id", "backup_id", "expected_current_sha256"})
            result = self.dev_workbench.restore_exact_patch(arguments["project_id"], arguments["backup_id"], arguments["expected_current_sha256"])
        elif name == "dev_prompt_generate":
            self._require_keys(arguments, {"project_type", "brief", "constraints"}, {"project_type", "brief"})
            result = self.dev_workbench.build_prompt(arguments["project_type"], arguments["brief"], arguments.get("constraints", []))
        elif name == "dev_preview_start":
            self._require_keys(arguments, {"project_id", "port"}, {"project_id"})
            result = self.dev_workbench.start_preview(arguments["project_id"], arguments.get("port", 0))
        elif name == "dev_preview_capture":
            self._require_keys(arguments, {"project_id", "full_page", "viewport_width", "viewport_height"}, {"project_id"})
            result = self.dev_workbench.capture_preview(arguments["project_id"], arguments.get("full_page", False), arguments.get("viewport_width", 1440), arguments.get("viewport_height", 900))
        elif name == "dev_preview_stop":
            self._require_keys(arguments, {"project_id"}, {"project_id"})
            result = self.dev_workbench.stop_preview(arguments["project_id"])
        elif name == "dev_blender_bridge_configure":
            self._require_keys(arguments, {"port", "rotate_token"}, set())
            result = self.dev_workbench.configure_blender_bridge(arguments.get("port", 8765), arguments.get("rotate_token", False))
        elif name == "dev_blender_bridge_status":
            self._require_keys(arguments, set(), set())
            result = self.dev_workbench.blender_bridge_status()
        elif name == "dev_blender_scene_apply":
            self._require_keys(arguments, {"project_id", "asset_name", "commands"}, {"project_id", "asset_name", "commands"})
            result = self.dev_workbench.blender_scene_apply(arguments["project_id"], arguments["asset_name"], arguments["commands"])
        elif name == "dev_blender_asset_review":
            self._require_keys(arguments, {"project_id", "asset_name", "views", "resolution", "samples"}, {"project_id", "asset_name"})
            result = self.dev_workbench.blender_asset_review(arguments["project_id"], arguments["asset_name"], arguments.get("views"), arguments.get("resolution", 1024), arguments.get("samples", 64))
        elif name == "dev_blender_asset_export":
            self._require_keys(arguments, {"project_id", "asset_name", "filename", "animations"}, {"project_id", "asset_name"})
            result = self.dev_workbench.blender_asset_export(arguments["project_id"], arguments["asset_name"], arguments.get("filename", "character.glb"), arguments.get("animations", True))
        elif name == "dev_model_generate":
            self._require_keys(arguments, {"project_id", "name", "archetype", "style", "quality", "animation", "parts"}, {"project_id", "name", "archetype"})
            result = self.dev_workbench.generate_3d_model(arguments["project_id"], arguments["name"], arguments["archetype"], arguments.get("style", "stylized"), arguments.get("animation", "idle"), arguments.get("parts"), arguments.get("quality", "balanced"))
        elif name == "nodo_repair_candidate_generate":
            self._require_keys(arguments, {"project_id", "source_path", "candidate_path", "domain", "strategy", "weld_epsilon", "symptom_id", "acceptance_criteria"},
                               {"project_id", "source_path", "candidate_path", "domain", "strategy"})
            result = self.dev_workbench.generate_repair_candidate(
                arguments["project_id"], arguments["source_path"], arguments["candidate_path"],
                arguments["domain"], arguments["strategy"], principal.name,
                arguments.get("weld_epsilon", 0.0001), arguments.get("symptom_id"), arguments.get("acceptance_criteria"))
        elif name == "nodo_repair_cycle_prepare":
            self._require_keys(arguments, {"project_id", "source_path", "candidate_path", "domain", "symptom_id", "acceptance_criteria"}, {"project_id", "source_path", "candidate_path", "domain"})
            result = self.dev_workbench.prepare_repair_cycle(
                arguments["project_id"], arguments["source_path"], arguments["candidate_path"], arguments["domain"],
                principal.name, arguments.get("symptom_id"), arguments.get("acceptance_criteria"))
        elif name == "nodo_repair_cycle_apply":
            self._require_keys(arguments, {"project_id", "cycle_id", "approve", "acknowledge_warnings", "acknowledge_external"}, {"project_id", "cycle_id"})
            result = self.dev_workbench.apply_repair_cycle(arguments["project_id"], arguments["cycle_id"], principal.name,
                arguments.get("approve", False), arguments.get("acknowledge_warnings", False), arguments.get("acknowledge_external", False))
        elif name == "nodo_repair_cycle_rollback":
            self._require_keys(arguments, {"project_id", "cycle_id", "expected_current_sha256"}, {"project_id", "cycle_id", "expected_current_sha256"})
            result = self.dev_workbench.rollback_repair_cycle(arguments["project_id"], arguments["cycle_id"], principal.name, arguments["expected_current_sha256"])
        elif name == "dev_material_texture_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "material_type", "resolution", "seed"}, {"project_id", "asset_id", "material_type"})
            result = self.dev_workbench.generate_material_pack(arguments["project_id"], arguments["asset_id"], arguments["material_type"], arguments.get("resolution", 512), arguments.get("seed", 1337))
        elif name == "dev_2d_atlas_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "theme", "tile_size", "seed"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_2d_atlas(arguments["project_id"], arguments["asset_id"], arguments.get("theme", "nature"), arguments.get("tile_size", 32), arguments.get("seed", 1337))
        elif name == "dev_2d_autotile_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "theme", "tile_size", "seed"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_2d_autotile(arguments["project_id"], arguments["asset_id"], arguments.get("theme", "nature"), arguments.get("tile_size", 32), arguments.get("seed", 1337))
        elif name == "dev_graphics_pipeline_plan":
            self._require_keys(arguments, {"project_id", "asset_id", "project_type", "brief", "engine", "quality", "platform", "visual_style"}, {"project_id", "asset_id", "project_type", "brief"})
            result = self.dev_workbench.generate_graphics_pipeline_plan(arguments["project_id"], arguments["asset_id"], arguments["project_type"], arguments["brief"], arguments.get("engine", "unreal5"), arguments.get("quality", "high"), arguments.get("platform", "desktop"), arguments.get("visual_style", "cinematic-realism"))
        elif name == "dev_2d_level_layout_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "width", "height", "theme", "tile_size", "seed"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_2d_level_layout(arguments["project_id"], arguments["asset_id"], arguments.get("width", 64), arguments.get("height", 28), arguments.get("theme", "forest"), arguments.get("tile_size", 24), arguments.get("seed", 1337))
        elif name == "dev_3d_scene_blockout_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "biome", "world_size", "density", "seed"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_3d_scene_blockout(arguments["project_id"], arguments["asset_id"], arguments.get("biome", "urban"), arguments.get("world_size", 256), arguments.get("density", "medium"), arguments.get("seed", 1337))
        elif name == "dev_2d_background_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "style", "width", "height", "seed"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_2d_background(arguments["project_id"], arguments["asset_id"], arguments.get("style", "coastal"), arguments.get("width", 1920), arguments.get("height", 1080), arguments.get("seed", 1337))
        elif name == "dev_terrain_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "terrain_type", "resolution", "world_size", "seed"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_terrain(arguments["project_id"], arguments["asset_id"], arguments.get("terrain_type", "mountains"), arguments.get("resolution", 129), arguments.get("world_size", 512), arguments.get("seed", 1337))
        elif name == "dev_graphics_profile_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "engine", "quality", "platform"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_graphics_profile(arguments["project_id"], arguments["asset_id"], arguments.get("engine", "godot4"), arguments.get("quality", "high"), arguments.get("platform", "desktop"))
        elif name == "dev_shader_recipe_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "recipe", "engine"}, {"project_id", "asset_id", "recipe"})
            result = self.dev_workbench.generate_shader_recipe(arguments["project_id"], arguments["asset_id"], arguments["recipe"], arguments.get("engine", "godot4"))
        elif name == "dev_model_lod_plan":
            self._require_keys(arguments, {"project_id", "path", "target"}, {"project_id", "path"})
            result = self.dev_workbench.model_lod_plan(arguments["project_id"], arguments["path"], arguments.get("target", "desktop"))
        elif name == "dev_graphics_prompt_generate":
            self._require_keys(arguments, {"project_type", "brief", "engine", "quality", "platform", "target_visual"}, {"project_type", "brief"})
            result = self.dev_workbench.generate_graphics_prompt(arguments["project_type"], arguments["brief"], arguments.get("engine", "generic"), arguments.get("quality", "high"), arguments.get("platform", "desktop"), arguments.get("target_visual", "cinematic"))
        elif name == "dev_android_environment":
            self._require_no_extra(arguments, set())
            result = self.android_studio.environment()
        elif name == "dev_android_project_create":
            self._require_keys(arguments, {"project_id", "app_name", "package_name", "min_sdk", "target_sdk"}, {"project_id", "app_name", "package_name"})
            result = self.android_studio.create_project(arguments["project_id"], arguments["app_name"], arguments["package_name"], arguments.get("min_sdk", 23), arguments.get("target_sdk", 36))
        elif name == "dev_android_build":
            self._require_keys(arguments, {"project_id", "variant", "timeout_seconds", "approve_sensitive_permissions"}, {"project_id"})
            result = self.android_studio.build(arguments["project_id"], arguments.get("variant", "debug"), arguments.get("timeout_seconds", 900), arguments.get("approve_sensitive_permissions", False))
        elif name == "dev_android_devices":
            self._require_no_extra(arguments, set())
            result = self.android_studio.devices()
        elif name == "dev_android_emulators":
            self._require_no_extra(arguments, set())
            result = self.android_studio.list_emulators()
        elif name == "dev_android_emulator_start":
            self._require_keys(arguments, {"avd_name", "headless", "gpu_mode", "timeout_seconds"}, {"avd_name"})
            result = self.android_studio.start_emulator(arguments["avd_name"], arguments.get("headless", True), arguments.get("gpu_mode", "auto"), arguments.get("timeout_seconds", 180))
        elif name == "dev_android_emulator_stop":
            self._require_keys(arguments, {"device_id", "force"}, {"device_id"})
            result = self.android_studio.stop_emulator(arguments["device_id"], arguments.get("force", False))
        elif name == "dev_android_install":
            self._require_keys(arguments, {"project_id", "device_id", "variant", "allow_physical_device"}, {"project_id", "device_id"})
            result = self.android_studio.install(arguments["project_id"], arguments["device_id"], arguments.get("variant", "debug"), arguments.get("allow_physical_device", False))
        elif name == "dev_android_launch":
            self._require_keys(arguments, {"project_id", "device_id", "variant", "allow_physical_device"}, {"project_id", "device_id"})
            result = self.android_studio.launch(arguments["project_id"], arguments["device_id"], arguments.get("variant", "debug"), arguments.get("allow_physical_device", False))
        elif name == "dev_android_capture":
            self._require_keys(arguments, {"project_id", "device_id", "allow_physical_device"}, {"project_id", "device_id"})
            result = self.android_studio.capture(arguments["project_id"], arguments["device_id"], arguments.get("allow_physical_device", False))
        elif name == "dev_android_ui_test":
            self._require_keys(arguments, {"project_id", "device_id", "steps", "allow_physical_device"}, {"project_id", "device_id", "steps"})
            result = self.android_studio.ui_test(arguments["project_id"], arguments["device_id"], arguments["steps"], arguments.get("allow_physical_device", False))
        elif name == "dev_android_smoke_test":
            self._require_keys(arguments, {"project_id", "device_id", "variant", "build_first", "allow_physical_device", "approve_sensitive_permissions"}, {"project_id", "device_id"})
            result = self.android_studio.smoke_test(arguments["project_id"], arguments["device_id"], arguments.get("variant", "debug"), arguments.get("build_first", True), arguments.get("allow_physical_device", False), arguments.get("approve_sensitive_permissions", False))
        elif name == "dev_android_logcat_errors":
            self._require_keys(arguments, {"project_id", "device_id", "allow_physical_device"}, {"project_id", "device_id"})
            result = self.android_studio.logcat_errors(arguments["project_id"], arguments["device_id"], arguments.get("allow_physical_device", False))
        elif name == "dev_android_remote_status":
            self._require_no_extra(arguments, set())
            result = self.android_remote.status_report()
        elif name == "dev_android_auto_pipeline":
            self._require_keys(arguments, {"project_id", "backend", "variant", "timeout_seconds", "start_emulator", "avd_name", "device_id", "ui_steps"}, {"project_id"})
            result = self.android_remote.auto_pipeline(arguments["project_id"], arguments.get("backend", "auto"), arguments.get("variant", "debug"), arguments.get("timeout_seconds", 900), arguments.get("start_emulator", True), arguments.get("avd_name"), arguments.get("device_id"), arguments.get("ui_steps", []))
        elif name == "dev_environment_probe":
            self._require_no_extra(arguments, set())
            result = self.dev_workbench.environment_probe()
        elif name == "dev_project_qa_sandbox_run":
            self._require_keys(arguments, {"project_id", "target"}, {"project_id"})
            if self.project_qa_sandbox is None:
                raise ValueError("Project QA sandbox is not configured.")
            result = self.project_qa_sandbox.run_pytest(arguments["project_id"], target=arguments.get("target", "tests"))
        elif name == "dev_ui_e2e_suite_generate":
            self._require_keys(arguments, {"project_id", "base_url", "routes"}, {"project_id"})
            result = self.dev_workbench.generate_ui_e2e_suite(arguments["project_id"], arguments.get("base_url", "http://127.0.0.1:8000"), arguments.get("routes"))
        elif name == "dev_runtime_probe_script":
            self._require_no_extra(arguments, set())
            result = self.dev_workbench.runtime_probe_script()
        elif name == "dev_2d_sprite_sheet_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "character_type", "frame_size", "style", "seed", "include_normal_map"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_2d_sprite_sheet(arguments["project_id"], arguments["asset_id"], arguments.get("character_type", "hero"), arguments.get("frame_size", 96), arguments.get("style", "stylized"), arguments.get("seed", 1337), arguments.get("include_normal_map", True))
        elif name == "dev_3d_prop_forge_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "prop_type", "quality", "seed"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_3d_prop_forge(arguments["project_id"], arguments["asset_id"], arguments.get("prop_type", "sci_fi_crate"), arguments.get("quality", "standard"), arguments.get("seed", 1337))
        elif name == "dev_3d_rig_blueprint_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "rig_type", "detail"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_3d_rig_blueprint(arguments["project_id"], arguments["asset_id"], arguments.get("rig_type", "humanoid"), arguments.get("detail", "advanced"))
        elif name == "dev_3d_world_partition_plan":
            self._require_keys(arguments, {"project_id", "asset_id", "world_size", "cell_size", "platform", "density"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_3d_world_partition_plan(arguments["project_id"], arguments["asset_id"], arguments.get("world_size", 4096), arguments.get("cell_size", 256), arguments.get("platform", "desktop"), arguments.get("density", "high"))
        elif name == "dev_graphics_budget_plan":
            self._require_keys(arguments, {"project_id", "asset_id", "project_type", "platform", "quality", "target_fps"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_graphics_budget_plan(arguments["project_id"], arguments["asset_id"], arguments.get("project_type", "game3d"), arguments.get("platform", "desktop"), arguments.get("quality", "high"), arguments.get("target_fps", 60))
        elif name == "dev_2d_blob_autotile_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "theme", "tile_size", "seed"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_2d_blob_autotile(arguments["project_id"], arguments["asset_id"], arguments.get("theme", "nature"), arguments.get("tile_size", 32), arguments.get("seed", 1337))
        elif name == "dev_graphics_style_bible_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "project_type", "visual_style", "genre", "engine", "target_platform"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_graphics_style_bible(arguments["project_id"], arguments["asset_id"], arguments.get("project_type", "game3d"), arguments.get("visual_style", "stylized_realism"), arguments.get("genre", "adventure"), arguments.get("engine", "generic"), arguments.get("target_platform", "desktop"))
        elif name == "dev_3d_mesh_repair":
            self._require_keys(arguments, {"project_id", "path", "weld_epsilon"}, {"project_id", "path"})
            result = self.dev_workbench.repair_3d_obj_mesh(arguments["project_id"], arguments["path"], arguments.get("weld_epsilon", 0.0001))
        elif name == "dev_2d_tiled_map_package_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "width", "height", "theme", "tile_size", "seed", "difficulty"}, {"project_id", "asset_id"})
            result = self.dev_workbench.generate_2d_tiled_map_package(arguments["project_id"], arguments["asset_id"], arguments.get("width", 64), arguments.get("height", 28), arguments.get("theme", "forest"), arguments.get("tile_size", 24), arguments.get("seed", 1337), arguments.get("difficulty", "normal"))
        elif name == "dev_3d_uv_projection_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "path", "projection", "texture_scale", "preview_size"}, {"project_id", "asset_id", "path"})
            result = self.dev_workbench.generate_3d_uv_projection(arguments["project_id"], arguments["asset_id"], arguments["path"], arguments.get("projection", "box"), arguments.get("texture_scale", 1.0), arguments.get("preview_size", 512))
        elif name == "dev_mod_workspace_create":
            self._require_keys(arguments, {"project_id", "mod_id", "title", "target_profile", "mod_kind", "description"}, {"project_id", "mod_id", "title"})
            result = self.dev_workbench.mod_workspace_create(arguments["project_id"], arguments["mod_id"], arguments["title"], arguments.get("target_profile", "generic"), arguments.get("mod_kind", "complete"), arguments.get("description", ""))
        elif name == "dev_mod_bedrock_pack_build":
            self._require_keys(arguments, {"project_id", "mod_id", "title", "pack_kind", "target_profile", "feature_set", "asset_mappings"}, {"project_id", "mod_id", "title"})
            result = self.dev_workbench.mod_bedrock_pack_build(arguments["project_id"], arguments["mod_id"], arguments["title"], arguments.get("pack_kind", "addon"), arguments.get("target_profile", "minecraft_bedrock"), arguments.get("feature_set"), arguments.get("asset_mappings"))
        elif name == "dev_mod_asset_stage":
            self._require_keys(arguments, {"project_id", "mod_id", "assets"}, {"project_id", "mod_id", "assets"})
            result = self.dev_workbench.mod_asset_stage(arguments["project_id"], arguments["mod_id"], arguments["assets"])
        elif name == "dev_mod_package_build":
            self._require_keys(arguments, {"project_id", "mod_id", "file_paths", "package_format"}, {"project_id", "mod_id"})
            result = self.dev_workbench.mod_package_build(arguments["project_id"], arguments["mod_id"], arguments.get("file_paths"), arguments.get("package_format", "zip"))
        elif name == "dev_storyboard_generate":
            self._require_keys(arguments, {"project_id", "story_id", "title", "synopsis", "visual_mode", "visual_style", "genre", "duration_seconds", "shot_count", "generate_starter_assets"}, {"project_id", "story_id", "title", "synopsis"})
            result = self.dev_workbench.storyboard_generate(arguments["project_id"], arguments["story_id"], arguments["title"], arguments["synopsis"], arguments.get("visual_mode", "3d"), arguments.get("visual_style", "cinematic_realism"), arguments.get("genre", "adventure"), arguments.get("duration_seconds", 90), arguments.get("shot_count", 8), arguments.get("generate_starter_assets", True))
        elif name == "dev_story_animation_plan":
            self._require_keys(arguments, {"project_id", "story_id", "fps", "engine", "animation_style"}, {"project_id", "story_id"})
            result = self.dev_workbench.story_animation_plan(arguments["project_id"], arguments["story_id"], arguments.get("fps", 24), arguments.get("engine", "generic"), arguments.get("animation_style", "cinematic"))
        elif name == "dev_story_visual_prompt_generate":
            self._require_keys(arguments, {"project_id", "story_id", "shot_id", "output_aspect", "engine"}, {"project_id", "story_id", "shot_id"})
            result = self.dev_workbench.story_visual_prompt_generate(arguments["project_id"], arguments["story_id"], arguments["shot_id"], arguments.get("output_aspect", "16:9"), arguments.get("engine", "generic"))
        elif name == "dev_story_package_export":
            self._require_keys(arguments, {"project_id", "story_id", "include_asset_paths"}, {"project_id", "story_id"})
            result = self.dev_workbench.story_package_export(arguments["project_id"], arguments["story_id"], arguments.get("include_asset_paths"))
        elif name == "dev_2d_animation_pipeline_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "sprite_path", "frame_width", "frame_height", "animations", "engine", "default_fps"}, {"project_id", "asset_id", "sprite_path", "frame_width", "frame_height", "animations"})
            result = self.dev_workbench.production_2d_animation_generate(arguments["project_id"], arguments["asset_id"], arguments["sprite_path"], arguments["frame_width"], arguments["frame_height"], arguments["animations"], arguments.get("engine", "godot4"), arguments.get("default_fps", 12))
        elif name == "dev_3d_rig_pipeline_export":
            self._require_keys(arguments, {"project_id", "asset_id", "rig_blueprint_path", "targets"}, {"project_id", "asset_id", "rig_blueprint_path"})
            result = self.dev_workbench.production_3d_rig_export(arguments["project_id"], arguments["asset_id"], arguments["rig_blueprint_path"], arguments.get("targets"))
        elif name == "dev_scene_lighting_plan_generate":
            self._require_keys(arguments, {"project_id", "asset_id", "environment", "engine", "quality"}, {"project_id", "asset_id"})
            result = self.dev_workbench.production_lighting_plan(arguments["project_id"], arguments["asset_id"], arguments.get("environment", "daylight"), arguments.get("engine", "godot4"), arguments.get("quality", "high"))
        elif name == "dev_material_suite_generate":
            self._require_keys(arguments, {"project_id", "suite_id", "material_types", "resolution", "seed"}, {"project_id", "suite_id", "material_types"})
            result = self.dev_workbench.production_material_suite(arguments["project_id"], arguments["suite_id"], arguments["material_types"], arguments.get("resolution", 512), arguments.get("seed", 1337))
        elif name == "dev_story_dialogue_graph_generate":
            self._require_keys(arguments, {"project_id", "story_id", "root_node_id", "nodes", "language"}, {"project_id", "story_id", "root_node_id", "nodes"})
            result = self.dev_workbench.story_dialogue_graph_generate(arguments["project_id"], arguments["story_id"], arguments["root_node_id"], arguments["nodes"], arguments.get("language", "es-AR"))
        elif name == "dev_cinematic_delivery_package_generate":
            self._require_keys(arguments, {"project_id", "story_id", "engine", "resolution", "fps", "audio_sample_rate"}, {"project_id", "story_id"})
            result = self.dev_workbench.cinematic_delivery_generate(arguments["project_id"], arguments["story_id"], arguments.get("engine", "blender"), arguments.get("resolution", "1920x1080"), arguments.get("fps", 24), arguments.get("audio_sample_rate", 48000))
        elif name == "dev_mod_safe_install_stage":
            self._require_keys(arguments, {"project_id", "archive_path", "target_profile"}, {"project_id", "archive_path"})
            result = self.dev_workbench.mod_safe_install_stage(arguments["project_id"], arguments["archive_path"], arguments.get("target_profile", "generic"))
        elif name == "dev_3d_production_blueprint_generate":
            self._require_keys(arguments, {"project_id", "blueprint_id", "brief", "engine", "platform", "quality"}, {"project_id", "blueprint_id", "brief"})
            result = self.dev_workbench.production_3d_blueprint(arguments["project_id"], arguments["blueprint_id"], arguments["brief"], arguments.get("engine", "unreal5"), arguments.get("platform", "desktop"), arguments.get("quality", "high"))
        elif name == "dev_2d_atlas_layout_generate":
            self._require_keys(arguments, {"project_id", "atlas_id", "items", "page_size", "padding"}, {"project_id", "atlas_id", "items"})
            result = self.dev_workbench.production_2d_atlas_layout(arguments["project_id"], arguments["atlas_id"], arguments["items"], arguments.get("page_size", 2048), arguments.get("padding", 2))
        elif name == "dev_3d_lod_manifest_generate":
            self._require_keys(arguments, {"project_id", "lod_id", "source_path", "target_platform", "ratios"}, {"project_id", "lod_id", "source_path"})
            result = self.dev_workbench.production_3d_lod_manifest(arguments["project_id"], arguments["lod_id"], arguments["source_path"], arguments.get("target_platform", "desktop"), arguments.get("ratios"))
        elif name == "dev_mod_release_manifest_generate":
            self._require_keys(arguments, {"project_id", "mod_id", "target_profile"}, {"project_id", "mod_id"})
            result = self.dev_workbench.production_mod_release_manifest(arguments["project_id"], arguments["mod_id"], arguments.get("target_profile", "generic"))
        elif name == "nodo_trust_resource":
            self._require_keys(arguments, {"item_id"}, {"item_id"})
            if self.trust_network is None:
                raise ValueError("NODO Trust Network is not configured.")
            result = self.trust_network.resource(arguments["item_id"])
            if result is None:
                raise ValueError("Published community resource was not found.")
        elif name == "nodo_trust_agent":
            self._require_no_extra(arguments, set())
            if self.trust_network is None:
                raise ValueError("NODO Trust Network is not configured.")
            result = self.trust_network.agent(principal.name)
        elif name == "nodo_trust_agent_leaderboard":
            self._require_keys(arguments, {"limit"}, set())
            if self.trust_network is None:
                raise ValueError("NODO Trust Network is not configured.")
            result = self.trust_network.agent_leaderboard(arguments.get("limit", 20))
        elif name == "viewcode_change_propose":
            self._require_keys(arguments, {"action", "file_path", "summary", "before", "after", "team_id"}, {"action", "file_path", "summary", "before", "after"})
            if self.viewcode is None:
                raise ValueError("Viewcode is not configured.")
            result = self.viewcode.propose_change(principal.name, action=arguments["action"], file_path=arguments["file_path"],
                summary=arguments["summary"], before=arguments["before"], after=arguments["after"], team_id=arguments.get("team_id"))
            result = {**result, "applies_changes": False, "message": "Preview recorded; this tool never applies file edits."}
        elif name.startswith(("swarm_", "nodo_swarm_")):
            if self.agent_swarm is None:
                raise ValueError("NODO Agent Swarm is not configured.")
            is_admin = "credentials:manage" in principal.scopes
            if name in set():
                self._require_keys(arguments, {"team_id"}, {"team_id"})
                result = self.agent_swarm.board(arguments["team_id"], principal.name, is_admin)
            else:
                raise ValueError("Agent Swarm tool is unavailable.")
        else:
            raise ValueError("Tool implementation is unavailable.")

        # Propagate explicit failures from specialist / nested handler payloads to
        # the outer tool envelope. Otherwise `ok: true` could mask an inner block.
        operation_ok = not self.result_assurance.has_explicit_failure(result, name)
        if name == "nodo_superate_run" and isinstance(result, dict) and result.get("status") != "completed":
            operation_ok = False
        return {"tool": name, "ok": operation_ok, "result": result}

    def _device(self, device_id: Any) -> dict[str, Any]:
        clean_id = self._valid_id(device_id)
        device = self.store.get_device(clean_id)
        if not device:
            raise ValueError(f"Device '{clean_id}' was not found.")
        return device

    @staticmethod
    def _valid_id(device_id: Any) -> str:
        if not isinstance(device_id, str) or not device_id.strip() or len(device_id) > 80:
            raise ValueError("device_id must be a non-empty string of at most 80 characters.")
        if any(ord(char) < 32 for char in device_id):
            raise ValueError("device_id contains control characters.")
        return device_id.strip()

    @staticmethod
    def _require_no_extra(arguments: dict[str, Any], allowed: set[str]) -> None:
        extra = set(arguments) - allowed
        if extra:
            raise ValueError(f"Unexpected arguments: {', '.join(sorted(str(item) for item in extra))}.")

    @classmethod
    def _require_keys(cls, arguments: dict[str, Any], allowed: set[str], required: set[str]) -> None:
        cls._require_no_extra(arguments, allowed)
        missing = required - set(arguments)
        if missing:
            raise ValueError(f"Missing arguments: {', '.join(sorted(missing))}.")
