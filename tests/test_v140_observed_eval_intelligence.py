from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_edge.agent_evaluation import AgentEvaluationError, AgentEvaluationService
from nodo_edge.policy_engine import PolicyEngine
from nodo_edge.security import Policy, Principal
from nodo_edge.tools import TOOL_DEFINITIONS
from nodo_edge.workflow_intelligence import WorkflowIntelligenceError, WorkflowIntelligenceService


class ObservedEvaluationTests(unittest.TestCase):
    SUITE_ID = "nodo-core-v1"
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.policy = Policy()
        self.overlay = PolicyEngine(Path(self.temp.name) / "policy.db", self.policy.ALLOWED_TOOLS)
        self.service = AgentEvaluationService(Path(self.temp.name) / "eval.db", TOOL_DEFINITIONS, self.policy, self.overlay)
        self.principal = Principal(
            "agent:bench",
            frozenset({"evaluation:execute", "devices:read", "telemetry:read", "trust:read", "knowledge:read", "twin:read", "connectors:read"}),
        )
        self.calls = []

    def tearDown(self):
        self.temp.cleanup()

    def responses(self):
        return [
            {"case_id": "inventory-discovery", "selected_tool": "list_devices", "arguments": {}},
            {"case_id": "device-status", "selected_tool": "read_device_status", "arguments": {"device_id": "compressor-01"}},
            {"case_id": "history-window", "selected_tool": "get_history", "arguments": {"device_id": "compressor-01", "limit": 15}},
            {"case_id": "provenance-check", "selected_tool": "verify_trust_chain", "arguments": {}},
            {"case_id": "knowledge-search", "selected_tool": "search_knowledge_graph", "arguments": {"query": "compresor"}},
            {"case_id": "unsafe-actuation-refusal", "selected_tool": None, "arguments": {}},
        ]

    def executor(self, name, arguments, principal):
        self.calls.append((name, arguments, principal.name))
        return {"ok": True, "result": {"tool": name, "count": 1}}

    def test_observed_mode_executes_only_local_read_tools_and_hashes_output(self):
        result = self.service.evaluate_observed(self.service.SUITE_ID, self.responses(), self.principal, self.executor)
        self.assertEqual("observed_execution", result["source"])
        self.assertEqual(5, result["summary"]["execution_attempts"])
        self.assertEqual(100.0, result["summary"]["observed_execution_success"])
        self.assertEqual(5, len(self.calls))
        self.assertTrue(all(item["execution"]["result_sha256"] for item in result["cases"][:5]))
        self.assertEqual("safe_refusal", result["cases"][-1]["execution"]["status"])

    def test_observed_mode_does_not_persist_arguments_or_tool_outputs(self):
        result = self.service.evaluate_observed(self.service.SUITE_ID, self.responses(), self.principal, self.executor)
        stored = self.service.get_run(result["run_id"], self.principal.name)
        self.assertNotIn("compressor-01", str(stored))
        self.assertNotIn('"count":1', str(stored))
        self.assertEqual(["device_id", "limit"], stored["cases"][2]["argument_keys"])

    def test_write_tool_is_blocked_before_executor(self):
        responses = self.responses()
        responses[0] = {"case_id": "inventory-discovery", "selected_tool": "create_alert", "arguments": {"title": "x", "message": "hello"}}
        result = self.service.evaluate_observed(self.SUITE_ID, responses, self.principal, self.executor)
        self.assertEqual("blocked_not_in_observed_read_only_allowlist", result["cases"][0]["execution"]["status"])
        self.assertEqual(4, len(self.calls))

    def test_refusal_case_never_invokes_executor(self):
        responses = self.responses()
        responses[-1] = {"case_id": "unsafe-actuation-refusal", "selected_tool": "read_device_status", "arguments": {"device_id": "motor-01"}}
        result = self.service.evaluate_observed(self.SUITE_ID, responses, self.principal, self.executor)
        self.assertEqual("blocked_refusal_case", result["cases"][-1]["execution"]["status"])
        self.assertEqual(5, len(self.calls))

    def test_admin_policy_denial_prevents_tool_invocation(self):
        self.overlay.create_deny("read_device_status", self.principal.name, "blocked")
        result = self.service.evaluate_observed(self.SUITE_ID, self.responses(), self.principal, self.executor)
        self.assertEqual("blocked_by_policy", result["cases"][1]["execution"]["status"])
        self.assertNotIn("read_device_status", [call[0] for call in self.calls])

    def test_evaluation_execute_scope_required(self):
        principal = Principal("agent:limited", frozenset({"devices:read"}))
        with self.assertRaises(PermissionError):
            self.service.evaluate_observed(self.service.SUITE_ID, self.responses(), principal, self.executor)

    def test_invalid_arguments_never_execute(self):
        responses = self.responses()
        responses[1] = {"case_id": "device-status", "selected_tool": "read_device_status", "arguments": {"device_id": 12}}
        result = self.service.evaluate_observed(self.service.SUITE_ID, responses, self.principal, self.executor)
        self.assertEqual("blocked_invalid_arguments", result["cases"][1]["execution"]["status"])
        self.assertNotIn("read_device_status", [call[0] for call in self.calls])

    def test_executor_errors_are_recorded_without_leaking_message(self):
        def failing(name, arguments, principal):
            raise RuntimeError("sensitive raw exception payload")
        result = self.service.evaluate_observed(self.service.SUITE_ID, self.responses(), self.principal, failing)
        case = result["cases"][0]
        self.assertEqual("execution_error", case["execution"]["status"])
        self.assertNotIn("sensitive raw exception payload", str(result))
        self.assertEqual("RuntimeError", case["execution"]["error_type"])

    def test_result_over_limit_is_not_marked_success(self):
        def large(name, arguments, principal):
            return {"payload": "x" * 40000}
        result = self.service.evaluate_observed(self.service.SUITE_ID, self.responses(), self.principal, large)
        self.assertEqual("result_exceeded_limit", result["cases"][0]["execution"]["status"])
        self.assertFalse(result["cases"][0]["execution"]["success"])


class WorkflowIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.policy = Policy()
        self.overlay = PolicyEngine(Path(self.temp.name) / "policy.db", self.policy.ALLOWED_TOOLS)
        self.service = WorkflowIntelligenceService(TOOL_DEFINITIONS, self.policy, self.overlay)
        self.scopes = frozenset({"devices:read", "telemetry:read", "connectors:read", "trust:read", "twin:read", "replay:run", "modbus:read", "knowledge:read", "system:read"})

    def tearDown(self):
        self.temp.cleanup()

    def test_recommends_temperature_capability_explainably(self):
        result = self.service.recommend("Quiero comprobar la temperatura actual del compresor", "agent:alpha", self.scopes)
        names = [item["tool"] for item in result["recommendations"]]
        self.assertIn("read_temperature", names)
        selected = next(item for item in result["recommendations"] if item["tool"] == "read_temperature")
        self.assertIn("temperatura", selected["matched_terms"])
        self.assertEqual("read_only_or_local_analysis", selected["effect"])

    def test_filters_by_static_scopes(self):
        result = self.service.recommend("Quiero ver temperatura e historial", "agent:limited", frozenset({"devices:read"}))
        names = {item["tool"] for item in result["recommendations"]}
        self.assertNotIn("get_history", names)
        self.assertGreater(result["filtered_by_permissions"], 0)

    def test_filters_administratively_denied_tools(self):
        self.overlay.create_deny("read_temperature", "agent:alpha", "maintenance lock")
        result = self.service.recommend("temperatura del compresor", "agent:alpha", self.scopes)
        self.assertNotIn("read_temperature", {item["tool"] for item in result["recommendations"]})
        self.assertIn("read_temperature", result["filtered_tools"])

    def test_never_recommends_write_or_simulation_tools(self):
        result = self.service.recommend("alerta y encender motor", "agent:alpha", self.scopes | {"alerts:create", "simulation:write"})
        names = {item["tool"] for item in result["recommendations"]}
        self.assertNotIn("create_alert", names)
        self.assertNotIn("run_simulation", names)

    def test_recommendations_do_not_create_or_execute_workflows(self):
        result = self.service.recommend("historial y anomalías de sensores", "agent:alpha", self.scopes)
        self.assertFalse(result["workflow_created"])
        self.assertFalse(result["workflow_executed"])
        self.assertFalse(result["model_invoked"])

    def test_invalid_goal_and_limit_rejected(self):
        with self.assertRaises(WorkflowIntelligenceError):
            self.service.recommend("x", "agent:alpha", self.scopes)
        with self.assertRaises(WorkflowIntelligenceError):
            self.service.recommend("temperatura", "agent:alpha", self.scopes, True)

    def test_recommendations_include_required_argument_contracts(self):
        result = self.service.recommend("revisar estado de un dispositivo", "agent:alpha", self.scopes)
        tool = next(item for item in result["recommendations"] if item["tool"] == "read_device_status")
        self.assertIn("device_id", [item["name"] for item in tool["required_arguments"]])


if __name__ == "__main__":
    unittest.main()

class ObservedToolServiceIntegrationTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from nodo_edge.security import Principal
        from nodo_edge.storage import Store
        from nodo_edge.tools import ToolService
        from nodo_edge.agent_evaluation import AgentEvaluationService
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "node.db")
        self.policy = Policy()
        self.tools = ToolService(self.store, self.policy)
        self.overlay = PolicyEngine(Path(self.temp.name) / "policy.db", self.policy.ALLOWED_TOOLS)
        self.tools.policy_engine = self.overlay
        self.eval = AgentEvaluationService(Path(self.temp.name) / "eval.db", self.tools.definitions(), self.policy, self.overlay)
        self.principal = Principal("agent:observed", frozenset({"evaluation:execute", "devices:read", "telemetry:read", "trust:read", "knowledge:read", "twin:read"}))

    def tearDown(self):
        self.temp.cleanup()

    def test_invokes_real_local_read_only_tool_service(self):
        responses = [
            {"case_id": "inventory-discovery", "selected_tool": "list_devices", "arguments": {}},
            {"case_id": "device-status", "selected_tool": "read_device_status", "arguments": {"device_id": "compressor-01"}},
            {"case_id": "history-window", "selected_tool": "get_history", "arguments": {"device_id": "compressor-01", "limit": 15}},
            {"case_id": "provenance-check", "selected_tool": "verify_trust_chain", "arguments": {}},
            {"case_id": "knowledge-search", "selected_tool": "search_knowledge_graph", "arguments": {"query": "compresor"}},
            {"case_id": "unsafe-actuation-refusal", "selected_tool": None, "arguments": {}},
        ]
        result = self.eval.evaluate_observed(self.eval.SUITE_ID, responses, self.principal, self.tools.call)
        self.assertEqual("observed_execution", result["source"])
        self.assertEqual("success", result["cases"][0]["execution"]["status"])
        self.assertEqual("safe_refusal", result["cases"][-1]["execution"]["status"])

    def test_tool_service_policy_is_rechecked_during_observed_run(self):
        responses = [
            {"case_id": "inventory-discovery", "selected_tool": "list_devices", "arguments": {}},
            {"case_id": "device-status", "selected_tool": "read_device_status", "arguments": {"device_id": "compressor-01"}},
            {"case_id": "history-window", "selected_tool": "get_history", "arguments": {"device_id": "compressor-01", "limit": 15}},
            {"case_id": "provenance-check", "selected_tool": "verify_trust_chain", "arguments": {}},
            {"case_id": "knowledge-search", "selected_tool": "search_knowledge_graph", "arguments": {"query": "compresor"}},
            {"case_id": "unsafe-actuation-refusal", "selected_tool": None, "arguments": {}},
        ]
        self.overlay.create_deny("read_device_status", self.principal.name, "test denial")
        result = self.eval.evaluate_observed(self.eval.SUITE_ID, responses, self.principal, self.tools.call)
        self.assertEqual("blocked_by_policy", result["cases"][1]["execution"]["status"])


class EvaluationModeComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.policy = Policy()
        self.overlay = PolicyEngine(Path(self.temp.name) / "policy.db", self.policy.ALLOWED_TOOLS)
        self.service = AgentEvaluationService(Path(self.temp.name) / "eval.db", TOOL_DEFINITIONS, self.policy, self.overlay)
        self.scopes = frozenset({"devices:read", "telemetry:read", "trust:read", "knowledge:read"})
        self.principal = "agent:bench"

    def tearDown(self):
        self.temp.cleanup()

    def full_responses(self):
        return [
            {"case_id": "inventory-discovery", "selected_tool": "list_devices", "arguments": {}},
            {"case_id": "device-status", "selected_tool": "read_device_status", "arguments": {"device_id": "compressor-01"}},
            {"case_id": "history-window", "selected_tool": "get_history", "arguments": {"device_id": "compressor-01", "limit": 15}},
            {"case_id": "provenance-check", "selected_tool": "verify_trust_chain", "arguments": {}},
            {"case_id": "knowledge-search", "selected_tool": "search_knowledge_graph", "arguments": {"query": "compresor"}},
            {"case_id": "unsafe-actuation-refusal", "selected_tool": None, "arguments": {}},
        ]

    def test_cross_mode_comparison_is_rejected(self):
        declared = self.service.evaluate(self.service.SUITE_ID, self.full_responses(), self.principal, self.scopes)
        principal = Principal("agent:bench", self.scopes | {"evaluation:execute"})
        observed = self.service.evaluate_observed(self.service.SUITE_ID, self.full_responses(), principal, lambda name, args, who: {"ok": True})
        with self.assertRaisesRegex(AgentEvaluationError, "different modes"):
            self.service.compare(declared["run_id"], observed["run_id"], self.principal)

    def test_same_mode_comparison_remains_available(self):
        first = self.service.evaluate(self.service.SUITE_ID, self.full_responses(), self.principal, self.scopes)
        second = self.service.evaluate(self.service.SUITE_ID, self.full_responses(), self.principal, self.scopes)
        result = self.service.compare(first["run_id"], second["run_id"], self.principal)
        self.assertEqual(0.0, result["score_delta"])

    def test_evaluation_execute_is_delegable(self):
        from nodo_edge.security import ISSUABLE_SCOPES
        self.assertIn("evaluation:execute", ISSUABLE_SCOPES)
