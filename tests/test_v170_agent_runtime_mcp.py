from __future__ import annotations

import base64
import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock

from nodo_edge.security import ADMIN_SCOPES, Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
from nodo_edge.workflow_intelligence import WorkflowIntelligenceService


class FakeAgentRuntime:
    def __init__(self):
        self.bind_calls = []
        self.revoke_calls = []
        self.run_calls = []

    def list_bindings(self, limit=100):
        return {"bindings": [], "execution_enabled": False, "mode": "oci_isolated_agent_adapter", "limit": limit}

    def bind(self, agent_package_key, connector_package_key, created_by):
        self.bind_calls.append((agent_package_key, connector_package_key, created_by))
        return {"agent_package_key": agent_package_key, "connector_package_key": connector_package_key, "status": "enabled", "execution_enabled": False}

    def revoke(self, agent_package_key):
        self.revoke_calls.append(agent_package_key)
        return True

    def run(self, agent_package_key, payload):
        self.run_calls.append((agent_package_key, payload))
        return {"agent_package_key": agent_package_key, "status": "completed", "result": {"ok": True}, "sandboxed": True}

    def list_runs(self, agent_package_key=None, limit=50):
        return [{"agent_package_key": agent_package_key, "limit": limit}]


class FakeAgentBenchmarks:
    def run(self, agent_package_key, cases):
        return {"agent_package_key": agent_package_key, "total_cases": len(cases), "score": 100.0}

    def list_runs(self, limit=50):
        return [{"limit": limit}]

    def compare(self, first_id, second_id):
        return {"first_id": first_id, "second_id": second_id, "score_delta": 0.0}


class AgentRuntimeMCPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.tools = ToolService(Store(Path(self.temp.name) / "nodo.db"), Policy())
        self.runtime = FakeAgentRuntime()
        self.benchmarks = FakeAgentBenchmarks()
        self.tools.agent_runtime = self.runtime
        self.tools.agent_benchmarks = self.benchmarks

    def tearDown(self):
        self.temp.cleanup()

    def test_registry_has_matching_policy_for_each_new_runtime_tool(self):
        result = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
        self.assertTrue(result["healthy"], result["issues"])
        self.assertEqual(len(TOOL_DEFINITIONS), result["tool_count"])
        self.assertEqual(len(Policy.TOOL_SCOPES), result["policy_count"])
        self.assertEqual(0, result["duplicate_count"])

    def test_status_is_metadata_only_and_requires_discovery(self):
        with self.assertRaises(PermissionError):
            self.tools.call("nodo_agent_runtime_status", {}, Principal("no-scope", frozenset()))
        response = self.tools.call("nodo_agent_runtime_status", {}, Principal("reader", frozenset({"tools:discover"})))
        self.assertFalse(response["result"]["execution_enabled"])
        self.assertEqual("oci_isolated_agent_adapter", response["result"]["mode"])

    def test_administrator_binding_mutations_are_not_delegated_over_mcp(self):
        names = {item["name"] for item in TOOL_DEFINITIONS}
        self.assertNotIn("nodo_agent_runtime_bind", names)
        self.assertNotIn("nodo_agent_runtime_revoke", names)
        # Binding/revocation remain available only through the existing administrator REST/dashboard API.
        self.assertTrue(hasattr(self.runtime, "bind"))
        self.assertTrue(hasattr(self.runtime, "revoke"))

    def test_execution_requires_both_scopes_and_uses_sandbox_runtime(self):
        args = {"agent_package_key": "agent_helper@1.0.0", "input": {"task": "inspect"}}
        with self.assertRaises(PermissionError):
            self.tools.call("nodo_agent_runtime_run", args, Principal("reader", frozenset({"evaluation:execute"})))
        with self.assertRaises(PermissionError):
            self.tools.call("nodo_agent_runtime_run", args, Principal("sandbox-only", frozenset({"sandbox:run"})))
        result = self.tools.call("nodo_agent_runtime_run", args, Principal("runner", frozenset({"sandbox:run", "evaluation:execute"})))
        self.assertTrue(result["result"]["sandboxed"])
        self.assertEqual((args["agent_package_key"], args["input"]), self.runtime.run_calls[0])

    def test_benchmark_and_history_tools_keep_bounded_interfaces(self):
        principal = Principal("evaluator", frozenset({"sandbox:run", "evaluation:execute", "evaluation:read"}))
        cases = [{"case_id": "one", "input": {}, "expected": {"ok": True}}]
        result = self.tools.call("nodo_agent_runtime_benchmark", {"agent_package_key": "agent_helper@1.0.0", "cases": cases}, principal)
        self.assertEqual(1, result["result"]["total_cases"])
        runs = self.tools.call("nodo_agent_runtime_runs", {"agent_package_key": "agent_helper@1.0.0", "limit": 5}, principal)
        self.assertEqual(5, runs["result"]["runs"][0]["limit"])
        reports = self.tools.call("nodo_agent_runtime_benchmarks", {"limit": 4}, principal)
        self.assertEqual(4, reports["result"]["runs"][0]["limit"])
        compare = self.tools.call("nodo_agent_runtime_benchmark_compare", {"first_id": "bench_" + "a" * 32, "second_id": "bench_" + "b" * 32}, principal)
        self.assertEqual(0.0, compare["result"]["score_delta"])


    def test_workflow_intelligence_discovers_only_read_only_agent_runtime_tools(self):
        service = WorkflowIntelligenceService(TOOL_DEFINITIONS, Policy())
        scopes = frozenset({"tools:discover", "evaluation:read", "sandbox:run", "evaluation:execute", "credentials:manage"})
        report = service.recommend("consultar el historial de ejecuciones de agentes y comparar benchmarks de adaptadores", "operator", scopes, limit=8)
        selected = {item["tool"] for item in report["recommendations"]}
        self.assertIn("nodo_agent_runtime_runs", selected)
        self.assertIn("nodo_agent_runtime_benchmark_compare", selected)
        self.assertNotIn("nodo_agent_runtime_run", selected)
        self.assertNotIn("nodo_agent_runtime_bind", selected)
        self.assertFalse(report["workflow_created"])
        self.assertFalse(report["model_invoked"])


    def test_runtime_tools_are_not_rewritten_by_ahorro_compaction(self):
        ahorro = Mock()
        ahorro.preflight.return_value = None
        ahorro.compact_result.return_value = {"compacted": True}
        ahorro.record_tool_call.return_value = None
        self.tools.ahorro = ahorro
        self.tools.call("nodo_agent_runtime_status", {}, Principal("reader", frozenset({"tools:discover"})))
        ahorro.preflight.assert_not_called()
        ahorro.compact_result.assert_not_called()


if __name__ == "__main__":
    unittest.main()
