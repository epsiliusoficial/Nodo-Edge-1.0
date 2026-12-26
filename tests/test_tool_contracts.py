from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from nodo_edge.dev_workbench import DevelopmentWorkbench
from nodo_edge.security import ADMIN_SCOPES, Policy, Principal
from nodo_edge.sqlite_utils import databases_kept_open
from nodo_edge.storage import Store
from nodo_edge.tool_contracts import ToolContractError, audit_tool_registry, validate_tool_arguments
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService


class ToolContractTests(unittest.TestCase):
    def test_registry_schema_and_policy_are_consistent(self):
        result = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
        self.assertTrue(result["healthy"], result["issues"])
        self.assertEqual(result["tool_count"], result["policy_count"])
        self.assertEqual(0, result["duplicate_count"])

    def test_every_tool_schema_rejects_unknown_fields_and_missing_required_arguments(self):
        checked_unknown = 0
        checked_required = 0
        for definition in TOOL_DEFINITIONS:
            name = definition["name"]
            with self.subTest(tool=name, case="unknown-field"):
                with self.assertRaises(ToolContractError):
                    validate_tool_arguments(name, {"__nodo_qa_unknown_field__": True}, definition)
                checked_unknown += 1
            if definition["inputSchema"].get("required"):
                with self.subTest(tool=name, case="missing-required"):
                    with self.assertRaises(ToolContractError):
                        validate_tool_arguments(name, {}, definition)
                    checked_required += 1
        self.assertEqual(len(TOOL_DEFINITIONS), checked_unknown)
        self.assertEqual(sum(bool(item["inputSchema"].get("required")) for item in TOOL_DEFINITIONS), checked_required)

    def test_every_registered_tool_is_permission_gated_before_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            tools = ToolService(Store(Path(directory) / "nodo.db"), Policy())
            unprivileged = Principal("qa-no-scopes", frozenset())
            denied = []
            with databases_kept_open(Path(directory)):  # as the server does; reopening costs 0.3 s on a hard disk
                for definition in TOOL_DEFINITIONS:
                    name = definition["name"]
                    with self.subTest(tool=name):
                        with self.assertRaises(PermissionError):
                            tools.call(name, {}, unprivileged, apply_ahorro=False)
                        denied.append(name)
            self.assertEqual(len(TOOL_DEFINITIONS), len(denied))
            self.assertEqual(len(denied), len(set(denied)))

    def test_patch_tools_dispatch_with_write_scope_and_preview_default(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "projects"
            workbench = DevelopmentWorkbench(root)
            try:
                workbench.create_project("patchdemo", "web")
                file_path = root / "patchdemo" / "app.js"
                file_path.write_text("const status = 'ready';\n", encoding="utf-8")
                import hashlib
                digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
                tools = ToolService(Store(Path(directory) / "nodo.db"), Policy())
                tools.dev_workbench = workbench
                writer = Principal("patch-agent", frozenset({"dev:write"}))
                result = tools.call("dev_patch_apply", {
                    "project_id": "patchdemo", "path": "app.js", "expected_sha256": digest,
                    "replacements": [{"old": "ready", "new": "done"}],
                }, writer)
                self.assertTrue(result["ok"])
                self.assertFalse(result["result"]["applied"])
                self.assertIn("ready", file_path.read_text(encoding="utf-8"))
                with self.assertRaises(PermissionError):
                    tools.call("dev_patch_apply", {
                        "project_id": "patchdemo", "path": "app.js", "expected_sha256": digest,
                        "replacements": [{"old": "ready", "new": "done"}], "apply": True,
                    }, Principal("reader", frozenset({"dev:read"})))
            finally:
                workbench.shutdown_previews()

    def test_ai_workflow_dispatch_tool_requires_ai_execute_scope(self):
        class FakeWorkflowDispatcher:
            def __init__(self):
                self.calls = []
            def dispatch(self, **kwargs):
                self.calls.append(kwargs)
                return {"schema": "nodo.ai-workflow.v1", "status": "completed"}

        with tempfile.TemporaryDirectory() as directory:
            tools = ToolService(Store(Path(directory) / "nodo.db"), Policy())
            fake = FakeWorkflowDispatcher()
            tools.workflow_dispatcher = fake
            arguments = {"tasks": [{"key": "task", "prompt": "do work", "provider": "openai", "model": "gpt-test"}], "max_parallel": 1, "max_cost_usd": 0.25}
            with self.assertRaises(PermissionError):
                tools.call("nodo_ai_workflow_dispatch", arguments, Principal("optimizer", frozenset({"ai:optimize"})))
            result = tools.call("nodo_ai_workflow_dispatch", arguments, Principal("executor", frozenset({"ai:execute"}), credential_id="cred-executor"))
            self.assertTrue(result["ok"])
            self.assertEqual("cred-executor", fake.calls[0]["owner"])
            self.assertEqual(0.25, fake.calls[0]["max_cost_usd"])

    def test_registry_health_tool_reports_metadata_only_and_bounded_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "nodo.db")
            tools = ToolService(store, Policy())
            principal = Principal("operator", frozenset({"system:read", "devices:read"}))
            devices = tools.call("list_devices", {}, principal)
            report = tools.call("nodo_tool_registry_health", {}, principal)["result"]
            self.assertEqual("nodo.tool-reliability.report.v1", report["schema"])
            self.assertTrue(report["registry"]["healthy"])
            self.assertEqual(1, report["sample_count"])
            self.assertFalse(report["privacy"]["stores_arguments"])
            self.assertFalse(report["privacy"]["stores_outputs"])
            self.assertNotIn("arguments", report["tools"][0])
            self.assertTrue(devices["ok"])

    def test_reliability_health_distinguishes_runtime_errors_from_permission_denials(self):
        with tempfile.TemporaryDirectory() as directory:
            tools = ToolService(Store(Path(directory) / "nodo.db"), Policy())
            reader = Principal("reader", frozenset({"devices:read", "telemetry:read"}))
            with self.assertRaises(ValueError):
                tools.call("read_temperature", {"device_id": "not-a-device"}, reader)
            report = tools.reliability_report()
            self.assertEqual("warning", report["status"])
            self.assertEqual(1, report["status_counts"]["error"])
            self.assertEqual(1.0, report["error_rate"])
            limited = Principal("limited", frozenset())
            with self.assertRaises(PermissionError):
                tools.call("list_devices", {}, limited)
            report = tools.reliability_report()
            self.assertEqual("warning", report["status"])
            self.assertEqual(1, report["status_counts"]["denied"])
            self.assertEqual(0.5, report["denial_rate"])

    def test_metrics_are_retained_even_if_event_telemetry_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "nodo.db")
            tools = ToolService(store, Policy())
            store.add_event = Mock(side_effect=OSError("simulated event store failure"))
            principal = Principal("operator", frozenset({"devices:read"}))
            response = tools.call("list_devices", {}, principal)
            self.assertTrue(response["ok"])
            self.assertEqual(1, len(tools._call_samples))
            self.assertEqual(1, tools.reliability_report()["instrumentation_errors"])


if __name__ == "__main__":
    unittest.main()


def test_contract_quality_summary_reports_documentation_schema_and_policy_coverage():
    from nodo_edge.tool_contracts import summarize_tool_contract_quality

    definitions = [
        {
            "name": "demo_valid",
            "description": "Inspect a project's metadata without changing files.",
            "inputSchema": {
                "type": "object", "properties": {
                    "project_id": {"type": "string", "description": "Project identifier."},
                }, "required": ["project_id"], "additionalProperties": False,
            },
        },
        {
            "name": "demo_incomplete",
            "description": "Short",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "additionalProperties": True},
        },
    ]
    report = summarize_tool_contract_quality(definitions, {"demo_valid": {"project:read"}})
    assert report["status"] == "needs_attention"
    assert report["summary"]["tool_count"] == 2
    assert report["summary"]["complete_contracts"] == 1
    assert report["summary"]["valid_schemas"] == 2
    assert report["summary"]["strict_root_schemas"] == 1
    assert report["summary"]["policy_mapped_tools"] == 1
    codes = {item["code"] for item in report["issues"]}
    assert "missing_or_short_description" in codes
    assert "root_schema_not_strict" in codes
    assert "undocumented_parameter" in codes
    assert "missing_policy" in codes
    assert report["runtime_verified"] is False
    assert "handler" in report["interpretation"]


def test_contract_quality_summary_validates_issue_limit():
    from nodo_edge.tool_contracts import summarize_tool_contract_quality
    import pytest

    with pytest.raises(ValueError):
        summarize_tool_contract_quality([], {}, issue_limit=0)


def test_registry_health_exposes_static_contract_quality_without_claiming_runtime_verification():
    with tempfile.TemporaryDirectory() as directory:
        tools = ToolService(Store(Path(directory) / "nodo.db"), Policy())
        report = tools.reliability_report(frozenset({"system:read", "devices:read"}), "observer")
        quality = report["contract_quality"]
        assert quality["schema"] == "nodo.tool-contract-quality.v1"
        assert quality["summary"]["tool_count"] == report["visible_tool_count"]
        assert quality["summary"]["policy_mapped_tools"] <= quality["summary"]["tool_count"]
        assert quality["runtime_verified"] is False
        assert "handler" in quality["interpretation"].lower()


def test_all_shipped_tool_contracts_are_complete_and_policy_mapped():
    from nodo_edge.tool_contracts import summarize_tool_contract_quality
    from nodo_edge.tool_metadata import enrich_tool_definitions

    scope_map = Policy().TOOL_SCOPES
    definitions = enrich_tool_definitions(TOOL_DEFINITIONS, scope_map)
    report = summarize_tool_contract_quality(definitions, scope_map)
    summary = report["summary"]
    assert report["status"] == "complete"
    assert summary["tool_count"] == len(TOOL_DEFINITIONS)
    assert summary["complete_contracts"] == summary["tool_count"]
    assert summary["valid_schemas"] == summary["tool_count"]
    assert summary["strict_root_schemas"] == summary["tool_count"]
    assert summary["policy_mapped_tools"] == summary["tool_count"]
    assert summary["parameter_documentation_rate"] == 1.0
