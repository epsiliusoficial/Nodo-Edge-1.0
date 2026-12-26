from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from nodo_edge.capability_benchmarks import CapabilityBenchmarkError, ToolCapabilityBenchmarkSuite
from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService


def test_all_capability_families_pass_reproducible_contracts():
    report = ToolCapabilityBenchmarkSuite().run()
    assert report["status"] == "passed"
    assert report["summary"]["domains_tested"] == 14
    assert report["summary"]["failed_checks"] == 0
    assert report["summary"]["passed_checks"] == report["summary"]["total_checks"]
    assert {item["domain"] for item in report["domains"]} == {
        "image", "web", "programming", "game", "2d", "3d", "cybersecurity",
        "education", "professional", "automation", "tool_assurance", "repair_cycle", "environment_readiness", "tool_evolution",
    }
    assert report["execution"] == {
        "isolated_temporary_workspace": True,
        "generated_code_executed": False,
        "network_requests": 0,
        "ai_provider_calls": 0,
        "user_projects_modified": False,
        "temporary_artifacts_removed": True,
    }


def test_domains_can_be_selected_and_invalid_domains_are_rejected():
    suite = ToolCapabilityBenchmarkSuite()
    report = suite.run(["programming", "game"])
    assert report["status"] == "passed"
    assert {item["domain"] for item in report["domains"]} == {"programming", "game"}
    with pytest.raises(CapabilityBenchmarkError):
        suite.run(["programming", "programming"])
    with pytest.raises(CapabilityBenchmarkError):
        suite.run(["external-target-scan"])
    with pytest.raises(CapabilityBenchmarkError):
        suite.run([])


def test_capability_benchmark_is_registered_and_least_privilege_protected():
    definition = next(item for item in TOOL_DEFINITIONS if item["name"] == "nodo_capability_benchmark_run")
    assert definition["inputSchema"]["additionalProperties"] is False
    assert Policy.TOOL_SCOPES["nodo_capability_benchmark_run"] == {"evaluation:execute"}
    assert Policy().authorize("nodo_capability_benchmark_run", frozenset({"evaluation:execute"}))[0]
    assert not Policy().authorize("nodo_capability_benchmark_run", frozenset({"devices:read"}))[0]


def test_tool_service_runs_benchmark_only_with_evaluation_execute_scope():
    with tempfile.TemporaryDirectory() as directory:
        service = ToolService(Store(Path(directory) / "nodo.db"), Policy())
        limited = Principal("viewer", frozenset({"devices:read"}))
        with pytest.raises(PermissionError):
            service.call("nodo_capability_benchmark_run", {"domains": ["programming"]}, limited, apply_ahorro=False)

        evaluator = Principal("qa-evaluator", frozenset({"evaluation:execute"}))
        result = service.call("nodo_capability_benchmark_run", {"domains": ["programming"]}, evaluator, apply_ahorro=False)
        assert result["ok"] is True
        assert result["result"]["status"] == "passed"
        assert result["result"]["summary"]["domains_tested"] == 1


def test_dashboard_exposes_a_single_accessible_benchmark_control():
    html = (Path(__file__).resolve().parents[1] / "src/nodo_edge/static/index.html").read_text(encoding="utf-8")
    assert html.count('id="toolCapabilityBenchmarkRunBtn"') == 1
    assert html.count('id="toolCapabilityBenchmarkResults"') == 1
    assert "evaluation:execute" in html


def test_capability_benchmark_rest_endpoint_returns_report_and_enforces_scope(monkeypatch):
    from fastapi.testclient import TestClient
    from nodo_edge import api

    with tempfile.TemporaryDirectory() as directory:
        service = ToolService(Store(Path(directory) / "api-nodo.db"), Policy())
        monkeypatch.setattr(api, "tool_service", service)
        client = TestClient(api.app)
        dependency = api.require_principal
        api.app.dependency_overrides[dependency] = lambda: Principal("qa-evaluator", frozenset({"evaluation:execute"}))
        try:
            response = client.post("/api/tools/capability-benchmark", json={"domains": ["programming"]})
            assert response.status_code == 200, response.text
            report = response.json()
            assert report["status"] == "passed"
            assert report["summary"]["domains_tested"] == 1

            api.app.dependency_overrides[dependency] = lambda: Principal("viewer", frozenset({"devices:read"}))
            denied = client.post("/api/tools/capability-benchmark", json={"domains": ["programming"]})
            assert denied.status_code == 403
        finally:
            api.app.dependency_overrides.pop(dependency, None)
