from __future__ import annotations

import copy
import re

import pytest

from nodo_edge.capability_benchmarks import ToolCapabilityBenchmarkSuite
from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tool_evolution import ToolEvolutionError, ToolEvolutionLab
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
from release_files import app_script


def test_assessment_prioritizes_per_tool_contract_and_quality_signals_without_patching():
    policy = Policy()
    lab = ToolEvolutionLab(":memory:", policy.TOOL_SCOPES)
    sample = [
        {"name": "nodo_safe_sample", "description": "A valid read-only tool description with a clear contract.",
         "inputSchema": {"type": "object", "properties": {"item": {"type": "string"}}, "required": ["item"], "additionalProperties": False}},
        {"name": "nodo_write_sample", "description": "Short.",
         "inputSchema": {"type": "object", "properties": {"payload": {"type": "string"}}, "required": ["payload"], "additionalProperties": True}},
    ]
    lab.scope_map["nodo_safe_sample"] = frozenset({"system:read"})
    lab.scope_map["nodo_write_sample"] = frozenset({"dev:write"})
    report = lab.assess(sample, quality_report={"alerts": [{"tool": "nodo_write_sample", "severity": "high", "feedback_count": 4, "average_score": 1.5}]})
    assert report["summary"]["visible_tools"] == 2
    assert report["summary"]["high_risk_tools"] == 1
    by_name = {item["tool"]: item for item in report["priorities"]}
    codes = {item["code"] for item in by_name["nodo_write_sample"]["recommendations"]}
    assert {"observed_user_quality_signal", "privileged_operation_review", "loose_root_contract", "description_too_short"} <= codes
    assert report["automation"]["production_code_modified"] is False
    assert report["automation"]["permissions_changed"] is False


def test_history_comparison_is_owner_scoped_and_requires_same_tool_case_sets(tmp_path):
    policy = Policy()
    lab = ToolEvolutionLab(tmp_path / "evolution.db", policy.TOOL_SCOPES)
    base_defs = [next(item for item in TOOL_DEFINITIONS if item["name"] in {"list_devices", "read_temperature"}) for _ in range(0)]
    base_defs = [copy.deepcopy(item) for item in TOOL_DEFINITIONS if item["name"] in {"list_devices", "read_temperature"}]
    first = lab.benchmark(base_defs, "owner:a")
    candidate_defs = copy.deepcopy(base_defs)
    candidate_defs[0]["description"] += " Additional reviewed documentation."
    second = lab.benchmark(candidate_defs, "owner:a")

    comparison = lab.compare("owner:a", first["run_id"], second["run_id"])
    assert comparison["comparable"] is True
    assert comparison["summary"]["comparable_tools"] == 2
    assert any(item["contract_changed"] for item in comparison["tools"])
    assert all(item["pass_rate_delta_pp"] == 0 for item in comparison["tools"])
    assert lab.history("owner:a")["runs"]
    assert lab.history("owner:b")["runs"] == []
    with pytest.raises(PermissionError):
        lab.compare("owner:b", first["run_id"], second["run_id"])


def test_benchmark_rejects_unknown_or_duplicate_requested_tools(tmp_path):
    lab = ToolEvolutionLab(tmp_path / "evolution.db", Policy.TOOL_SCOPES)
    visible = [next(item for item in TOOL_DEFINITIONS if item["name"] == "list_devices")]
    with pytest.raises(PermissionError):
        lab.benchmark(visible, "owner", ["read_temperature"])
    with pytest.raises(ToolEvolutionError):
        lab.benchmark(visible, "owner", ["list_devices", "list_devices"])


def test_tool_service_registers_and_enforces_evolution_tools(tmp_path):
    policy = Policy()
    service = ToolService(Store(tmp_path / "nodo.db"), policy)
    denied = Principal("viewer", frozenset({"devices:read"}), "owner:viewer")
    with pytest.raises(PermissionError):
        service.call("nodo_tool_evolution_assess", {}, denied, apply_ahorro=False)
    evaluator = Principal("qa", frozenset({"evaluation:execute"}), "owner:qa")
    assessment = service.call("nodo_tool_evolution_assess", {}, evaluator, apply_ahorro=False)["result"]
    assert assessment["summary"]["visible_tools"] == len(TOOL_DEFINITIONS)
    benchmark = service.call("nodo_tool_evolution_benchmark_run", {"tool_names": ["list_devices", "read_temperature"]}, evaluator, apply_ahorro=False)["result"]
    assert benchmark["summary"]["tools_tested"] == 2
    history = service.call("nodo_tool_evolution_history", {"limit": 5}, evaluator, apply_ahorro=False)["result"]
    assert len(history["runs"]) == 1


def test_registry_and_capability_suite_include_tool_evolution():
    policy = Policy()
    registry = audit_tool_registry(TOOL_DEFINITIONS, policy.TOOL_SCOPES)
    assert registry["healthy"] is True
    assert registry["tool_count"] == len(TOOL_DEFINITIONS)
    assert "nodo_tool_evolution_benchmark_run" in {item["name"] for item in TOOL_DEFINITIONS}
    report = ToolCapabilityBenchmarkSuite().run(["tool_evolution"])
    assert report["status"] == "passed", report
    assert report["summary"]["failed_checks"] == 0
    assert report["domains"][0]["passed_checks"] == 8


def test_tool_evolution_rest_endpoints_are_available_and_scope_protected(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from nodo_edge import api

    service = ToolService(Store(tmp_path / "api-nodo.db"), Policy())
    monkeypatch.setattr(api, "tool_service", service)
    client = TestClient(api.app)
    dependency = api.require_principal
    api.app.dependency_overrides[dependency] = lambda: Principal("qa-api", frozenset({"evaluation:execute"}), "owner:api")
    try:
        assessed = client.post("/api/tools/evolution-assess")
        assert assessed.status_code == 200, assessed.text
        assert assessed.json()["summary"]["visible_tools"] == len(TOOL_DEFINITIONS)

        first = client.post("/api/tools/evolution-benchmark", json={"tool_names": ["list_devices"]})
        assert first.status_code == 200, first.text
        second = client.post("/api/tools/evolution-benchmark", json={"tool_names": ["list_devices"]})
        assert second.status_code == 200, second.text

        history = client.get("/api/tools/evolution-history?limit=5")
        assert history.status_code == 200, history.text
        runs = history.json()["runs"]
        assert len(runs) == 2

        comparison = client.post("/api/tools/evolution-compare", json={
            "reference_run_id": runs[1]["run_id"],
            "candidate_run_id": runs[0]["run_id"],
        })
        assert comparison.status_code == 200, comparison.text
        assert comparison.json()["comparable"] is True

        api.app.dependency_overrides[dependency] = lambda: Principal("viewer", frozenset({"devices:read"}), "owner:viewer")
        denied = client.post("/api/tools/evolution-assess")
        assert denied.status_code == 403
    finally:
        api.app.dependency_overrides.pop(dependency, None)


def test_workflow_intelligence_recommends_only_authorized_tool_evolution_diagnostics():
    from nodo_edge.workflow_intelligence import WorkflowIntelligenceService

    policy = Policy()
    service = WorkflowIntelligenceService(TOOL_DEFINITIONS, policy)
    scopes = frozenset({"evaluation:execute"})
    result = service.recommend(
        "analizar calidad de herramientas y ejecutar canaries de herramientas, luego comparar evolución de herramientas",
        "agent:qa", scopes,
    )
    names = {item["tool"] for item in result["recommendations"]}
    assert {
        "nodo_tool_evolution_assess", "nodo_tool_evolution_benchmark_run",
        "nodo_tool_evolution_compare",
    } <= names

    restricted = service.recommend(
        "analizar calidad de herramientas y ejecutar canaries de herramientas",
        "agent:limited", frozenset(),
    )
    assert not ({"nodo_tool_evolution_assess", "nodo_tool_evolution_benchmark_run"} & {item["tool"] for item in restricted["recommendations"]})


def test_tool_evolution_dashboard_has_unique_controls_and_mode_aware_metrics():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    html = (root / "src/nodo_edge/static/index.html").read_text(encoding="utf-8")
    script = app_script(root / "src/nodo_edge/static")
    for element_id in (
        "toolEvolutionAssessBtn", "toolEvolutionBenchmarkBtn", "toolEvolutionCompareBtn",
        "toolEvolutionPassedLabel", "toolEvolutionFailedLabel", "toolEvolutionScoreLabel",
    ):
        assert html.count(f'id="{element_id}"') == 1
    assert "/api/tools/evolution-assess" in script
    assert "/api/tools/evolution-benchmark" in script
    assert "/api/tools/evolution-history" in script
    assert "/api/tools/evolution-compare" in script
    assert "production_code_modified" not in script or "No modifica" in html


def test_pattern_fixture_generator_supports_compound_skill_identifiers():
    sample = ToolEvolutionLab._pattern_sample(r"^[a-z0-9-]{2,50}\.[a-z]+$", min_length=4, max_length=80)
    assert sample == "3d-modeling.create"
    assert re.fullmatch(r"^[a-z0-9-]{2,50}\.[a-z]+$", sample)
