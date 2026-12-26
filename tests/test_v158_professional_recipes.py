from pathlib import Path

import pytest

from nodo_edge.professional_ops import (
    PROFESSIONAL_RECIPE_TOOL_DEFINITIONS,
    PROFESSIONAL_RECIPES,
    ProfessionalOps,
)
from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tools import ToolService


def _engineering_arguments():
    return {
        "pump_hydraulic_power": {
            "flow_m3_per_hour": 12.0,
            "head_m": 30.0,
            "efficiency_pct": 75.0,
        },
        "pipe_pressure_loss": {
            "friction_factor": 0.02,
            "length_m": 100.0,
            "diameter_m": 0.1,
            "velocity_m_s": 2.0,
            "density_kg_m3": 1000.0,
            "minor_loss_k": 1.0,
        },
        "pipe_reynolds": {
            "density_kg_m3": 1000.0,
            "velocity_m_s": 2.0,
            "diameter_m": 0.1,
            "dynamic_viscosity_pa_s": 0.001,
        },
    }


def test_recipe_catalog_covers_all_professional_domains():
    assert len(PROFESSIONAL_RECIPES) == 16
    assert {item["domain"] for item in PROFESSIONAL_RECIPES} == {
        "accounting", "legal", "healthcare_admin", "architecture", "construction",
        "engineering", "hr", "logistics", "retail", "manufacturing", "real_estate",
        "hospitality", "education_ops", "agriculture", "it_service", "research_lab",
    }
    assert all(2 <= item["step_count"] <= 5 for item in PROFESSIONAL_RECIPES)
    assert all(step["input_schema"] for item in PROFESSIONAL_RECIPES for step in item["steps"])


def test_spanish_recipe_search_finds_engineering_recipe(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    result = ops.execute("pro_workflow_recipe_search", {"query": "calcular bomba caudal presion tuberia", "limit": 5}, "owner")
    assert result["ok"] is True
    assert result["execution_performed"] is False
    assert result["results"][0]["recipe_id"] == "engineering_pump_diagnostics"
    assert result["results"][0]["step_count"] == 3


def test_recipe_get_returns_exact_step_schemas(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    recipe = ops.execute("pro_workflow_recipe_get", {"recipe_id": "engineering_pump_diagnostics"}, "owner")
    assert recipe["ok"] is True and recipe["execution_performed"] is False
    assert [step["step_id"] for step in recipe["steps"]] == ["pump_hydraulic_power", "pipe_pressure_loss", "pipe_reynolds"]
    assert recipe["steps"][0]["input_schema"]["required"] == ["flow_m3_per_hour", "head_m", "efficiency_pct"]
    with pytest.raises(ValueError, match="Unknown professional workflow recipe"):
        ops.execute("pro_workflow_recipe_get", {"recipe_id": "not_a_recipe"}, "owner")


def test_recipe_build_creates_valid_fingerprinted_preview_plan_without_execution(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    recipe_args = _engineering_arguments()
    built = ops.execute("pro_workflow_recipe_build", {"recipe_id": "engineering_pump_diagnostics", "arguments_by_step": recipe_args}, "owner")
    assert built["ok"] is True
    assert built["ready_for_preview"] is True
    assert built["execution_performed"] is False
    assert built["external_requests_performed"] is False
    assert built["mutating_tools_allowed"] is False
    preview = ops.execute("pro_workflow_preview", {"steps": built["steps"]}, "owner")
    assert preview["plan_sha256"] == built["plan_sha256"]
    assert preview["step_count"] == 3
    with ops._db() as db:
        assert db.execute("SELECT COUNT(*) FROM professional_workflow_events").fetchone()[0] == 0


def test_recipe_build_rejects_missing_extra_and_invalid_step_arguments(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    args = _engineering_arguments()
    with pytest.raises(ValueError, match="exact step IDs"):
        ops.execute("pro_workflow_recipe_build", {"recipe_id": "engineering_pump_diagnostics", "arguments_by_step": {"pump_hydraulic_power": args["pump_hydraulic_power"]}}, "owner")
    args["unexpected"] = {}
    with pytest.raises(ValueError, match="exact step IDs"):
        ops.execute("pro_workflow_recipe_build", {"recipe_id": "engineering_pump_diagnostics", "arguments_by_step": args}, "owner")
    args = _engineering_arguments()
    args["pipe_pressure_loss"].pop("friction_factor")
    with pytest.raises(ValueError):
        ops.execute("pro_workflow_recipe_build", {"recipe_id": "engineering_pump_diagnostics", "arguments_by_step": args}, "owner")


def test_recipe_tools_are_registered_with_read_only_scope(tmp_path: Path):
    expected = {"pro_workflow_recipe_search", "pro_workflow_recipe_get", "pro_workflow_recipe_build"}
    assert {item["name"] for item in PROFESSIONAL_RECIPE_TOOL_DEFINITIONS} == expected
    policy = Policy()
    for name in expected:
        assert policy.authorize(name, frozenset({"professional:read"}))[0]
        assert not policy.authorize(name, frozenset())[0]

    service = ToolService(Store(tmp_path / "nodo.db"), policy)
    reader = Principal("reader", frozenset({"professional:read"}))
    response = service.call("pro_workflow_recipe_search", {"query": "facturas duplicadas y conciliacion bancaria"}, reader)
    assert response["ok"] is True
    build_response = service.call(
        "pro_workflow_recipe_build",
        {"recipe_id": "engineering_pump_diagnostics", "arguments_by_step": _engineering_arguments()},
        reader,
    )
    assert build_response["ok"] is True
    assert build_response["result"]["execution_performed"] is False
    denied = Principal("guest", frozenset())
    with pytest.raises(PermissionError):
        service.call("pro_workflow_recipe_get", {"recipe_id": "accounting_close_review"}, denied)
