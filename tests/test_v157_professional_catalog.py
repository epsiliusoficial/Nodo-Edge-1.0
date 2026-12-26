from pathlib import Path

import pytest

from nodo_edge.professional_ops import ProfessionalOps, PROFESSIONAL_CATALOG_TOOL_DEFINITIONS
from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tools import ToolService


def test_catalog_search_returns_ranked_relevant_tools_without_execution(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    result = ops.execute("pro_workflow_catalog_search", {"query": "duplicate invoice accounting", "domain": "accounting", "limit": 5}, "owner")
    assert result["ok"] is True and result["execution_performed"] is False
    assert result["count"] >= 1
    assert result["results"][0]["tool_name"] == "pro_accounting_duplicate_invoice_screen"
    assert "invoices" in result["results"][0]["required_fields"]


def test_catalog_get_returns_exact_schema_and_rejects_unknown_tool(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    result = ops.execute("pro_workflow_catalog_get", {"tool_name": "pro_research_lab_uncertainty_budget"}, "owner")
    assert result["input_schema"]["required"] == ["components"]
    assert result["pipeline_safe"] is True
    with pytest.raises(ValueError, match="Unknown professional"):
        ops.execute("pro_workflow_catalog_get", {"tool_name": "pro_unknown_tool"}, "owner")


def test_catalog_tools_are_registered_and_least_privilege():
    assert {x["name"] for x in PROFESSIONAL_CATALOG_TOOL_DEFINITIONS} == {"pro_workflow_catalog_search", "pro_workflow_catalog_get"}
    policy = Policy()
    for name in ("pro_workflow_catalog_search", "pro_workflow_catalog_get"):
        assert policy.authorize(name, frozenset({"professional:read"}))[0]
        assert not policy.authorize(name, frozenset())[0]


def test_tool_service_exposes_catalog_tools_with_read_scope(tmp_path: Path):
    store = Store(tmp_path / "nodo.db")
    service = ToolService(store, Policy())
    reader = Principal("reader", frozenset({"professional:read"}))
    result = service.call("pro_workflow_catalog_search", {"query": "pump power engineering"}, reader)
    assert result["ok"] is True
    assert any(x["tool_name"] == "pro_engineering_pump_hydraulic_power" for x in result["result"]["results"])
    denied = Principal("guest", frozenset())
    with pytest.raises(PermissionError):
        service.call("pro_workflow_catalog_search", {"query": "invoice"}, denied)
