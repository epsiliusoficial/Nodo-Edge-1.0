from __future__ import annotations

import tempfile
from pathlib import Path

from nodo_edge.security import Policy
from nodo_edge.policy_engine import PolicyEngine
from nodo_edge.workflow_intelligence import WorkflowIntelligenceService


def test_workflow_intelligence_discovers_new_read_only_catalog_tools():
    with tempfile.TemporaryDirectory() as folder:
        policy = Policy()
        policy.TOOL_SCOPES = {
            "nodo_integration_contract_test_plan": {"integration:read"},
            "nodo_integration_compatibility_diff": {"integration:read"},
            "nodo_ai_app_publish": {"ai-apps:manage"},
        }
        policy.ALLOWED_TOOLS = frozenset(policy.TOOL_SCOPES)
        overlay = PolicyEngine(Path(folder) / "policy.db", policy.ALLOWED_TOOLS)
        defs = [
            {"name": "nodo_integration_contract_test_plan", "description": "Build local OpenAPI contract tests for connector operations", "inputSchema": {"type": "object", "properties": {"connector_id": {"type": "string"}}, "required": ["connector_id"]}},
            {"name": "nodo_integration_compatibility_diff", "description": "Compare OpenAPI schema versions and find breaking changes", "inputSchema": {"type": "object", "properties": {"connector_id": {"type": "string"}}, "required": ["connector_id"]}},
            {"name": "nodo_ai_app_publish", "description": "Publish an AI application blueprint", "inputSchema": {"type": "object"}},
        ]
        service = WorkflowIntelligenceService(defs, policy, overlay)
        result = service.recommend("create OpenAPI connector contract tests and compare schema compatibility", "agent:one", frozenset({"integration:read", "ai-apps:manage"}))
        names = {item["tool"] for item in result["recommendations"]}
        assert "nodo_integration_contract_test_plan" in names
        assert "nodo_integration_compatibility_diff" in names
        assert "nodo_ai_app_publish" not in names
        assert result["workflow_created"] is False
        assert result["workflow_executed"] is False
        assert result["model_invoked"] is False


def test_workflow_intelligence_discovers_only_tools_authorized_for_principal():
    with tempfile.TemporaryDirectory() as folder:
        policy = Policy()
        policy.TOOL_SCOPES = {"nodo_integration_contract_test_plan": {"integration:read"}}
        policy.ALLOWED_TOOLS = frozenset(policy.TOOL_SCOPES)
        overlay = PolicyEngine(Path(folder) / "policy.db", policy.ALLOWED_TOOLS)
        defs = [{"name": "nodo_integration_contract_test_plan", "description": "OpenAPI connector contract tests", "inputSchema": {"type": "object"}}]
        service = WorkflowIntelligenceService(defs, policy, overlay)
        result = service.recommend("OpenAPI connector contract tests", "agent:limited", frozenset())
        assert result["recommendations"] == []
        assert result["filtered_by_permissions"] == 1
