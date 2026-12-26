from __future__ import annotations

import tempfile
from pathlib import Path

from nodo_edge.agent_swarm import AgentSwarmService
from nodo_edge.project_memory import ProjectMemoryService
from nodo_edge.security import Policy
from nodo_edge.workflow_intelligence import WorkflowIntelligenceService


def test_pinned_project_memory_survives_owner_quota_cleanup_and_is_searchable():
    with tempfile.TemporaryDirectory() as folder:
        memory = ProjectMemoryService(Path(folder) / "memory.db", max_entries=100)
        memory.put(owner="owner:one", project_id="project-a", entry_key="decision", title="Architecture decision",
                   content="Use SQLite WAL for the local project cache and keep credentials outside the workspace.",
                   tags=["architecture"], pinned=True, ttl_days=365)
        for index in range(100):
            memory.put(owner="owner:one", project_id="project-a", entry_key=f"note-{index}",
                       title=f"Temporary note {index}", content=f"Temporary project observation number {index}.")
        result = memory.search(owner="owner:one", project_id="project-a", query="SQLite WAL architecture cache", limit=5)
        pinned = [entry for entry in result["results"] if entry["entry_key"] == "decision"]
        assert pinned and pinned[0]["pinned"] is True
        # Another principal must not see the pinned decision.
        isolated = memory.search(owner="owner:two", project_id="project-a", query="SQLite WAL architecture cache", limit=5)
        assert not isolated["results"]


def test_workflow_intelligence_does_not_penalize_tools_without_observed_samples():
    policy = Policy()
    name = "get_runtime_diagnostics"
    policy.TOOL_SCOPES = {name: {"system:read"}}
    policy.ALLOWED_TOOLS = frozenset({name})
    service = WorkflowIntelligenceService(
        [{"name": name, "description": "Runtime diagnostics", "inputSchema": {"type": "object"}}],
        policy,
        reliability_provider=lambda names: {"status": "insufficient_data", "tools": []},
        quality_provider=lambda names: {"status": "insufficient_data", "tools": []},
    )
    result = service.recommend("runtime diagnostics", "agent:one", frozenset({"system:read"}))
    candidate = result["recommendations"][0]
    assert candidate["reliability_penalty"] == 0
    assert candidate["quality_adjustment"] == 0
    assert candidate["operational_evidence"]["reliability"]["used_in_ranking"] is False


def test_workflow_intelligence_never_recommends_itself():
    policy = Policy()
    name = "nodo_tool_intelligence_recommend"
    policy.TOOL_SCOPES = {name: {"tools:discover"}}
    policy.ALLOWED_TOOLS = frozenset({name})
    service = WorkflowIntelligenceService(
        [{"name": name, "description": "Recommend tools and discover tool intelligence", "inputSchema": {"type": "object"}}],
        policy,
    )
    result = service.recommend("recommend tools with tool intelligence", "agent:one", frozenset({"tools:discover"}))
    assert result["recommendations"] == []
