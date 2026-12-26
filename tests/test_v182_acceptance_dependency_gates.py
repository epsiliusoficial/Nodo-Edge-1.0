from __future__ import annotations

import pytest

from nodo_edge.agent_swarm import AgentSwarmError, AgentSwarmService
from nodo_edge.intelligence_core import NODOIntelligenceCore
from nodo_edge.objective_orchestrator import ObjectiveOrchestratorError, ObjectiveOrchestratorService
from nodo_edge.security import Policy
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.storage import Store
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
from nodo_edge.security import Principal
import hashlib
import json
import sqlite3
from release_files import app_script


def _team(swarm: AgentSwarmService, owner: str = "agent:owner") -> str:
    created = swarm.create_team(
        owner, "Claude", "Acceptance gates", "Build a dependable product with reviewed work.",
        "general", "project-gates", 10,
    )
    return created["team"]["team_id"]


def _two_tasks(gate: str):
    return [
        {"key": "foundation", "title": "Prepare foundation", "role": "lead",
         "instructions": "Prepare the project foundation and report concrete evidence.",
         "dependency_gate": gate},
        {"key": "dependent", "title": "Build dependent feature", "role": "implementer",
         "instructions": "Build the dependent feature after the foundation is ready.",
         "depends_on": ["foundation"], "dependency_gate": gate},
    ]


def test_tool_registry_exposes_dependency_gate_and_least_privilege_scope():
    definitions = {item["name"]: item for item in TOOL_DEFINITIONS}
    schema = definitions["nodo_objective_plan"]["inputSchema"]
    assert schema["properties"]["dependency_gate"]["enum"] == ["acceptance", "completion"]
    assert schema["properties"]["dependency_gate"]["default"] == "completion"
    audit = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES)
    assert audit["healthy"] is True, audit["issues"]
    assert Policy.TOOL_SCOPES["nodo_objective_plan"] == {"swarm:work"}


