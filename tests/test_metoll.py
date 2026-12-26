from __future__ import annotations

import copy

import pytest

from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
from nodo_edge.metoll import MetollError
from release_files import app_script


def _service(tmp_path):
    policy = Policy()
    service = ToolService(Store(tmp_path / "nodo.db"), policy)
    return service, policy


def _principal(*extra: str) -> Principal:
    scopes = frozenset({"superate:design", "superate:read", "superate:publish", "devices:read", "telemetry:read", *extra})
    return Principal("metoll-agent", scopes, "owner:metoll")


def test_metoll_session_persists_owner_scoped_arena_evidence_reference(tmp_path):
    service, _ = _service(tmp_path)
    principal = _principal()
    evidence_id = "ab_" + "a" * 24
    started = service.metoll.start(
        "owner:metoll", "native", "read_temperature",
        "Use Arena findings to improve the tool safely.", principal.scopes,
        evidence_batch_id=evidence_id,
    )
    assert started["evidence_batch_id"] == evidence_id
    inspected = service.metoll.inspect_session("owner:metoll", started["session_id"])
    assert inspected["evidence_batch_id"] == evidence_id
    assert service.metoll.verify_audit("owner:metoll")["healthy"] is True


