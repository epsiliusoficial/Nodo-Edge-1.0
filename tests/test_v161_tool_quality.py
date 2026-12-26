from __future__ import annotations

import sqlite3
import tempfile
import time
from pathlib import Path

import pytest

from nodo_edge.tool_quality import ToolOutcomeQualityIntelligence, ToolQualityError


def test_quality_feedback_aggregates_per_tool_and_subsystem_without_content():
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "quality.db"
        service = ToolOutcomeQualityIntelligence(database, max_records=500, retention_days=30)
        service.record("dev_model_generate", 1, ["incomplete", "unusable"])
        service.record("dev_model_generate", 2, ["incomplete"])
        service.record("dev_model_generate", 2, ["unusable"])
        service.record("study_flashcards_generate", 5)

        report = service.report(["dev_model_generate", "study_flashcards_generate", "cyber_static_audit"])
        assert report["status"] == "needs_improvement"
        assert report["summary"]["feedback_count"] == 4
        assert report["summary"]["rated_tools"] == 2
        assert report["summary"]["visible_tools"] == 3
        alert = report["alerts"][0]
        assert alert["tool"] == "dev_model_generate"
        assert alert["average_score"] == 1.67
        assert alert["top_issues"][0]["code"] == "incomplete"
        assert report["privacy"]["outputs_stored"] is False
        assert report["privacy"]["principal_ids_stored"] is False

        with sqlite3.connect(database) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(tool_outcome_quality)")}
            assert columns == {"sequence", "tool_name", "score", "issue_codes", "occurred_at"}
            assert conn.execute("SELECT COUNT(*) FROM tool_outcome_quality").fetchone()[0] == 4


def test_quality_feedback_rejects_free_text_and_invalid_dimensions():
    with tempfile.TemporaryDirectory() as directory:
        service = ToolOutcomeQualityIntelligence(Path(directory) / "quality.db")
        with pytest.raises(ToolQualityError):
            service.record("dev_model_generate", True)
        with pytest.raises(ToolQualityError):
            service.record("dev_model_generate", 6)
        with pytest.raises(ToolQualityError):
            service.record("dev_model_generate", 1, ["password=secret"])
        with pytest.raises(ToolQualityError):
            service.record("dev_model_generate", 5, ["unusable"])
        with pytest.raises(ToolQualityError):
            service.record("dev_model_generate", 1, ["incomplete", "incomplete"])


def test_quality_report_is_scoped_to_visible_tool_catalog():
    with tempfile.TemporaryDirectory() as directory:
        service = ToolOutcomeQualityIntelligence(Path(directory) / "quality.db")
        service.record("cyber_static_audit", 1, ["incorrect"])
        service.record("dev_code_validate", 4)
        report = service.report(["dev_code_validate"])
        assert [row["tool"] for row in report["tools"]] == ["dev_code_validate"]
        assert report["summary"]["feedback_count"] == 1


def test_no_feedback_is_insufficient_data_not_healthy():
    with tempfile.TemporaryDirectory() as directory:
        service = ToolOutcomeQualityIntelligence(Path(directory) / "quality.db")
        report = service.report(["dev_model_generate"])
        assert report["status"] == "insufficient_data"
        assert report["summary"]["average_score"] is None
        assert report["summary"]["tools_needing_improvement"] == 0


def test_retention_is_applied_during_report_and_startup():
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "quality.db"
        service = ToolOutcomeQualityIntelligence(database, max_records=500, retention_days=7)
        service.record("dev_old_tool", 1, ["incomplete"], occurred_at=int(time.time()) - 8 * 86400)
        report = service.report(["dev_old_tool"])
        assert report["summary"]["feedback_count"] == 0
        with sqlite3.connect(database) as conn:
            assert conn.execute("SELECT COUNT(*) FROM tool_outcome_quality").fetchone()[0] == 0


def test_tool_service_accepts_feedback_only_for_tools_the_principal_can_discover():
    from nodo_edge.security import Policy
    from nodo_edge.storage import Store
    from nodo_edge.tools import ToolService

    with tempfile.TemporaryDirectory() as directory:
        service = ToolService(Store(Path(directory) / "nodo.db"), Policy())
        scopes = frozenset({"devices:read"})
        feedback = service.record_tool_quality_feedback(
            "list_devices", 4, [], scopes, "local-operator", "credential-test",
        )
        assert feedback["recorded"] is True
        quality = service.reliability_report(scopes, "local-operator")["quality_intelligence"]
        assert quality["summary"]["feedback_count"] == 1
        assert quality["tools"][0]["tool"] == "list_devices"
        with pytest.raises(PermissionError):
            service.record_tool_quality_feedback(
                "nodo_tool_registry_health", 1, ["incorrect"], scopes, "local-operator", "credential-test",
            )


def test_quality_feedback_is_available_to_mcp_agents_with_discovery_scope(tmp_path):
    from nodo_edge.security import Policy, Principal
    from nodo_edge.storage import Store
    from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
    from nodo_edge.tool_contracts import audit_tool_registry

    service = ToolService(Store(tmp_path / "mcp-quality.db"), Policy())
    registry = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES)
    assert registry["healthy"] is True, registry
    definition = next(item for item in TOOL_DEFINITIONS if item["name"] == "nodo_tool_quality_feedback")
    assert definition["inputSchema"]["additionalProperties"] is False
    principal = Principal("qa-agent", frozenset({"tools:discover", "dev:write"}), "cred:qa-agent")
    response = service.call("nodo_tool_quality_feedback", {
        "tool_name": "dev_model_generate", "score": 2,
        "issue_codes": ["perceptual_quality", "incomplete"],
    }, principal, apply_ahorro=False)
    assert response["ok"] is True
    payload = response["result"]
    assert payload["feedback"]["recorded"] is True
    assert payload["quality_intelligence"]["summary"]["feedback_count"] == 1
    assert payload["quality_intelligence"]["alerts"] == []  # Not enough samples to claim a repeatable issue.
    assert "prompts" not in payload.get("privacy", {})


def test_quality_feedback_mcp_tool_enforces_discovery_and_target_visibility(tmp_path):
    from nodo_edge.security import Policy, Principal
    from nodo_edge.storage import Store
    from nodo_edge.tools import ToolService

    service = ToolService(Store(tmp_path / "mcp-quality-policy.db"), Policy())
    no_discovery = Principal("viewer", frozenset({"devices:read"}), "cred:viewer")
    with pytest.raises(PermissionError):
        service.call("nodo_tool_quality_feedback", {"tool_name": "list_devices", "score": 4}, no_discovery, apply_ahorro=False)

    discovery_only = Principal("discover", frozenset({"tools:discover"}), "cred:discover")
    with pytest.raises(PermissionError):
        service.call("nodo_tool_quality_feedback", {"tool_name": "dev_model_generate", "score": 1}, discovery_only, apply_ahorro=False)


def test_quality_feedback_mcp_tool_rejects_invalid_or_free_text_issues(tmp_path):
    from nodo_edge.security import Policy, Principal
    from nodo_edge.storage import Store
    from nodo_edge.tools import ToolService

    service = ToolService(Store(tmp_path / "mcp-quality-validation.db"), Policy())
    principal = Principal("qa-agent", frozenset({"tools:discover", "dev:write"}), "cred:qa-agent")
    for issue_codes in (["my personal comment"], ["incorrect"] * 4, ["incorrect", "incorrect"]):
        with pytest.raises(ValueError):
            service.call("nodo_tool_quality_feedback", {
                "tool_name": "dev_model_generate", "score": 1, "issue_codes": issue_codes,
            }, principal, apply_ahorro=False)


