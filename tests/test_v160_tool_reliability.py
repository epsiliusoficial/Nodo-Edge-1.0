from __future__ import annotations

import sqlite3
import tempfile
import time
from pathlib import Path

import pytest

from nodo_edge.sqlite_utils import databases_kept_open
from nodo_edge.tool_reliability import ToolReliabilityError, ToolReliabilityIntelligence


def _record_many(service, tool, status, count, duration, occurred_at):
    for index in range(count):
        service.record(tool, status, duration + index, "RuntimeError" if status == "error" else None,
                       occurred_at=occurred_at + index)


def test_reliability_survives_service_restart_and_stores_metadata_only():
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "telemetry.db"
        service = ToolReliabilityIntelligence(database, max_records=1000, retention_days=7)
        service.record("dev_model_generate", "ok", 123.4)
        restarted = ToolReliabilityIntelligence(database, max_records=1000, retention_days=7)
        report = restarted.report(["dev_model_generate", "dev_shader_recipe_generate"])
        assert report["coverage"] == {
            "visible_tools": 2, "observed_tools_in_baseline": 1,
            "observed_tools_recent": 1, "unobserved_tools": 1,
        }
        assert report["tools"][0]["tool"] == "dev_model_generate"
        assert report["tools"][0]["recent_calls"] == 1
        assert report["privacy"]["arguments_stored"] is False
        assert report["privacy"]["outputs_stored"] is False
        with sqlite3.connect(database) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(tool_call_reliability)")}
        assert columns == {"sequence", "tool_name", "status", "duration_ms", "error_type", "occurred_at"}


def test_error_surge_is_flagged_only_after_minimum_recent_evidence():
    with tempfile.TemporaryDirectory() as directory:
        service = ToolReliabilityIntelligence(Path(directory) / "telemetry.db", max_records=1000)
        now = int(time.time())
        _record_many(service, "dev_graphics_release_gate", "ok", 20, 30, now - 3600 * 24)
        _record_many(service, "dev_graphics_release_gate", "error", 4, 40, now - 120)
        service.record("dev_graphics_release_gate", "ok", 40, occurred_at=now - 60)
        report = service.report(["dev_graphics_release_gate"])
        assert report["status"] == "degraded"
        alert = report["alerts"][0]
        assert alert["code"] == "tool_error_surge"
        assert alert["recent_errors"] == 4
        assert alert["recommendation"]
        assert report["automation"]["automatic_remediation"] is False


def test_latency_regression_requires_baseline_and_recent_samples():
    with tempfile.TemporaryDirectory() as directory:
        service = ToolReliabilityIntelligence(Path(directory) / "telemetry.db", max_records=1000)
        now = int(time.time())
        _record_many(service, "nodo_ai_workflow_dispatch", "ok", 20, 50, now - 3600 * 24)
        _record_many(service, "nodo_ai_workflow_dispatch", "ok", 8, 1200, now - 300)
        report = service.report(["nodo_ai_workflow_dispatch"])
        assert any(item["code"] == "tool_latency_regression" for item in report["alerts"])
        assert report["tools"][0]["health"] == "attention"


def test_validation_rejects_payloads_that_could_contain_sensitive_data():
    with tempfile.TemporaryDirectory() as directory:
        service = ToolReliabilityIntelligence(Path(directory) / "telemetry.db", max_records=1000)
        with pytest.raises(ToolReliabilityError):
            service.record("dev_test", "ok", True)
        with pytest.raises(ToolReliabilityError):
            service.record("dev_test", "ok", 1, "password=secret")
        with pytest.raises(ToolReliabilityError):
            service.record("dev_test", "success", 1)
        with pytest.raises(ToolReliabilityError):
            service.report(["dev_test"], recent_minutes=1)


def test_no_observation_is_not_reported_as_healthy():
    with tempfile.TemporaryDirectory() as directory:
        service = ToolReliabilityIntelligence(Path(directory) / "telemetry.db", max_records=1000)
        report = service.report(["study_flashcards_generate", "dev_model_generate"])
        assert report["status"] == "insufficient_data"
        assert report["coverage"]["observed_tools_recent"] == 0
        assert report["coverage"]["unobserved_tools"] == 2
        assert report["tools"] == []


def test_report_is_scoped_to_visible_tool_catalog():
    with tempfile.TemporaryDirectory() as directory:
        service = ToolReliabilityIntelligence(Path(directory) / "telemetry.db", max_records=1000)
        service.record("cyber_static_audit", "error", 20, "ValueError")
        service.record("dev_code_validate", "ok", 10)
        report = service.report(["dev_code_validate"])
        assert [item["tool"] for item in report["tools"]] == ["dev_code_validate"]
        assert report["sample_count_in_baseline"] == 1


def test_tool_service_persists_real_tool_calls_across_runtime_instances():
    from nodo_edge.security import Policy, Principal
    from nodo_edge.storage import Store
    from nodo_edge.tools import ToolService

    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "nodo.db"
        principal = Principal("observer", frozenset({"system:read", "devices:read"}))
        first_runtime = ToolService(Store(database), Policy())
        first_runtime.call("list_devices", {}, principal)

        restarted_runtime = ToolService(Store(database), Policy())
        report = restarted_runtime.reliability_report(principal.scopes, principal.name)
        intelligence = report["persistent_intelligence"]
        assert intelligence["coverage"]["observed_tools_recent"] >= 1
        assert any(item["tool"] == "list_devices" for item in intelligence["tools"])
        assert intelligence["privacy"]["principal_ids_stored"] is False


def test_reliability_database_failure_never_breaks_the_original_tool_call():
    from unittest.mock import Mock
    from nodo_edge.security import Policy, Principal
    from nodo_edge.storage import Store
    from nodo_edge.tools import ToolService

    with tempfile.TemporaryDirectory() as directory:
        tools = ToolService(Store(Path(directory) / "nodo.db"), Policy())
        tools.reliability_intelligence.record = Mock(side_effect=OSError("simulated disk error"))
        result = tools.call("list_devices", {}, Principal("operator", frozenset({"devices:read"})))
        assert result["ok"] is True
        assert len(tools._call_samples) == 1
        assert tools._instrumentation_errors == 1


def test_retention_is_enforced_during_read_even_without_new_calls():
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "telemetry.db"
        service = ToolReliabilityIntelligence(database, max_records=1000, retention_days=7)
        eight_days_ago = int(time.time()) - 8 * 86400
        service.record("dev_old_observation", "ok", 10, occurred_at=eight_days_ago)
        # A single old event would not trigger the amortized every-128-call pruning.
        with sqlite3.connect(database) as conn:
            assert conn.execute("SELECT COUNT(*) FROM tool_call_reliability").fetchone()[0] == 1
        report = service.report(["dev_old_observation"])
        assert report["sample_count_in_baseline"] == 0
        with sqlite3.connect(database) as conn:
            assert conn.execute("SELECT COUNT(*) FROM tool_call_reliability").fetchone()[0] == 0


def test_record_limit_is_enforced_at_startup():
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "telemetry.db"
        service = ToolReliabilityIntelligence(database, max_records=1000, retention_days=7)
        now = int(time.time())
        with databases_kept_open(Path(directory)):
            _record_many(service, "dev_retention_limit", "ok", 1_100, 1, now)
        # Reopen with the stricter configured cap; startup removes excess rows.
        capped = ToolReliabilityIntelligence(database, max_records=1000, retention_days=7)
        with sqlite3.connect(database) as conn:
            count = conn.execute("SELECT COUNT(*) FROM tool_call_reliability").fetchone()[0]
        assert count <= 1000
        assert capped.report(["dev_retention_limit"])['sample_count_in_baseline'] <= 1000


def test_retention_is_enforced_even_when_caller_has_no_visible_tools():
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "telemetry.db"
        service = ToolReliabilityIntelligence(database, max_records=1000, retention_days=7)
        service.record("dev_expired_observation", "ok", 3, occurred_at=int(time.time()) - 9 * 86400)
        report = service.report([])
        assert report["coverage"]["visible_tools"] == 0
        with sqlite3.connect(database) as conn:
            assert conn.execute("SELECT COUNT(*) FROM tool_call_reliability").fetchone()[0] == 0
