from __future__ import annotations

import json

import pytest

from nodo_edge.security import ADMIN_SCOPES, Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService


def call(service, name, arguments, principal):
    return service.call(name, arguments, principal)["result"]


def service_for(tmp_path, monkeypatch):
    monkeypatch.setenv("NODO_PROJECTS_DIR", str(tmp_path / "projects"))
    service = ToolService(Store(tmp_path / "nodo.db"), Policy())
    service.dev_workbench.create_project("risk-lab", "web", "Workspace de auditoría local")
    return service


def test_v152_registry_scopes_and_new_tool_families():
    report = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
    assert report["healthy"] is True
    assert report["tool_count"] == report["policy_count"] >= 442
    assert report["duplicate_count"] == 0
    names = {item["name"] for item in TOOL_DEFINITIONS}
    expected = {
        "cyber_project_risk_assessment", "cyber_patch_preview", "cyber_verification_plan",
        "study_spaced_review_schedule", "study_assignment_rubric", "study_dataset_profile",
    }
    assert expected <= names
    assert all(name in Policy.TOOL_SCOPES for name in expected)


def test_correlated_risk_assessment_groups_cross_file_and_same_file_signals(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    project = service.dev_workbench._project("risk-lab")
    (project / "bad.py").write_text("import subprocess\nsubprocess.run(user_cmd, shell=True)\neval(payload)\n", encoding="utf-8")
    (project / "docker-compose.yml").write_text("services:\n  app:\n    privileged: true\n", encoding="utf-8")
    (project / ".env").write_text("API_TOKEN=ghp_" + "abcdefghijklmnopqrstuvwxyz" + "123456\n", encoding="utf-8")
    principal = Principal("auditor", frozenset({"cyber:read"}))
    result = call(service, "cyber_project_risk_assessment", {"project_id": "risk-lab"}, principal)
    assert result["ok"] is True
    assert result["finding_count"] >= 4
    assert result["risk_score"] > 0
    signals = {item["signal"] for item in result["correlations"]}
    assert "multiple_security_signals_in_same_file" in signals
    assert "secret_and_environment_file_coexist" in signals
    assert "execution_performed" not in result
    assert "ghp_" + "abcdefghijklmnopqrstuvwxyz" + "123456" not in json.dumps(result)


def test_patch_preview_is_confined_read_only_and_rejects_stale_hash(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    project = service.dev_workbench._project("risk-lab")
    target = project / "safe.py"
    target.write_text("def greet(name):\n    return 'hello ' + name\n", encoding="utf-8")
    principal = Principal("reviewer", frozenset({"cyber:read"}))
    base = target.read_bytes()
    import hashlib
    digest = hashlib.sha256(base).hexdigest()
    preview = call(service, "cyber_patch_preview", {
        "project_id": "risk-lab", "path": "safe.py", "start_line": 2, "end_line": 2,
        "replacement_content": "    return f'hello {name}'", "expected_base_sha256": digest,
    }, principal)
    assert preview["status"] == "preview_ready"
    assert preview["patch_applied"] is False and preview["human_review_required"] is True
    assert "hello {name}" in preview["unified_diff"]
    assert target.read_bytes() == base
    stale = call(service, "cyber_patch_preview", {
        "project_id": "risk-lab", "path": "safe.py", "start_line": 2, "end_line": 2,
        "replacement_content": "    return name", "expected_base_sha256": "0" * 64,
    }, principal)
    assert stale["status"] == "stale_base"
    with pytest.raises(ValueError):
        call(service, "cyber_patch_preview", {
            "project_id": "risk-lab", "path": ".env", "start_line": 1, "end_line": 1,
            "replacement_content": "REDACTED",
        }, principal)


def test_verification_plan_turns_findings_into_manual_regression_cases(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    (service.dev_workbench._project("risk-lab") / "bad.py").write_text("eval(user_input)\n", encoding="utf-8")
    principal = Principal("auditor", frozenset({"cyber:read"}))
    result = call(service, "cyber_verification_plan", {"project_id": "risk-lab"}, principal)
    assert result["case_count"] >= 1
    assert result["test_execution_performed"] is False
    assert any(case["rule"] == "PY_DYNAMIC_CODE_EXECUTION" for case in result["test_cases"])


def test_spaced_review_schedule_prioritizes_low_mastery_and_stays_within_exam_window(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    principal = Principal("student", frozenset({"study:read"}))
    result = call(service, "study_spaced_review_schedule", {
        "topics": [{"topic": "Álgebra", "mastery": "low"}, {"topic": "Historia", "mastery": "high"}],
        "days_until_exam": 5, "minutes_per_day": 90,
    }, principal)
    assert result["topic_count"] == 2
    low = next(item for item in result["topic_sessions"] if item["topic"] == "Álgebra")
    high = next(item for item in result["topic_sessions"] if item["topic"] == "Historia")
    assert low["minutes_per_session"] > high["minutes_per_session"]
    assert all(1 <= day <= 5 for item in result["topic_sessions"] for day in item["review_day_numbers"])
    assert result["calendar_modified"] is False


def test_assignment_rubric_and_dataset_profile_are_descriptive_only(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    principal = Principal("student", frozenset({"study:read"}))
    rubric = call(service, "study_assignment_rubric", {"task_type": "programming", "topic": "Sistema de turnos"}, principal)
    assert rubric["total_weight_percent"] == 100
    assert rubric["grading_performed"] is False
    profile = call(service, "study_dataset_profile", {"csv_text": "name,score,active\nAna,8.5,true\nLuis,,false\nMara,9.5,true\n"}, principal)
    assert profile["row_count_sampled"] == 3
    assert profile["column_count"] == 3
    score = next(item for item in profile["columns"] if item["column"] == "score")
    assert score["inferred_type"] == "numeric"
    assert score["missing_count"] == 1
    assert score["numeric_summary"]["mean"] == 9.0
    assert profile["stored"] is False and profile["data_returned"] is False
    assert "Ana" not in json.dumps(profile) and "Luis" not in json.dumps(profile)


def test_new_tools_enforce_independent_scopes(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    limited = Principal("limited", frozenset({"tools:discover"}))
    with pytest.raises(PermissionError):
        call(service, "cyber_project_risk_assessment", {"project_id": "risk-lab"}, limited)
    with pytest.raises(PermissionError):
        call(service, "study_dataset_profile", {"csv_text": "a,b\n1,2"}, limited)


def test_patch_preview_redacts_secret_candidates(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    project = service.dev_workbench._project("risk-lab")
    target = project / "config.py"
    secret = "demo-secret-value-987654"
    target.write_text(f'API_KEY = "{secret}"\n', encoding="utf-8")
    principal = Principal("reviewer", frozenset({"cyber:read"}))
    result = call(service, "cyber_patch_preview", {
        "project_id": "risk-lab", "path": "config.py", "start_line": 1, "end_line": 1,
        "replacement_content": 'API_KEY = "REDACTED_IN_PROPOSAL"',
    }, principal)
    assert result["redacted_diff_lines"] >= 1
    assert secret not in result["unified_diff"]
    assert result["patch_applied"] is False
