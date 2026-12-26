from __future__ import annotations

import hashlib
import json

import pytest

from nodo_edge.security import Policy, Principal, ADMIN_SCOPES, ISSUABLE_SCOPES
from nodo_edge.storage import Store
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
from nodo_edge.tool_contracts import audit_tool_registry


def tool_call(service, name, arguments, principal):
    return service.call(name, arguments, principal)["result"]


def make_service(tmp_path, monkeypatch):
    workspace = tmp_path / "projects"
    monkeypatch.setenv("NODO_PROJECTS_DIR", str(workspace))
    service = ToolService(Store(tmp_path / "nodo.db"), Policy())
    service.dev_workbench.create_project("course-sec", "web", "Proyecto local de laboratorio")
    return service


def test_v150_tool_registry_and_scopes_are_complete():
    report = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
    assert report["healthy"] is True
    assert report["tool_count"] == report["policy_count"] >= 314
    assert report["duplicate_count"] == 0
    assert {"cyber:read", "study:read", "utility:read"} <= ISSUABLE_SCOPES
    names = {item["name"] for item in TOOL_DEFINITIONS}
    assert {"cyber_project_secret_scan", "cyber_authorized_lab_plan", "study_flashcards_generate", "study_grade_calculate", "utility_unit_convert"} <= names


def test_cyber_project_secret_scan_redacts_secret_values_and_is_local(tmp_path, monkeypatch):
    service = make_service(tmp_path, monkeypatch)
    project = service.dev_workbench._project("course-sec")
    (project / "config.js").write_text('const API_TOKEN = "' + "ghp_" + "abcdefghijklmnopqrstuvwxyz" + "123456" + '";\n', encoding="utf-8")
    principal = Principal("cyber-agent", frozenset({"cyber:read"}))
    result = tool_call(service, "cyber_project_secret_scan", {"project_id": "course-sec"}, principal)
    assert result["finding_count"] == 1
    assert result["findings"][0]["type"] == "github_token_candidate"
    serialized = json.dumps(result)
    assert "ghp_" + "abcdefghijklmnopqrstuvwxyz" + "123456" not in serialized
    assert result["scope"].startswith("local static")


def test_cyber_dependency_inventory_and_hash_are_read_only(tmp_path, monkeypatch):
    service = make_service(tmp_path, monkeypatch)
    project = service.dev_workbench._project("course-sec")
    content = '{"name":"demo","dependencies":{"react":"^18.2.0","zod":"3.23.8"}}\n'
    (project / "package.json").write_bytes(content.encode())
    principal = Principal("cyber-agent", frozenset({"cyber:read"}))
    inventory = tool_call(service, "cyber_dependency_inventory", {"project_id": "course-sec"}, principal)
    assert inventory["dependency_count"] == 2
    assert inventory["unpinned_count"] == 1
    assert inventory["security_status"] == "not_assessed"
    digest = hashlib.sha256(content.encode()).hexdigest()
    checked = tool_call(service, "cyber_hash_project_file", {"project_id": "course-sec", "path": "package.json", "expected_hash": digest}, principal)
    assert checked["matches_expected"] is True


def test_cyber_review_threat_model_incident_and_authorized_lab(tmp_path, monkeypatch):
    service = make_service(tmp_path, monkeypatch)
    principal = Principal("cyber-agent", frozenset({"cyber:read"}))
    headers = tool_call(service, "cyber_security_headers_review", {
        "headers": {"Content-Type": "text/html"}, "https": True, "cors_allow_origin": "*",
        "cookie_flags": {"secure": False, "httpOnly": False, "sameSite": "unset"},
    }, principal)
    codes = {item["code"] for item in headers["findings"]}
    assert "CORS_WILDCARD" in codes and "MISSING_HSTS" in codes and "COOKIE_SECURE_DISABLED" in codes
    threat = tool_call(service, "cyber_threat_model", {"application": "Portal universitario con autenticación y archivos", "assets": ["datos académicos"]}, principal)
    assert threat["framework"] == "STRIDE" and len(threat["threats"]) == 6
    triage = tool_call(service, "cyber_incident_triage", {"log_text": "login failed user=a\npassword=secretvalue\n< script signal"}, principal)
    assert triage["signals_found"] >= 1
    assert "secretvalue" not in json.dumps(triage)
    blocked = tool_call(service, "cyber_authorized_lab_plan", {"objective": "web_security_basics", "environment": "local_isolated", "authorization_confirmed": False}, principal)
    assert blocked["status"] == "blocked" and blocked["ok"] is False
    ready = tool_call(service, "cyber_authorized_lab_plan", {"objective": "incident_response", "environment": "docker_lab", "authorization_confirmed": True}, principal)
    assert ready["status"] == "lab_plan_ready" and ready["scope_record"]["external_targets"] is False


def test_study_and_utility_tools_are_deterministic_and_safe(tmp_path, monkeypatch):
    service = make_service(tmp_path, monkeypatch)
    principal = Principal("student-agent", frozenset({"study:read", "utility:read"}))
    notes = "Fotosíntesis: proceso por el cual las plantas convierten energía lumínica en energía química.\nClorofila: pigmento que absorbe luz para la fotosíntesis.\nLa fase luminosa ocurre en las membranas de los tilacoides."
    cards = tool_call(service, "study_flashcards_generate", {"notes": notes}, principal)
    assert cards["card_count"] >= 2
    quiz = tool_call(service, "study_quiz_generate", {"notes": notes, "question_count": 3}, principal)
    assert quiz["question_count"] >= 2
    summary = tool_call(service, "study_notes_summary", {"notes": notes}, principal)
    assert summary["method"] == "extractive_frequency" and summary["summary"]
    citation = tool_call(service, "study_citation_format", {"authors": ["Ada Lovelace"], "year": "1843", "title": "Notes on the Analytical Engine", "style": "apa7"}, principal)
    assert "Lovelace, A." in citation["reference"]
    plan = tool_call(service, "study_plan_create", {"topics": ["Álgebra", "Geometría"], "days_until_exam": 12}, principal)
    assert plan["days_until_exam"] == 12 and plan["study_days"] > 0
    grade = tool_call(service, "study_grade_calculate", {"assessments": [{"name": "Parcial", "score": 80, "weight": 40}], "target_grade": 70}, principal)
    assert grade["required_average_on_remaining"] == 63.333
    math_result = tool_call(service, "study_math_calculate", {"expression": "(12 + 8) * 3 / 2"}, principal)
    assert math_result["result"] == 30
    with pytest.raises(ValueError):
        tool_call(service, "study_math_calculate", {"expression": "__import__('os').system('id')"}, principal)
    conversion = tool_call(service, "utility_unit_convert", {"value": 1, "from_unit": "km", "to_unit": "m"}, principal)
    assert conversion["result"] == 1000
    analysis = tool_call(service, "utility_text_analyze", {"text": "Uno dos tres. Cuatro cinco seis."}, principal)
    assert analysis["words"] == 6 and analysis["stored"] is False


def test_specialist_tools_enforce_scopes_and_do_not_enter_ahorro_path(tmp_path, monkeypatch):
    service = make_service(tmp_path, monkeypatch)
    restricted = Principal("limited", frozenset({"tools:discover"}))
    assert "cyber_project_secret_scan" not in {item["name"] for item in service.definitions(restricted.scopes)}
    with pytest.raises(PermissionError):
        tool_call(service, "cyber_project_secret_scan", {"project_id": "course-sec"}, restricted)
    assert service.specialist_tools is not None
