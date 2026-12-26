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
    service.dev_workbench.create_project("security-lab", "web", "Laboratorio defensivo")
    return service


def test_v151_registry_and_permissions_are_complete():
    report = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
    assert report["healthy"] is True
    assert report["tool_count"] == report["policy_count"] >= 314
    names = {item["name"] for item in TOOL_DEFINITIONS}
    assert {"cyber_static_code_audit", "cyber_configuration_audit", "cyber_lab_exercise", "cyber_lab_exercise_review"} <= names


def test_static_code_audit_detects_risky_python_and_javascript_without_echoing_source(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    project = service.dev_workbench._project("security-lab")
    (project / "bad.py").write_text("import subprocess\nsubprocess.run('echo hi', shell=True)\neval(user_input)\n", encoding="utf-8")
    (project / "bad.js").write_text("element.innerHTML = userValue;\nconst x = eval(data);\n", encoding="utf-8")
    principal = Principal("auditor", frozenset({"cyber:read"}))
    result = call(service, "cyber_static_code_audit", {"project_id": "security-lab"}, principal)
    rules = {finding["rule"] for finding in result["findings"]}
    assert {"PY_SUBPROCESS_SHELL_TRUE", "PY_DYNAMIC_CODE_EXECUTION", "JS_DOM_HTML_SINK", "JS_DYNAMIC_CODE_EXECUTION"} <= rules
    assert result["files_scanned"] >= 2
    assert all(item["code_excerpt_returned"] is False for item in result["findings"])
    assert "user_input" not in json.dumps(result)


def test_configuration_audit_flags_debug_tls_and_privileged_container(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    project = service.dev_workbench._project("security-lab")
    (project / "settings.py").write_text("DEBUG = True\nverify = False\n", encoding="utf-8")
    (project / "docker-compose.yml").write_text("services:\n  app:\n    privileged: true\n", encoding="utf-8")
    principal = Principal("auditor", frozenset({"cyber:read"}))
    result = call(service, "cyber_configuration_audit", {"project_id": "security-lab"}, principal)
    rules = {finding["rule"] for finding in result["findings"]}
    assert {"CFG_DEBUG_ENABLED", "CFG_TLS_VERIFY_DISABLED", "CFG_CONTAINER_PRIVILEGED"} <= rules
    assert result["files_scanned"] >= 2


def test_authorized_lab_requires_scope_and_provides_exercise_self_check(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    principal = Principal("student", frozenset({"cyber:read"}))
    blocked = call(service, "cyber_lab_exercise", {"objective": "input_validation", "environment": "local_isolated", "difficulty": "beginner", "authorization_confirmed": False}, principal)
    assert blocked["ok"] is False and blocked["status"] == "blocked"
    exercise = call(service, "cyber_lab_exercise", {"objective": "input_validation", "environment": "docker_lab", "difficulty": "beginner", "authorization_confirmed": True}, principal)
    assert exercise["status"] == "exercise_ready"
    assert exercise["execution_performed"] is False and exercise["persistence"] is False
    review = call(service, "cyber_lab_exercise_review", {"exercise_id": exercise["exercise_id"], "objective": "input_validation", "response": "Usé validación del lado servidor, listas permitidas, límites de longitud y pruebas negativas; los errores no filtran internos."}, principal)
    assert review["criteria_mentioned"] >= 4
    assert review["competence_certified"] is False and review["response_stored"] is False


def test_new_tools_are_denied_without_cyber_scope(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    principal = Principal("limited", frozenset({"tools:discover"}))
    with pytest.raises(PermissionError):
        call(service, "cyber_static_code_audit", {"project_id": "security-lab"}, principal)


def test_static_analysis_detects_unsafe_yaml_pickle_tls_and_sql(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    project = service.dev_workbench._project("security-lab")
    (project / "more.py").write_text(
        "import yaml, pickle, requests\nyaml.load(payload)\npickle.loads(blob)\nrequests.get(url, verify=False)\ndb.execute(f'SELECT * FROM users WHERE name={name}')\n",
        encoding="utf-8",
    )
    principal = Principal("auditor", frozenset({"cyber:read"}))
    result = call(service, "cyber_static_code_audit", {"project_id": "security-lab"}, principal)
    rules = {finding["rule"] for finding in result["findings"]}
    assert {"PY_UNSAFE_YAML_LOAD", "PY_UNTRUSTED_DESERIALIZATION", "PY_TLS_VERIFY_DISABLED", "PY_SQL_DYNAMIC_QUERY"} <= rules


def test_lab_review_is_transparent_about_keyword_matching(tmp_path, monkeypatch):
    service = service_for(tmp_path, monkeypatch)
    principal = Principal("student", frozenset({"cyber:read"}))
    review = call(service, "cyber_lab_exercise_review", {
        "exercise_id": "lab_1234567890abcdef", "objective": "secure_headers",
        "response": "HSTS, CSP, nosniff, CORS restringido y HTTPS están configurados; falta verificar pruebas reales."
    }, principal)
    assert review["coverage_estimate"] == 1.0
    assert review["review_method"] == "transparent_keyword_self_check"
    assert "no demuestra" in review["next_step"]
