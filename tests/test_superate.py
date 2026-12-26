from __future__ import annotations

from pathlib import Path

import pytest

from nodo_edge.security import Policy, Principal
from nodo_edge.superate import SuperateError, SuperateService
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
from nodo_edge.policy_engine import PolicyEngine
from nodo_edge.storage import Store
from release_files import app_script


def _service(tmp_path: Path) -> SuperateService:
    policy = Policy()
    return SuperateService(tmp_path / "superate.db", TOOL_DEFINITIONS, policy.TOOL_SCOPES)


def _definition(slug: str = "math_check") -> dict:
    return {
        "slug": slug,
        "title": "Math check",
        "description": "Reusable arithmetic verification command.",
        "input_schema": {
            "type": "object",
            "properties": {"expression": {"type": "string", "minLength": 1, "maxLength": 512}},
            "required": ["expression"],
            "additionalProperties": False,
        },
        "steps": [{
            "id": "verify",
            "tool": "nodo_ai_math_verify",
            "arguments": {"expression": {"$input": "expression"}},
        }],
    }


def _scopes() -> frozenset[str]:
    return frozenset({"superate:design", "superate:publish", "superate:run", "superate:read", "ai:optimize"})


def test_rejects_unknown_or_unscoped_child(tmp_path: Path) -> None:
    svc = _service(tmp_path)
    payload = _definition("bad_child")
    payload["steps"][0]["tool"] = "run_shell_command"
    draft = svc.create("cred_a", "agent:test", payload)
    assert draft["validation"]["valid"] is False
    assert any(item["code"] == "tool_not_allowed" for item in draft["validation"]["issues"])


def test_rejects_recursive_superate_and_python_execution(tmp_path: Path) -> None:
    svc = _service(tmp_path)
    for tool in ("nodo_superate_run", "superate_fake_1234abcd", "python_exec", "dev_runtime_probe_script"):
        payload = _definition("blocked_" + str(len(tool)))
        payload["steps"][0]["tool"] = tool
        draft = svc.create("cred_a", "agent:test", payload)
        assert draft["validation"]["valid"] is False


def test_audit_verify_empty_ledger(tmp_path: Path) -> None:
    assert _service(tmp_path).verify_audit()["status"] == "valid"


def test_capability_planner_returns_existing_tools_only(tmp_path: Path) -> None:
    out = _service(tmp_path).capability_plan("Create and inspect an Android application with an APK build", 8)
    assert out["candidate_tools"]
    assert all(item["tool"] in {x["name"] for x in TOOL_DEFINITIONS} for item in out["candidate_tools"])


def test_dynamic_command_requires_superate_run_policy() -> None:
    policy = Policy()
    name = "superate_math_check_1234abcd"
    assert policy.authorize(name, frozenset({"superate:run"}))[0]
    assert not policy.authorize(name, frozenset({"superate:design"}))[0]


def test_policy_engine_supports_exact_deny_for_dynamic_command(tmp_path: Path) -> None:
    policy = Policy()
    engine = PolicyEngine(tmp_path / "policy.db", policy.ALLOWED_TOOLS)
    name = "superate_math_check_1234abcd"
    rule = engine.create_deny(name, principal="agent:test", reason="Disabled by test.")
    assert rule["tool"] == name
    assert engine.authorize(name, "agent:test")[0] is False


def test_tool_service_records_composed_failure_as_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    policy = Policy()
    svc = ToolService(Store(tmp_path / "nodo.db"), policy)
    principal = Principal("agent:test", _scopes(), "cred_a")
    monkeypatch.setattr(svc, "_call_impl", lambda name, args, caller: {"tool": name, "ok": False, "result": {"status": "failed"}})
    response = svc.call("nodo_superate_run", {"tool_id": "sup_0000000000000000", "inputs": {}}, principal)
    assert response["ok"] is False
    assert svc._call_samples[-1]["status"] == "error"


def test_concurrent_drafts_keep_a_single_owner_audit_chain(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    svc = _service(tmp_path)
    def create(index: int) -> str:
        payload = _definition(f"parallel_{index:02d}")
        return svc.create("shared_credential", "agent:parallel", payload)["tool_id"]

    with ThreadPoolExecutor(max_workers=6) as executor:
        created = list(executor.map(create, range(18)))
    assert len(created) == 18
    ledger = svc.verify_audit("shared_credential")
    assert ledger["status"] == "valid"
    assert ledger["checked"] == 18


def test_evolution_plan_normalizes_spanish_accents_and_returns_gap(tmp_path: Path) -> None:
    svc = _service(tmp_path)
    plan = svc.evolution_plan("Crear una aplicación Android y generar un APK instalable", 12)
    assert plan["strategy"] in {"compose_and_evaluate", "mixed_extension_and_composition", "capability_extension_needed"}
    assert 0 <= plan["coverage_estimate"] <= 1
    assert isinstance(plan["candidate_tools"], list)
    assert isinstance(plan["unmatched_terms"], list)
    assert plan["automatic_execution"] is False


def test_publish_refuses_tampered_draft_definition(tmp_path: Path) -> None:
    svc = _service(tmp_path)
    draft = svc.create("cred_a", "agent:test", _definition("tampered_publish"))
    with svc._connect() as conn:
        conn.execute("UPDATE superate_versions SET definition_json=? WHERE tool_id=? AND version=1", ('{"input_schema":{},"steps":[]}', draft["tool_id"]))
    with pytest.raises(SuperateError, match="integrity"):
        svc.publish(draft["tool_id"], "cred_a", _scopes())


