from __future__ import annotations

import json
import socket
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from nodo_edge import desktop_agent
from nodo_edge.desktop_agent import _Handler
from nodo_edge.device_bridge import (
    configure_device_bridge,
    device_agent_action_status,
    device_agent_approvals,
    device_agent_decide_approval,
    execute_device_action,
)
from nodo_edge.security import ADMIN_SCOPES, ISSUABLE_SCOPES, Policy
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS
from release_files import app_script


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_only_local_admin_can_approve_and_agent_tokens_cannot_issue_scope():
    assert "device:approve" in ADMIN_SCOPES
    assert "device:approve" not in ISSUABLE_SCOPES
    assert "device:configure" in ADMIN_SCOPES and "device:configure" not in ISSUABLE_SCOPES
    allowed, _ = Policy().authorize("dev_device_agent_execute", frozenset({"device:control"}))
    assert allowed


def test_sensitive_actions_are_queued_even_when_legacy_confirmed_is_true(monkeypatch):
    desktop_agent.APPROVALS.clear()
    monkeypatch.setattr(desktop_agent, "_execute", lambda *args, **kwargs: pytest.fail("must not execute while queueing"))
    pending = desktop_agent._queue_approval("desktop.input.click", {"x": 20, "y": 40, "api_key": "secret-value"})
    assert pending["status"] == "pending_approval"
    item = desktop_agent.get_approval(pending["approval_id"])
    assert item["status"] == "pending"
    assert item["arguments"]["api_key"] == "[REDACTED]"
    assert "secret-value" not in json.dumps(item)


def test_approval_decision_executes_once_or_denies_without_execution(monkeypatch):
    desktop_agent.APPROVALS.clear()
    calls = []
    monkeypatch.setattr(desktop_agent, "_execute", lambda action, arguments, confirmed, config: calls.append((action, arguments, confirmed)) or {"ok": True})
    denied = desktop_agent._queue_approval("desktop.apps.list", {})
    denied_result = desktop_agent.decide_approval(denied["approval_id"], "deny", {})
    assert denied_result["status"] == "denied"
    assert calls == []

    pending = desktop_agent._queue_approval("desktop.apps.list", {})
    done = desktop_agent.decide_approval(pending["approval_id"], "approve", {})
    assert done["status"] == "completed"
    assert done["result"] == {"ok": True}
    assert calls == [("desktop.apps.list", {}, True)]
    with pytest.raises(RuntimeError, match="already completed"):
        desktop_agent.decide_approval(pending["approval_id"], "approve", {})


def test_expired_approval_cannot_be_approved(monkeypatch):
    desktop_agent.APPROVALS.clear()
    clock = {"now": 1000.0}
    monkeypatch.setattr(desktop_agent.time, "time", lambda: clock["now"])
    pending = desktop_agent._queue_approval("desktop.apps.list", {})
    clock["now"] += desktop_agent.APPROVAL_TTL_SECONDS + 1
    assert desktop_agent.get_approval(pending["approval_id"])["status"] == "expired"
    with pytest.raises(RuntimeError, match="already expired"):
        desktop_agent.decide_approval(pending["approval_id"], "approve", {})


def test_command_execution_requires_opt_in_and_completed_approval():
    config = {"enable_command_execution": False}
    with pytest.raises(PermissionError, match="disabled"):
        desktop_agent._execute("desktop.command.run", {"argv": [sys.executable, "-c", "print(1)"]}, True, config)
    config["enable_command_execution"] = True
    with pytest.raises(PermissionError, match="human approval"):
        desktop_agent._execute("desktop.command.run", {"argv": [sys.executable, "-c", "print(1)"]}, False, config)


def test_command_runner_launches_exact_argv_without_shell_and_checks_executable_hash(tmp_path):
    args = desktop_agent._prepare_approved_command({
        "argv": [sys.executable, "-c", "print('NODO_APPROVED_COMMAND')"],
        "cwd": str(tmp_path), "timeout_seconds": 5,
    })
    assert Path(args["_resolved_executable"]).is_absolute()
    assert len(args["_executable_sha256"]) == 64
    result = desktop_agent._run_approved_command(args)
    assert result["executed"] is True
    assert result["execution_mode"] == "approved_native_process_no_shell"
    assert result["privilege_level"] == "current_user"
    assert "NODO_APPROVED_COMMAND" in result["stdout"]
    stale = dict(args, _executable_sha256="0" * 64)
    with pytest.raises(PermissionError, match="changed after approval"):
        desktop_agent._run_approved_command(stale)


def test_command_preflight_rejects_shell_string_and_invalid_cwd(tmp_path):
    with pytest.raises(ValueError, match="argv must be a list"):
        desktop_agent._prepare_approved_command({"command": "whoami"})
    link = tmp_path / "cwd-link"
    link.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="non-symlink"):
        desktop_agent._prepare_approved_command({"argv": [sys.executable], "cwd": str(link)})


def test_local_http_queue_requires_decision_and_returns_status(monkeypatch, tmp_path):
    monkeypatch.setenv("NODO_CONFIG_DIR", str(tmp_path))
    desktop_agent.APPROVALS.clear()
    port = _free_port()
    configure_device_bridge(port=port)
    config = json.loads((tmp_path / "device_agent.json").read_text(encoding="utf-8"))
    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    server.agent_config = config
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    calls = []
    monkeypatch.setattr(desktop_agent, "_execute", lambda action, arguments, confirmed, config: calls.append((action, confirmed)) or {"processes": [], "ran": True})
    try:
        # Even the legacy confirmed=true flag cannot bypass the human queue.
        pending = execute_device_action("desktop.apps.list", {}, confirmed=True)
        assert pending["status"] == "pending_approval"
        assert calls == []
        queue = device_agent_approvals()
        assert queue["pending"] == 1
        approval_id = pending["approval_id"]
        completed = device_agent_decide_approval(approval_id, "approve")
        assert completed["status"] == "completed"
        assert completed["result"]["ran"] is True
        status = device_agent_action_status(approval_id)
        assert status["status"] == "completed"
        assert calls == [("desktop.apps.list", True)]

        rejected = execute_device_action("desktop.apps.list", {})
        denied = device_agent_decide_approval(rejected["approval_id"], "deny")
        assert denied["status"] == "denied"
        assert calls == [("desktop.apps.list", True)]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        desktop_agent.APPROVALS.clear()


def test_command_action_is_only_advertised_after_local_opt_in():
    assert "desktop.command.run" not in desktop_agent._capabilities({"enable_command_execution": False})
    assert "desktop.command.run" in desktop_agent._capabilities({"enable_command_execution": True})
    assert "desktop.input.move" in desktop_agent._capabilities({"enable_gui_control": True}) if __import__("importlib").util.find_spec("pyautogui") else "desktop.input.move" not in desktop_agent._capabilities({"enable_gui_control": True})
    assert "mobile.adb.devices" in desktop_agent.APPROVAL_REQUIRED_ACTIONS


def test_approval_catalog_and_tool_policy_have_no_orphans():
    audit = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
    assert audit["healthy"] is True, audit
    names = {tool["name"] for tool in TOOL_DEFINITIONS}
    assert "dev_device_agent_action_status" in names
    assert Policy().authorize("dev_device_agent_action_status", frozenset({"device:control"}))[0]


def test_v250_ui_has_dialog_queue_and_global_workspace_system():
    root = Path(__file__).resolve().parents[1] / "src" / "nodo_edge" / "static"
    html = (root / "index.html").read_text(encoding="utf-8")
    css = (root / "workspace-v250.css").read_text(encoding="utf-8")
    js = app_script(root)
    assert 'id="deviceApprovalDialog"' in html
    assert 'id="deviceApprovalDialogApprove"' in html
    assert 'id="deviceAgentCommandAllowed"' in html
    assert "approvalDialog.showModal()" in js
    assert "result_preview" in js
    assert "Ejecutar programas y comandos" in html
    assert "prefers-reduced-motion" in css
    assert "minmax(0,1fr)" in css
    assert "nodoWorkspaceEnter" in css
    assert "device-approval-dialog" in css


def test_latest_release_version_and_service_worker_include_new_workspace_css():
    root = Path(__file__).resolve().parents[1]
    from nodo_edge import __version__
    import tomllib
    metadata = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert metadata["project"]["version"] == __version__
    assert f'__version__ = "{__version__}"' in (root / "src" / "nodo_edge" / "__init__.py").read_text(encoding="utf-8")
    html = (root / "src" / "nodo_edge" / "static" / "index.html").read_text(encoding="utf-8")
    static = root / "src" / "nodo_edge" / "static"
    sw = (static / "sw.js").read_text(encoding="utf-8")
    bundle = (static / "workspace-v216.bundle.css").read_text(encoding="utf-8")
    assert f'workspace-v216.bundle.css?v={__version__}' in html
    assert "/* ===== workspace-v250.css ===== */" in bundle
    assert f"workspace-v216.bundle.css?v={__version__}" in sw
    assert f"nodo-edge-shell-v{__version__}" in sw


def test_code_ide_uses_project_file_apis_and_manual_hash_checked_saves():
    root = Path(__file__).resolve().parents[1] / "src" / "nodo_edge" / "static"
    html = (root / "index.html").read_text(encoding="utf-8")
    js = app_script(root)
    css = (root / "workspace-v250.css").read_text(encoding="utf-8")
    assert 'id="nodoCodeIde"' in html
    assert 'id="codeProjectSelect"' in html
    assert 'id="codeFileTree"' in html
    assert 'id="codeFileEditor"' in html
    assert 'id="codeSaveFile"' in html
    assert "dev_project_files/call" in js
    assert "dev_file_write/call" in js
    assert "latest.sha256 !== baselineSha256" in js
    assert "readback.content !== content" in js
    assert "sendCodeContextToChat" in js
    assert "No ejecuta el código que editás" in html
    assert "nodo-code-ide-layout" in css
    assert "codeEditorStatus(error.message, 'error')" in js


def test_approval_audit_is_persistent_hash_chained_and_metadata_only(tmp_path, monkeypatch):
    desktop_agent.APPROVALS.clear()
    audit_path = tmp_path / "private" / "device_agent_approval_audit.jsonl"
    monkeypatch.setattr(desktop_agent, "_approval_audit_path", lambda: audit_path)
    pending = desktop_agent._queue_approval("desktop.input.type", {"text": "private typed content"})
    denied = desktop_agent.decide_approval(pending["approval_id"], "deny", {})
    assert denied["status"] == "denied"
    report = desktop_agent.verify_approval_audit()
    assert report["valid"] is True
    assert report["total"] == 2
    assert [event["status"] for event in report["events"]] == ["pending", "denied"]
    serialized = audit_path.read_text(encoding="utf-8")
    assert "private typed content" not in serialized
    assert "execution_arguments" not in serialized
    # Tampering with an event must break verification.
    audit_path.write_text(serialized.replace('"status":"denied"', '"status":"completed"'), encoding="utf-8")
    assert desktop_agent.verify_approval_audit()["valid"] is False


def test_approval_audit_refuses_symlink_and_oversized_files(tmp_path, monkeypatch):
    target = tmp_path / "target.jsonl"
    target.write_text("{}\n", encoding="utf-8")
    link = tmp_path / "audit.jsonl"
    link.symlink_to(target)
    monkeypatch.setattr(desktop_agent, "_approval_audit_path", lambda: link)
    with pytest.raises(RuntimeError, match="unsafe"):
        desktop_agent._append_approval_audit("apr_" + "a" * 32, "desktop.apps.list", "pending")
