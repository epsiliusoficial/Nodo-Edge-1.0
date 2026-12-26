from __future__ import annotations

import json
import os
import socket
import sys
import threading
import types
from http.server import ThreadingHTTPServer

import pytest

from nodo_edge.apps_catalog import APP_CATALOG, search_apps
from nodo_edge.device_bridge import configure_device_bridge, device_agent_status, register_local_application, DeviceBridgeError
from nodo_edge.desktop_agent import _Handler, _execute
from nodo_edge.security import ADMIN_SCOPES, Policy, Principal
from nodo_edge.skills_catalog import get_skill, search_skills, skill_stats
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS

NATIVE = ".exe" if os.name == "nt" else ".bin"


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_skill_library_is_2048_unique_structured_playbooks():
    stats = skill_stats()
    assert stats["total_skills"] == 2048
    assert stats["domain_count"] == 64
    assert stats["workflow_count"] == 32
    found = search_skills("anatomía", domain="3d-modeling", limit=40)
    assert found["total_matches"] >= 1
    detail = get_skill("3d-modeling.create")
    assert detail and len(detail["procedure"]) == 5
    assert detail["required_capabilities"]
    assert detail["quality_gates"] and detail["safety_gate"]
    assert detail["status"] == "recipe_ready_connector_dependent"


def test_app_catalog_has_real_readiness_states_and_relevant_search():
    assert len(APP_CATALOG) == 70
    blender = search_apps("Blender", limit=5)["items"][0]
    assert blender["app_id"] == "blender"
    assert blender["integration_status"] == "native_bridge"
    vscode = search_apps("VS Code", limit=10)["items"]
    assert any(item["app_id"] == "vscode" for item in vscode)
    assert all(item["integration_status"] in {"native_bridge", "existing_pipeline", "adapter_required"} for item in APP_CATALOG)


def test_configure_device_agent_keeps_token_private_and_permissions_opt_in(monkeypatch, tmp_path):
    monkeypatch.setenv("NODO_CONFIG_DIR", str(tmp_path))
    result = configure_device_bridge(port=8766)
    assert result["configured"] is True
    assert result["token_exposed"] is False
    assert result["permissions"] == {"gui_control": False, "mobile_control": False, "app_launch": True, "app_discovery": False, "command_execution": False, "human_approval_queue": True}
    path = tmp_path / "device_agent.json"
    config = json.loads(path.read_text(encoding="utf-8"))
    token = config["token"]
    assert len(token) >= 40
    assert token not in json.dumps(result)
    configure_device_bridge(port=8767, enable_gui_control=True)
    updated = json.loads(path.read_text(encoding="utf-8"))
    assert updated["token"] == token
    assert updated["port"] == 8767
    assert updated["enable_gui_control"] is True


def test_device_agent_refuses_mutation_without_both_optin_and_confirmation():
    config = {"enable_app_launch": False, "enable_gui_control": False, "enable_mobile_control": False}
    with pytest.raises(PermissionError):
        _execute("desktop.app.launch", {"app_id": "blender"}, True, config)
    with pytest.raises(PermissionError):
        _execute("desktop.screen.capture", {}, True, config)
    with pytest.raises(PermissionError):
        _execute("desktop.input.click", {"x": 10, "y": 20}, True, config)
    config = {"enable_app_launch": True, "enable_gui_control": True, "enable_mobile_control": False}
    with pytest.raises(PermissionError):
        _execute("desktop.screen.capture", {}, False, config)
    with pytest.raises(PermissionError):
        _execute("desktop.input.click", {"x": 10, "y": 20}, False, config)


def test_device_agent_never_accepts_arbitrary_launchers_or_unknown_actions():
    config = {"enable_app_launch": True, "enable_gui_control": False, "enable_mobile_control": False}
    with pytest.raises(ValueError, match="No safe built-in launcher"):
        _execute("desktop.app.launch", {"app_id": "terminal"}, True, config)
    with pytest.raises(ValueError, match="Unsupported action"):
        _execute("os.shell", {"command": "whoami"}, True, config)


def test_device_agent_server_health_and_authenticated_catalog(monkeypatch, tmp_path):
    monkeypatch.setenv("NODO_CONFIG_DIR", str(tmp_path))
    port = _free_port()
    configure_device_bridge(port=port)
    config = json.loads((tmp_path / "device_agent.json").read_text(encoding="utf-8"))
    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    server.agent_config = config
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status = device_agent_status()
        assert status["configured"] is True
        assert status["reachable"] is True
        assert status["token_exposed"] is False
        # Configuration changes are observed without restarting the local companion.
        configure_device_bridge(port=port, enable_gui_control=True)
        refreshed = device_agent_status()
        assert refreshed["permissions"]["gui_control"] is True
        from nodo_edge.device_bridge import device_agent_catalog
        catalog = device_agent_catalog()
        assert "desktop.apps.list" in catalog["actions"]
        assert catalog["applications"] == 70
        # Client refuses arbitrary routes before making a network request.
        from nodo_edge.device_bridge import _request, DeviceBridgeError
        with pytest.raises(DeviceBridgeError, match="Unsupported"):
            _request("GET", "/admin")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_gui_input_uses_optional_pyautogui_and_fixed_actions(monkeypatch):
    calls = []
    fake = types.SimpleNamespace(click=lambda **kw: calls.append(("click", kw)),
                                 write=lambda value, **kw: calls.append(("write", value)),
                                 press=lambda key: calls.append(("press", key)))
    monkeypatch.setitem(sys.modules, "pyautogui", fake)
    config = {"enable_gui_control": True, "enable_mobile_control": False, "enable_app_launch": True}
    assert _execute("desktop.input.click", {"x": 14, "y": 25}, True, config)["clicked"]
    assert _execute("desktop.input.type", {"text": "Hello NODO"}, True, config)["typed_characters"] == 10
    assert _execute("desktop.input.press", {"key": "enter"}, True, config)["pressed"] == "enter"
    assert len(calls) == 3


def test_device_tool_policy_and_registry_have_no_orphans():
    audit = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
    assert audit["healthy"] is True, audit
    assert {"nodo_apps_connector_search", "nodo_skills_search", "nodo_skills_get", "nodo_skills_stats",
            "dev_device_agent_configure", "dev_device_agent_status", "dev_device_agent_catalog", "dev_device_agent_execute",
            "dev_device_agent_register_app"} <= {x["name"] for x in TOOL_DEFINITIONS}
    assert Policy().authorize("dev_device_agent_execute", frozenset({"device:control"}))[0]
    assert not Policy().authorize("dev_device_agent_execute", frozenset({"dev:write"}))[0]


def test_custom_native_application_registration_and_hash_guard(monkeypatch, tmp_path):
    from nodo_edge import desktop_agent

    monkeypatch.setenv("NODO_CONFIG_DIR", str(tmp_path))
    configure_device_bridge()
    executable = tmp_path / ("editor-native" + NATIVE)
    executable.write_bytes(b"trusted native executable fixture")
    executable.chmod(0o700)

    result = register_local_application("my-editor", "My Editor", str(executable), confirmed=True)
    assert result["registered"] is True
    assert result["path_exposed"] is False
    stored = json.loads((tmp_path / "device_agent.json").read_text(encoding="utf-8"))
    record = stored["registered_apps"]["my-editor"]
    assert record["sha256"] == result["sha256"]
    assert record["path"] == str(executable)

    calls = []
    monkeypatch.setattr(desktop_agent.subprocess, "Popen", lambda argv, **kwargs: calls.append((argv, kwargs)))
    launched = _execute("desktop.app.launch", {"app_id": "my-editor"}, True, stored)
    assert launched["launched"] is True
    assert calls[0][0] == [str(executable)]
    assert calls[0][1]["shell"] is False

    executable.write_bytes(b"changed executable contents")
    with pytest.raises(RuntimeError, match="binary changed"):
        _execute("desktop.app.launch", {"app_id": "my-editor"}, True, stored)


def test_custom_application_registration_requires_explicit_selection_and_native_file(monkeypatch, tmp_path):
    monkeypatch.setenv("NODO_CONFIG_DIR", str(tmp_path))
    configure_device_bridge()
    executable = tmp_path / ("editor" + NATIVE)
    executable.write_bytes(b"fixture")
    executable.chmod(0o700)
    with pytest.raises(DeviceBridgeError, match="confirmed=true"):
        register_local_application("my-editor", "My Editor", str(executable), confirmed=False)
    script = tmp_path / "unsafe.sh"
    script.write_text("echo unsafe", encoding="utf-8")
    script.chmod(0o700)
    with pytest.raises(DeviceBridgeError, match="script(s| files) are refused"):
        register_local_application("unsafe-editor", "Unsafe", str(script), confirmed=True)
    symlink = tmp_path / "editor-link"
    symlink.symlink_to(executable)
    with pytest.raises(DeviceBridgeError, match="non-symlink"):
        register_local_application("linked-editor", "Linked", str(symlink), confirmed=True)


def test_android_device_discovery_and_screen_capture_need_local_optin():
    config = {"enable_mobile_control": False, "enable_gui_control": False, "enable_app_launch": True}
    with pytest.raises(PermissionError, match="Android device discovery is disabled"):
        _execute("mobile.adb.devices", {}, False, config)
    with pytest.raises(PermissionError, match="Screen capture is disabled"):
        _execute("desktop.screen.capture", {}, True, config)


def test_desktop_scroll_and_hotkeys_are_bounded_and_allowlisted(monkeypatch):

    calls = []
    fake = types.SimpleNamespace(
        click=lambda **kw: calls.append(("click", kw)),
        write=lambda value, **kw: calls.append(("write", value)),
        press=lambda key: calls.append(("press", key)),
        scroll=lambda *args, **kw: calls.append(("scroll", args, kw)),
        hotkey=lambda *keys: calls.append(("hotkey", keys)),
    )
    monkeypatch.setitem(sys.modules, "pyautogui", fake)
    config = {"enable_gui_control": True, "enable_mobile_control": False, "enable_app_launch": True}
    assert _execute("desktop.input.scroll", {"amount": -3, "x": 200, "y": 300}, True, config)["scrolled"]
    assert _execute("desktop.input.hotkey", {"keys": ["ctrl", "s"]}, True, config)["hotkey"] == "ctrl+s"
    with pytest.raises(ValueError, match="not in the local allowlist"):
        _execute("desktop.input.hotkey", {"keys": ["ctrl", "alt", "delete"]}, True, config)
    with pytest.raises(ValueError, match="amount"):
        _execute("desktop.input.scroll", {"amount": 500}, True, config)
    assert calls[0][0] == "scroll" and calls[1] == ("hotkey", ("ctrl", "s"))


def test_android_swipe_uses_bounded_adb_arguments(monkeypatch):
    from nodo_edge import desktop_agent

    calls = []
    monkeypatch.setattr(desktop_agent, "_check_serial", lambda serial: "emulator-5554")
    monkeypatch.setattr(desktop_agent, "_adb", lambda *args, **kwargs: calls.append(args) or b"")
    config = {"enable_app_launch": True, "enable_gui_control": False, "enable_mobile_control": True}
    result = _execute("mobile.input.swipe", {"serial": "emulator-5554", "x1": 10, "y1": 20, "x2": 30, "y2": 40, "duration_ms": 500}, True, config)
    assert result["swiped"] is True
    assert calls[0] == ("-s", "emulator-5554", "shell", "input", "swipe", "10", "20", "30", "40", "500")
    with pytest.raises(ValueError, match="duration_ms"):
        _execute("mobile.input.swipe", {"serial": "emulator-5554", "x1": 1, "y1": 2, "x2": 3, "y2": 4, "duration_ms": 10}, True, config)


def test_desktop_screenshot_is_delivered_as_verified_mcp_image(monkeypatch):
    from nodo_edge.mcp_content import tool_result_blocks

    png = b"\x89PNG\r\n\x1a\n" + b"bounded-png-test"

    class FakeImage:
        width = 640
        height = 480

        def thumbnail(self, size):
            return None

        def save(self, output, format, optimize):
            output.write(png)

    monkeypatch.setitem(sys.modules, "pyautogui", types.SimpleNamespace(screenshot=lambda: FakeImage()))
    result = _execute("desktop.screen.capture", {}, True, {"enable_gui_control": True})
    content, structured = tool_result_blocks(result)
    assert content[0]["type"] == "text"
    assert any(item["type"] == "image" and item["mimeType"] == "image/png" for item in content)
    assert structured["media_assets"][0]["delivery"] == "mcp_image_block"
    assert "screenshot_base64" not in structured


def test_rest_catalog_and_custom_app_registration_require_device_scope(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from nodo_edge import api

    monkeypatch.setenv("NODO_CONFIG_DIR", str(tmp_path))
    executable = tmp_path / ("rest-editor" + NATIVE)
    executable.write_bytes(b"rest app executable fixture")
    executable.chmod(0o700)
    configure_device_bridge()
    principal = Principal("universal-admin", frozenset({"connectors:read", "tools:discover", "device:control", "dev:write"}), "universal-admin")
    api.app.dependency_overrides[api.require_principal] = lambda: principal
    try:
        client = TestClient(api.app)
        apps = client.get("/api/apps/catalog", params={"q": "Blender"})
        assert apps.status_code == 200 and apps.json()["items"][0]["app_id"] == "blender"
        skills = client.get("/api/skills/catalog/stats")
        assert skills.status_code == 200 and skills.json()["total_skills"] == 2048
        registered = client.post("/api/device-agent/apps/register", json={
            "app_id": "rest-editor", "display_name": "REST Editor", "executable_path": str(executable), "confirmed": True,
        })
        assert registered.status_code == 200, registered.text
        assert registered.json()["registered"] is True
        assert registered.json()["path_exposed"] is False

        api.app.dependency_overrides[api.require_principal] = lambda: Principal("read-only", frozenset({"dev:write"}), "read-only")
        denied = client.post("/api/device-agent/apps/register", json={
            "app_id": "rest-editor2", "display_name": "REST Editor 2", "executable_path": str(executable), "confirmed": True,
        })
        assert denied.status_code == 403
    finally:
        api.app.dependency_overrides.pop(api.require_principal, None)


def test_macos_app_bundle_can_be_registered_and_opened_without_shell(monkeypatch, tmp_path):
    import plistlib
    from nodo_edge import desktop_agent, device_bridge

    monkeypatch.setenv("NODO_CONFIG_DIR", str(tmp_path))
    configure_device_bridge()
    bundle = tmp_path / "SampleEditor.app"
    executable = bundle / "Contents" / "MacOS" / "SampleEditor"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"mac app executable fixture")
    executable.chmod(0o700)
    info = bundle / "Contents" / "Info.plist"
    with info.open("wb") as stream:
        plistlib.dump({"CFBundleExecutable": "SampleEditor", "CFBundleIdentifier": "org.example.SampleEditor"}, stream)

    monkeypatch.setattr(device_bridge.platform, "system", lambda: "Darwin")
    result = register_local_application("sample-editor", "Sample Editor", str(bundle), confirmed=True)
    assert result["application_kind"] == "mac_app_bundle"
    stored = json.loads((tmp_path / "device_agent.json").read_text(encoding="utf-8"))

    popen_calls = []
    monkeypatch.setattr(desktop_agent.shutil, "which", lambda name: "/usr/bin/open" if name == "open" else None)
    monkeypatch.setattr(desktop_agent.subprocess, "Popen", lambda argv, **kwargs: popen_calls.append((argv, kwargs)))
    launched = _execute("desktop.app.launch", {"app_id": "sample-editor"}, True, stored)
    assert launched["launched"] is True
    assert popen_calls[0][0] == ["/usr/bin/open", "-a", str(bundle)]
    assert popen_calls[0][1]["shell"] is False


def test_android_installed_app_discovery_is_read_only_and_bounded(monkeypatch):
    from nodo_edge import desktop_agent

    calls = []
    monkeypatch.setattr(desktop_agent, "_check_serial", lambda serial: "emulator-5554")
    monkeypatch.setattr(desktop_agent, "_adb", lambda *args, **kwargs: calls.append((args, kwargs)) or b"package:com.example.alpha\npackage:com.example.beta\ninvalid\n")
    config = {"enable_app_launch": True, "enable_gui_control": False, "enable_mobile_control": True}
    monkeypatch.setattr(desktop_agent.shutil, "which", lambda name: "/mock/adb" if name == "adb" else None)
    assert "mobile.apps.list" in desktop_agent._capabilities(config)
    action_schema = next(item for item in TOOL_DEFINITIONS if item["name"] == "dev_device_agent_execute")["inputSchema"]["properties"]["action"]
    assert "mobile.apps.list" in action_schema["enum"]
    result = _execute("mobile.apps.list", {"serial": "emulator-5554"}, False, config)
    assert result["packages"] == ["com.example.alpha", "com.example.beta"]
    assert result["total_packages"] == 2
    assert calls[0][0] == ("-s", "emulator-5554", "shell", "pm", "list", "packages")
    third_party = _execute("mobile.apps.list", {"serial": "emulator-5554", "third_party_only": True}, False, config)
    assert calls[1][0][-1] == "-3"
    assert third_party["third_party_only"] is True
    with pytest.raises(ValueError, match="third_party_only"):
        _execute("mobile.apps.list", {"serial": "emulator-5554", "third_party_only": "yes"}, False, config)
    with pytest.raises(PermissionError, match="disabled"):
        _execute("mobile.apps.list", {"serial": "emulator-5554"}, False, {**config, "enable_mobile_control": False})
