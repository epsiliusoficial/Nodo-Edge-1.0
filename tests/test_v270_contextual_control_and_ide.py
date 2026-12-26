from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from nodo_edge import app_adapters, desktop_agent, desktop_context
from nodo_edge.dev_workbench import DevelopmentWorkbench
from nodo_edge.security import ADMIN_SCOPES, Policy
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS
from release_files import app_script


def test_adapter_catalog_covers_cross_platform_app_families_without_claiming_semantic_control():
    catalog = app_adapters.adapter_catalog("Windows")
    by_id = {item["app_id"]: item for item in catalog["items"]}
    for app_id in ("vscode", "blender", "godot", "krita", "gimp", "inkscape", "libreoffice", "qgis", "android-studio", "obs-studio", "audacity", "jupyterlab"):
        assert app_id in by_id
        assert by_id[app_id]["platform_supported"] is True
        assert by_id[app_id]["semantic_control"] == "requires_app_plugin_api_or_mcp"
        assert by_id[app_id]["integration_options_status"] == "suggested_only_not_enabled_by_adapter"
    assert "PATH" in catalog["note"]


def test_app_adapter_target_validation_and_launch_modes(tmp_path, monkeypatch):
    executable = tmp_path / "app.exe"
    executable.write_bytes(b"test executable placeholder")
    monkeypatch.setattr(app_adapters, "_resolve", lambda app_id, system=None: str(executable))

    project = tmp_path / "godot-project"
    project.mkdir()
    (project / "project.godot").write_text("config_version=5\n", encoding="utf-8")
    argv = app_adapters.build_open_argv("godot", str(project))
    assert argv == [str(executable), "--editor", "--path", str(project)]

    notebook = tmp_path / "analysis.ipynb"
    notebook.write_text(json.dumps({"cells": [], "metadata": {}, "nbformat": 4, "nbformat_minor": 5}), encoding="utf-8")
    assert app_adapters.build_open_argv("jupyterlab", str(notebook)) == [str(executable), str(notebook)]
    with pytest.raises(ValueError, match="notebook .ipynb"):
        app_adapters.build_open_argv("jupyterlab", str(project / "project.godot"))

    assert app_adapters.build_open_argv("obs-studio", None) == [str(executable)]
    with pytest.raises(ValueError, match="sin ruta de destino"):
        app_adapters.build_open_argv("obs-studio", str(notebook))
    with pytest.raises(ValueError, match="HTTP/HTTPS"):
        app_adapters.build_open_argv("chrome", "javascript:alert(1)")
    with pytest.raises(ValueError, match="credenciales"):
        app_adapters.build_open_argv("chrome", "https://user:pass@example.com")


def test_app_adapter_rejects_symlink_targets(tmp_path, monkeypatch):
    executable = tmp_path / "app.exe"
    executable.write_bytes(b"x")
    target = tmp_path / "file.txt"
    target.write_text("safe", encoding="utf-8")
    link = tmp_path / "linked.txt"
    link.symlink_to(target)
    monkeypatch.setattr(app_adapters, "_resolve", lambda app_id, system=None: str(executable))
    with pytest.raises(ValueError, match="enlace simbólico"):
        app_adapters.build_open_argv("krita", str(link))


def test_capabilities_match_real_optional_dependencies_and_platform(monkeypatch):
    monkeypatch.setattr(desktop_agent.platform, "system", lambda: "Windows")
    monkeypatch.setattr(desktop_agent.shutil, "which", lambda name: None)
    installed = {"pyautogui": False, "pywinauto": True}
    monkeypatch.setattr(desktop_agent.importlib.util, "find_spec", lambda name: object() if installed.get(name, False) else None)
    caps = desktop_agent._capabilities({"enable_gui_control": True})
    assert "desktop.ui.click" in caps and "desktop.ui.set_text" in caps
    assert "desktop.window.click" not in caps
    assert "desktop.input.click" not in caps

    monkeypatch.setattr(desktop_agent.platform, "system", lambda: "Linux")
    monkeypatch.setattr(desktop_agent.shutil, "which", lambda name: "/usr/bin/wmctrl" if name == "wmctrl" else None)
    caps = desktop_agent._capabilities({"enable_gui_control": True})
    assert "desktop.window.list" in caps
    assert "desktop.window.click" not in caps  # xdotool is required for relative clicks
    assert "desktop.ui.click" not in caps
    installed["pyatspi"] = True
    monkeypatch.setattr(desktop_agent.importlib.util, "find_spec", lambda name: object() if installed.get(name, False) else None)
    caps = desktop_agent._capabilities({"enable_gui_control": True})
    assert "desktop.ui.click" in caps and "desktop.ui.set_text" in caps


def test_desktop_window_control_requires_opt_in_and_human_approval():
    with pytest.raises(PermissionError, match="permiso GUI"):
        desktop_agent._execute("desktop.window.list", {}, True, {"enable_gui_control": False})
    with pytest.raises(PermissionError, match="aprobación humana"):
        desktop_agent._execute("desktop.window.list", {}, False, {"enable_gui_control": True})


def test_window_identity_is_rechecked_before_focus(monkeypatch):
    monkeypatch.setattr(desktop_context.platform, "system", lambda: "Linux")
    monkeypatch.setattr(desktop_context, "list_windows", lambda: {"windows": [{
        "window_id": "123", "title": "Current title", "pid": 10,
        "bounds": {"x": 0, "y": 0, "width": 400, "height": 300}, "visible": True,
    }]})
    monkeypatch.setattr(desktop_context, "_run", lambda *a, **k: pytest.fail("stale window must not be focused"))
    with pytest.raises(RuntimeError, match="identidad.*cambió"):
        desktop_context.focus_window("123", "Old title", 10)


def test_mobile_accessibility_selector_is_exact_unique_and_bounded():
    xml = b'''<hierarchy><node text="OK" content-desc="Confirm" resource-id="app:id/ok" class="Button" bounds="[0,0][100,50]" clickable="true" enabled="true"/><node text="Cancel" resource-id="app:id/cancel" class="Button" bounds="[100,0][200,50]" clickable="true" enabled="true"/></hierarchy>'''
    nodes = desktop_agent._mobile_ui_nodes(xml)
    picked = desktop_agent._select_mobile_node(nodes, {"resource_id": "app:id/ok"})
    assert picked["bounds"]["center_x"] == 50 and picked["bounds"]["center_y"] == 25
    with pytest.raises(RuntimeError, match="único elemento"):
        desktop_agent._select_mobile_node(nodes, {"text": "missing"})
    duplicate = xml.replace(b'text="Cancel"', b'text="OK"')
    with pytest.raises(RuntimeError, match="coincidencias: 2"):
        desktop_agent._select_mobile_node(desktop_agent._mobile_ui_nodes(duplicate), {"text": "OK"})
    with pytest.raises(ValueError, match="selector"):
        desktop_agent._select_mobile_node(nodes, {"text": "OK", "unexpected": "x"})


def test_mobile_ui_click_uses_authorized_serial_and_exact_fresh_selector(monkeypatch):
    calls = []
    xml = b'''<hierarchy><node text="Continue" resource-id="app:id/continue" class="Button" bounds="[10,20][110,70]" clickable="true" enabled="true"/></hierarchy>'''
    monkeypatch.setattr(desktop_agent, "_check_serial", lambda serial: serial)
    monkeypatch.setattr(desktop_agent, "_mobile_ui_dump", lambda serial: xml)
    monkeypatch.setattr(desktop_agent, "_adb", lambda *args, **kwargs: calls.append(args) or b"")
    result = desktop_agent._execute("mobile.ui.click", {
        "serial": "AUTHORIZED_DEVICE", "selector": {"resource_id": "app:id/continue"},
    }, True, {"enable_mobile_control": True})
    assert result["clicked"] is True
    assert result["bounds"]["center_x"] == 60 and result["bounds"]["center_y"] == 45
    assert calls == [("-s", "AUTHORIZED_DEVICE", "shell", "input", "tap", "60", "45")]


def test_mobile_ui_set_text_requires_edittext_and_uses_safe_ascii(monkeypatch):
    calls = []
    xml = b'''<hierarchy><node text="" resource-id="app:id/search" class="android.widget.EditText" bounds="[5,10][205,70]" clickable="true" enabled="true"/></hierarchy>'''
    monkeypatch.setattr(desktop_agent, "_check_serial", lambda serial: serial)
    monkeypatch.setattr(desktop_agent, "_mobile_ui_dump", lambda serial: xml)
    monkeypatch.setattr(desktop_agent, "_adb", lambda *args, **kwargs: calls.append(args) or b"")
    result = desktop_agent._execute("mobile.ui.set_text", {
        "serial": "AUTHORIZED_DEVICE", "selector": {"resource_id": "app:id/search"}, "text": "nodo edge 2.7",
    }, True, {"enable_mobile_control": True})
    assert result["text_set"] is True and result["characters"] == len("nodo edge 2.7")
    assert calls[0] == ("-s", "AUTHORIZED_DEVICE", "shell", "input", "tap", "105", "40")
    assert calls[1][-3:] == ("input", "text", "nodo%sedge%s2.7")
    calls.clear()
    with pytest.raises(ValueError, match="ASCII seguros"):
        desktop_agent._execute("mobile.ui.set_text", {
            "serial": "AUTHORIZED_DEVICE", "selector": {"resource_id": "app:id/search"}, "text": "injection; rm -rf",
        }, True, {"enable_mobile_control": True})
    assert calls == []


def test_mobile_actions_still_reject_unapproved_or_unpaired_device(monkeypatch):
    with pytest.raises(PermissionError, match="aprobación humana"):
        desktop_agent._execute("mobile.device.info", {"serial": "DEVICE"}, False, {"enable_mobile_control": True})
    monkeypatch.setattr(desktop_agent, "_check_serial", lambda _serial: (_ for _ in ()).throw(ValueError("not authorized")))
    with pytest.raises(ValueError, match="not authorized"):
        desktop_agent._execute("mobile.device.info", {"serial": "DEVICE"}, True, {"enable_mobile_control": True})


def test_linux_atspi_inspects_and_activates_exact_elements(monkeypatch):
    import sys

    class FakeState:
        def contains(self, state):
            return state in {"showing", "enabled"}

    class FakeRect:
        x, y, width, height = 10, 20, 120, 36

    class FakeAction:
        nActions = 1
        def __init__(self): self.activated = False
        def getName(self, index): return "click"
        def doAction(self, index): self.activated = True; return True

    class FakeEditable:
        def __init__(self): self.value = None
        def setTextContents(self, value): self.value = value; return True

    class FakeAccessible:
        def __init__(self, name="", role="panel", pid=0, children=None):
            self.name, self.role, self.pid = name, role, pid
            self.children = children or []
            self.action = FakeAction()
            self.editable = FakeEditable()
        def get_process_id(self): return self.pid
        def getRoleName(self): return self.role
        def getName(self): return self.name
        def getDescription(self): return ""
        def getState(self): return FakeState()
        def getChildCount(self): return len(self.children)
        def getChildAtIndex(self, index): return self.children[index]
        def queryComponent(self): return self
        def getExtents(self, _coord): return FakeRect()
        def queryAction(self): return self.action
        def queryEditableText(self): return self.editable

    save_button = FakeAccessible("Save", "push button")
    edit_box = FakeAccessible("Search", "text")
    frame = FakeAccessible("Current title", "frame", children=[save_button, edit_box])
    app = FakeAccessible("Example", "application", pid=123, children=[frame])
    desktop = FakeAccessible("desktop", "desktop", children=[app])
    fake = SimpleNamespace(Registry=SimpleNamespace(getDesktop=lambda index: desktop),
                           STATE_SHOWING="showing", STATE_ENABLED="enabled", DESKTOP_COORDS=0)
    monkeypatch.setitem(sys.modules, "pyatspi", fake)
    monkeypatch.setattr(desktop_context.platform, "system", lambda: "Linux")
    monkeypatch.setattr(desktop_context, "_current_window", lambda _wid: {
        "window_id": "1234", "title": "Current title", "pid": 123,
        "bounds": {"x": 0, "y": 0, "width": 500, "height": 400},
    })

    inspected = desktop_context.inspect_window("1234", "Current title", 123, True)
    assert inspected["elements_available"] is True
    assert inspected["accessibility_backend"] == "linux_atspi"
    assert any(item["name"] == "Save" for item in inspected["elements"])

    clicked = desktop_context.click_accessible("1234", "Current title", 123, {"name": "Save", "role": "push button"})
    assert clicked["clicked"] is True and save_button.action.activated is True
    typed = desktop_context.click_accessible("1234", "Current title", 123, {"name": "Search", "role": "text"}, set_text="query")
    assert typed["text_set"] is True and edit_box.editable.value == "query"


def test_ide_search_excludes_private_vendor_binary_and_large_files(tmp_path):
    workbench = DevelopmentWorkbench(tmp_path / "projects")
    workbench.create_project("demo", "web")
    project = workbench.root / "demo"
    (project / "src").mkdir()
    (project / "src" / "main.py").write_text("def target_function():\n    return 'NeedleValue'\n", encoding="utf-8")
    for folder in ("private", "node_modules", ".git", "credentials"):
        (project / folder).mkdir()
        (project / folder / "secret.txt").write_text("NeedleValue", encoding="utf-8")
    (project / "binary.dat").write_bytes(b"NeedleValue\x00binary")
    (project / "large.txt").write_text("NeedleValue" + ("x" * (512 * 1024)), encoding="utf-8")

    result = workbench.search_files("demo", "needlevalue")
    assert [(row["path"], row["line"]) for row in result["matches"]] == [("src/main.py", 2)]
    assert result["executed_project_code"] is False
    assert result["skipped_large_files"] >= 1


def test_ide_diff_detects_changed_baseline_and_does_not_write(tmp_path):
    workbench = DevelopmentWorkbench(tmp_path / "projects")
    workbench.create_project("demo", "web")
    file_path = workbench.root / "demo" / "hello.py"
    file_path.write_text("print('old')\n", encoding="utf-8")
    baseline = hashlib.sha256(file_path.read_bytes()).hexdigest()
    file_path.write_text("print('changed externally')\n", encoding="utf-8")
    before = file_path.read_bytes()
    result = workbench.diff_file("demo", "hello.py", "print('proposal')\n", baseline)
    assert result["expected_sha256_matches"] is False
    assert result["written"] is False and result["executed"] is False
    assert "proposal" in result["diff"]
    assert file_path.read_bytes() == before


def test_ide_syntax_validation_reports_supported_and_unsupported_formats(tmp_path):
    workbench = DevelopmentWorkbench(tmp_path / "projects")
    valid_python = workbench.validate_content("main.py", "def hello():\n    return 3\n")
    invalid_python = workbench.validate_content("main.py", "def hello(:\n    pass")
    valid_json = workbench.validate_content("data.json", '{"ok": true}')
    invalid_toml = workbench.validate_content("config.toml", "[broken\n")
    unsupported = workbench.validate_content("asset.bin", "raw content")
    assert valid_python["valid"] is True and valid_python["executed"] is False
    assert invalid_python["valid"] is False
    assert valid_json["valid"] is True
    assert invalid_toml["valid"] is False
    assert unsupported["valid"] is None and unsupported["supported"] is False


def test_v270_tools_are_registered_and_scoped_as_read_only():
    by_name = {item["name"]: item for item in TOOL_DEFINITIONS}
    for name in ("dev_project_search", "dev_file_diff", "dev_file_validate", "dev_device_agent_execute"):
        assert name in by_name
    assert "desktop.window.list" in by_name["dev_device_agent_execute"]["inputSchema"]["properties"]["action"]["enum"]
    assert "mobile.ui.inspect" in by_name["dev_device_agent_execute"]["inputSchema"]["properties"]["action"]["enum"]
    for name in ("dev_project_search", "dev_file_diff", "dev_file_validate"):
        allowed, _ = Policy().authorize(name, frozenset({"dev:read"}))
        assert allowed
    audit = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
    assert audit["healthy"] is True, audit["issues"][:5]


def test_v270_ui_has_shared_panel_theme_context_controls_and_ide_workflows():
    root = Path(__file__).resolve().parents[1]
    static = root / "src" / "nodo_edge" / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    js = app_script(static)
    css = (static / "workspace-v270.css").read_text(encoding="utf-8")
    sw = (static / "sw.js").read_text(encoding="utf-8")
    from nodo_edge import __version__
    assert css.strip() in (static / 'workspace-v216.bundle.css').read_text(encoding='utf-8')
    asset = f'workspace-v216.bundle.css?v={__version__}'
    assert asset in html and asset in sw
    for element_id in ("deviceWindowRefresh", "deviceWindowInspect", "deviceAndroidInspect", "deviceAdapterCatalog", "codeContentSearch", "codeShowDiff", "codeValidateFile"):
        assert f'id="{element_id}"' in html
    for function_name in ("searchCodeProjectContent", "previewCodeDiff", "validateCodeFile", "renderDeviceWindows", "renderDeviceAndroidNodes"):
        assert function_name in js
    assert "--n270-panel" in css and ".device-context-card" in css and ".nodo-code-diff-panel" in css
    assert ".skill-detail-body" in css and ".workflow-review" in css
