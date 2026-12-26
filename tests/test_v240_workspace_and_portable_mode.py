from __future__ import annotations

import os
from pathlib import Path

import pytest

from nodo_bootstrap import prepare_private_runtime, select_private_install_home
from nodo_edge import desktop_agent
from nodo_edge.tools import TOOL_DEFINITIONS
from release_files import app_script


def test_default_install_profile_migrates_into_protected_install_local_folder(tmp_path):
    root = tmp_path / "NODO"
    root.mkdir()
    xdg = tmp_path / "xdg"
    legacy = xdg / "NODO Edge"
    legacy.mkdir(parents=True)
    (legacy / "server.env").write_text("NODO_PUBLIC_MODE=0\n", encoding="utf-8")
    (legacy / "data").mkdir()
    (legacy / "data" / "admin.token").write_text("existing-private-token", encoding="utf-8")

    environment = {"XDG_DATA_HOME": str(xdg), "LOCALAPPDATA": str(xdg)}
    selected = select_private_install_home(root, environment)

    assert selected == root / ".nodo-private"
    assert environment["NODO_HOME_DIR"] == str(root / ".nodo-private")
    assert environment["NODO_PORTABLE_MODE"] == "1"
    assert (selected / "server.env").is_file()
    assert (selected / "data" / "admin.token").read_text(encoding="utf-8") == "existing-private-token"
    assert not legacy.exists()


def test_portable_layout_allows_only_exact_private_install_folder(tmp_path):
    root = tmp_path / "NODO"
    root.mkdir()
    portable = root / ".nodo-private"
    environment = {"NODO_PORTABLE_MODE": "1", "NODO_HOME_DIR": str(portable)}
    layout = prepare_private_runtime(root, environment)

    assert layout["home"] == portable
    assert layout["data"] == portable / "data"
    assert layout["projects"] == portable / "projects"
    assert layout["env_file"] == portable / "server.env"
    assert layout["data"].is_dir() and layout["projects"].is_dir()

    unsafe = root / "anything-else"
    with pytest.raises(RuntimeError, match="solo puede estar dentro de la instalación"):
        prepare_private_runtime(root, {"NODO_PORTABLE_MODE": "1", "NODO_HOME_DIR": str(unsafe)})


def test_portable_migration_refuses_two_nonempty_profiles(tmp_path):
    root = tmp_path / "NODO"
    root.mkdir()
    xdg = tmp_path / "xdg"
    legacy = xdg / "NODO Edge"
    legacy.mkdir(parents=True)
    (legacy / "old-token").write_text("old", encoding="utf-8")
    portable = root / ".nodo-private"
    portable.mkdir()
    (portable / "new-token").write_text("new", encoding="utf-8")
    with pytest.raises(RuntimeError, match="No se fusionarán automáticamente"):
        select_private_install_home(root, {"XDG_DATA_HOME": str(xdg), "LOCALAPPDATA": str(xdg)})
    assert (legacy / "old-token").is_file()
    assert (portable / "new-token").is_file()


def test_installed_app_discovery_requires_local_opt_in_and_per_action_confirmation(monkeypatch):
    monkeypatch.setattr(desktop_agent, "_discover_installed_apps", lambda limit=500: [{"app_id": "sample", "name": "Sample"}])
    with pytest.raises(PermissionError, match="disabled"):
        desktop_agent._execute("desktop.apps.installed", {}, True, {"enable_app_discovery": False})
    with pytest.raises(PermissionError, match="confirmation"):
        desktop_agent._execute("desktop.apps.installed", {}, False, {"enable_app_discovery": True})
    result = desktop_agent._execute("desktop.apps.installed", {}, True, {"enable_app_discovery": True})
    assert result["total"] == 1
    assert result["apps"][0]["app_id"] == "sample"
    assert "No application was launched" in result["note"]


@pytest.mark.skipif(os.name == "nt", reason="Lee entradas .desktop y rutas de Linux.")
def test_linux_installed_app_scanner_reads_desktop_entry_without_executing_it(tmp_path, monkeypatch):
    home = tmp_path / "home"
    apps = home / ".local" / "share" / "applications"
    apps.mkdir(parents=True)
    entry = apps / "nodo-test-sample.desktop"
    entry.write_text(
        "[Desktop Entry]\nType=Application\nName=NODO Test Sample\nExec=/bin/echo --test %U\nVersion=1.2\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(desktop_agent.platform, "system", lambda: "Linux")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))

    rows = desktop_agent._discover_installed_apps()
    match = next(item for item in rows if item["name"] == "NODO Test Sample")
    assert match["app_id"] == "nodo-test-sample"
    assert match["executable_name"] == "echo"
    assert match["version"] == "1.2"


def test_ui_release_includes_compact_workspaces_scroll_fix_and_plugin_catalog():
    root = Path(__file__).resolve().parents[1]
    static = root / "src" / "nodo_edge" / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    css_source = (static / "workspace-polish-v240.css").read_text(encoding="utf-8")
    css_bundle = (static / "workspace-v216.bundle.css").read_text(encoding="utf-8")
    sw = (static / "sw.js").read_text(encoding="utf-8")
    from nodo_edge import __version__
    assert f'workspace-v216.bundle.css?v={__version__}' in html
    assert f'workspace-v216.bundle.css?v={__version__}' in sw
    assert '/* ===== workspace-polish-v240.css ===== */' in css_bundle
    assert 'workspace-polish-v240.css?v=' not in html
    assert 'data-workspace-mode="chat"' in html and 'data-workspace-mode="code"' in html
    assert 'id="toolCatalogSearch"' in html and 'data-tool-filter="favorites"' in html
    assert '«Agregar» crea un acceso rápido' in html and '>En mi espacio</button>' in html
    app_js_catalog = app_script(static)
    assert 'data-tool-fav=' in app_js_catalog and 'tool-item-more' in app_js_catalog and 'Copiar ID MCP' in app_js_catalog
    assert 'class="topbar-more"' in html and 'id="refreshBtn"' in html
    assert 'overflow-y: auto !important' in css_source and 'overflow-y: auto !important' in css_bundle
    assert 'minmax(0, 1fr)' in css_source and 'minmax(0, 1fr)' in css_bundle
    assert 'overscroll-behavior-y: auto' in css_source and 'overscroll-behavior-y: auto' in css_bundle
    assert '.topbar-more-panel' in css_source and '.topbar-more-panel' in css_bundle
    app_js = app_script(static)
    assert "target.closest('input, textarea, select, [contenteditable=\"true\"]')" in app_js
    app_js = app_script(static)
    assert "topbarMoreMenu.open = false" in app_js and "event.key === \'Escape\'" in app_js
    assert 'workspace-v216.bundle.css' in sw and 'workspace-polish-v240.css' not in sw


def test_device_agent_discovery_is_declared_in_mcp_config_schema():
    config = next(item for item in TOOL_DEFINITIONS if item.get("name") == "dev_device_agent_configure")
    execute = next(item for item in TOOL_DEFINITIONS if item.get("name") == "dev_device_agent_execute")
    assert "enable_app_discovery" in config["inputSchema"]["properties"]
    assert "desktop.apps.installed" in execute["inputSchema"]["properties"]["action"]["enum"]
