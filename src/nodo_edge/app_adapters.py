"""Bounded, explicit launch adapters for common desktop applications.

These adapters open an existing user-selected project or document. They do not
claim deep semantic control of the target application; that requires its own
plugin/API/MCP connection. Every launch must pass the device-agent approval queue.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


ADAPTERS: dict[str, dict[str, Any]] = {
    "vscode": {"name": "Visual Studio Code", "category": "code", "commands": {"Windows": ("Code.exe", "code.exe"), "Linux": ("code", "code-oss"), "Darwin": ("code",)}, "version_args": ("--version",), "mode": "file_or_directory", "integration_options": ("cli", "workspace")},
    "vscodium": {"name": "VSCodium", "category": "code", "commands": {"Windows": ("VSCodium.exe", "codium.exe"), "Linux": ("codium",), "Darwin": ("codium",)}, "version_args": ("--version",), "mode": "file_or_directory", "integration_options": ("cli", "workspace")},
    "cursor": {"name": "Cursor", "category": "code", "commands": {"Windows": ("Cursor.exe",), "Linux": ("cursor",), "Darwin": ("Cursor",)}, "version_args": ("--version",), "mode": "file_or_directory", "integration_options": ("cli", "workspace")},
    "blender": {"name": "Blender", "category": "3d", "commands": {"Windows": ("blender.exe",), "Linux": ("blender",), "Darwin": ("blender",)}, "version_args": ("--version",), "mode": "blend", "integration_options": ("native_bridge", "project_open")},
    "godot": {"name": "Godot", "category": "game-dev", "commands": {"Windows": ("godot.exe", "godot4.exe"), "Linux": ("godot", "godot4"), "Darwin": ("godot",)}, "version_args": ("--version",), "mode": "godot_project", "integration_options": ("cli", "project_open")},
    "krita": {"name": "Krita", "category": "2d-art", "commands": {"Windows": ("krita.exe",), "Linux": ("krita",), "Darwin": ("krita",)}, "version_args": ("--version",), "mode": "document", "integration_options": ("document_open", "desktop_ui")},
    "gimp": {"name": "GIMP", "category": "2d-art", "commands": {"Windows": ("gimp.exe",), "Linux": ("gimp",), "Darwin": ("gimp",)}, "version_args": ("--version",), "mode": "document", "integration_options": ("batch_cli", "document_open")},
    "inkscape": {"name": "Inkscape", "category": "2d-art", "commands": {"Windows": ("inkscape.exe",), "Linux": ("inkscape",), "Darwin": ("inkscape",)}, "version_args": ("--version",), "mode": "document", "integration_options": ("cli", "extensions")},
    "libreoffice": {"name": "LibreOffice", "category": "office", "commands": {"Windows": ("soffice.exe",), "Linux": ("libreoffice", "soffice"), "Darwin": ("soffice",)}, "version_args": ("--version",), "mode": "document", "integration_options": ("uno_api", "document_open")},
    "qgis": {"name": "QGIS", "category": "gis", "commands": {"Windows": ("qgis.exe", "qgis-bin.exe"), "Linux": ("qgis",), "Darwin": ("qgis",)}, "version_args": ("--version",), "mode": "qgis_project", "integration_options": ("python_plugin", "project_open")},
    "chrome": {"name": "Google Chrome", "category": "browser", "commands": {"Windows": ("chrome.exe",), "Linux": ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"), "Darwin": ("Google Chrome",)}, "version_args": ("--version",), "mode": "url", "integration_options": ("cdp_loopback", "browser_extension")},
    "firefox": {"name": "Firefox", "category": "browser", "commands": {"Windows": ("firefox.exe",), "Linux": ("firefox",), "Darwin": ("Firefox",)}, "version_args": ("--version",), "mode": "url", "integration_options": ("webextension", "webdriver")},
    "edge": {"name": "Microsoft Edge", "category": "browser", "commands": {"Windows": ("msedge.exe",), "Linux": ("microsoft-edge", "microsoft-edge-stable"), "Darwin": ("Microsoft Edge",)}, "version_args": ("--version",), "mode": "url", "integration_options": ("cdp_loopback", "browser_extension")},
    "android-studio": {"name": "Android Studio", "category": "mobile-dev", "commands": {"Windows": ("studio64.exe",), "Linux": ("studio",), "Darwin": ("studio",)}, "version_args": ("--version",), "mode": "android_project", "integration_options": ("gradle", "adb", "ide_plugin")},
    "obs-studio": {"name": "OBS Studio", "category": "video-production", "commands": {"Windows": ("obs64.exe", "obs.exe"), "Linux": ("obs",), "Darwin": ("OBS",)}, "version_args": ("--version",), "mode": "launch", "integration_options": ("obs-websocket-plugin", "scene-collections", "desktop_ui")},
    "audacity": {"name": "Audacity", "category": "audio-production", "commands": {"Windows": ("audacity.exe",), "Linux": ("audacity",), "Darwin": ("Audacity",)}, "version_args": ("--version",), "mode": "audio_document", "integration_options": ("macro-system", "scripting-module", "desktop_ui")},
    "jupyterlab": {"name": "JupyterLab", "category": "data-science", "commands": {"Windows": ("jupyter-lab.exe", "jupyter.exe"), "Linux": ("jupyter-lab", "jupyter"), "Darwin": ("jupyter-lab", "jupyter")}, "version_args": ("--version",), "mode": "notebook", "integration_options": ("cli", "notebook_server")},
}


def _resolve(app_id: str, system: str | None = None) -> str | None:
    row = ADAPTERS.get(app_id)
    if not row:
        return None
    os_name = system or __import__("platform").system()
    for candidate in row["commands"].get(os_name, ()):
        resolved = shutil.which(candidate)
        if resolved:
            return str(Path(resolved).resolve())
    return None


def adapter_catalog(system: str | None = None) -> dict[str, Any]:
    os_name = system or __import__("platform").system()
    items = []
    for app_id, row in ADAPTERS.items():
        supported = os_name in row["commands"]
        executable = _resolve(app_id, os_name) if supported else None
        items.append({"app_id": app_id, "name": row["name"], "category": row["category"],
                      "platform_supported": supported, "installed": bool(executable),
                      "executable_name": Path(executable).name if executable else None,
                      "launch_mode": row["mode"], "integration_options": list(row["integration_options"]),
                      "integration_options_status": "suggested_only_not_enabled_by_adapter",
                      "semantic_control": "requires_app_plugin_api_or_mcp"})
    return {"platform": os_name, "items": items, "total": len(items),
            "note": "Installed means an allowlisted native executable was found in PATH. Deep application control still requires that app's own adapter/plugin/API/MCP."}


def inspect_adapter(app_id: str) -> dict[str, Any]:
    row = ADAPTERS.get(app_id)
    if not row:
        raise ValueError("No existe un adaptador de lanzamiento para esa aplicación.")
    executable = _resolve(app_id)
    if not executable:
        return {"app_id": app_id, "name": row["name"], "installed": False,
                "platform_supported": __import__("platform").system() in row["commands"],
                "message": "No se encontró un ejecutable nativo permitido en PATH. No se intentó abrir la aplicación."}
    version = ""
    error = ""
    try:
        completed = subprocess.run([executable, *row["version_args"]], shell=False,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=8, check=False,
                                   close_fds=(os.name != "nt"))
        version = completed.stdout[:4096].decode("utf-8", errors="replace").strip()[:700]
        if completed.returncode not in (0, 1):
            error = f"version_probe_exit_{completed.returncode}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        error = type(exc).__name__
    return {"app_id": app_id, "name": row["name"], "installed": True,
            "executable_name": Path(executable).name, "version_output": version,
            "version_probe_error": error or None, "semantic_control": "not_claimed",
            "integration_options": list(row["integration_options"]),
            "integration_options_status": "suggested_only_not_enabled_by_adapter"}


def build_open_argv(app_id: str, target: str) -> list[str]:
    row = ADAPTERS.get(app_id)
    if not row:
        raise ValueError("No existe un adaptador para esa aplicación.")
    executable = _resolve(app_id)
    if not executable:
        raise FileNotFoundError(f"No se encontró {row['name']} en PATH para este sistema.")
    mode = row["mode"]
    if mode == "launch":
        if target not in (None, ""):
            raise ValueError("Este adaptador solo permite abrir la aplicación, sin ruta de destino.")
        return [executable]
    if not isinstance(target, str) or not target.strip() or len(target) > 2048 or "\x00" in target:
        raise ValueError("target debe ser una ruta o URL válida de hasta 2048 caracteres.")
    if mode == "url":
        parsed = urlsplit(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Solo se permiten URLs HTTP/HTTPS públicas, sin credenciales embebidas.")
        if any(ord(char) < 32 for char in target):
            raise ValueError("La URL contiene caracteres de control.")
        if app_id == "firefox":
            return [executable, "-new-window", target]
        return [executable, "--new-window", target]

    requested = Path(target).expanduser()
    if not requested.is_absolute() or requested.is_symlink() or not requested.exists():
        raise ValueError("Seleccioná una ruta absoluta existente y sin enlace simbólico.")
    resolved = requested.resolve(strict=True)
    if resolved != requested:
        # A normalized absolute path is accepted, but symlink traversal is not.
        for part in (requested, *requested.parents):
            if part.is_symlink():
                raise ValueError("No se admiten rutas que atraviesen enlaces simbólicos.")
    if mode == "file_or_directory":
        if not (resolved.is_file() or resolved.is_dir()):
            raise ValueError("VS Code necesita un archivo o directorio existente.")
        return [executable, "--reuse-window", str(resolved)]
    if mode == "blend":
        if not resolved.is_file() or resolved.suffix.casefold() != ".blend":
            raise ValueError("Blender necesita un archivo .blend existente.")
        return [executable, str(resolved)]
    if mode == "godot_project":
        if not resolved.is_dir() or not (resolved / "project.godot").is_file():
            raise ValueError("Godot necesita la carpeta de un proyecto con project.godot.")
        return [executable, "--editor", "--path", str(resolved)]
    if mode == "android_project":
        if not resolved.is_dir() or not any((resolved / name).is_file() for name in ("settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts")):
            raise ValueError("Android Studio necesita una carpeta que contenga un archivo Gradle de proyecto.")
        return [executable, str(resolved)]
    if mode == "qgis_project":
        if not resolved.is_file() or resolved.suffix.casefold() not in {".qgs", ".qgz"}:
            raise ValueError("QGIS necesita un proyecto .qgs o .qgz existente.")
        return [executable, str(resolved)]
    if mode == "document":
        if not resolved.is_file():
            raise ValueError("La aplicación necesita un archivo de documento existente.")
        return [executable, str(resolved)]
    if mode == "audio_document":
        if not resolved.is_file() or resolved.suffix.casefold() not in {".wav", ".mp3", ".flac", ".ogg", ".aiff", ".aif"}:
            raise ValueError("Audacity necesita un archivo de audio compatible existente.")
        return [executable, str(resolved)]
    if mode == "notebook":
        if not resolved.is_file() or resolved.suffix.casefold() != ".ipynb":
            raise ValueError("JupyterLab necesita un notebook .ipynb existente.")
        return [executable, str(resolved)]
    raise ValueError("Modo de adaptador no implementado.")
