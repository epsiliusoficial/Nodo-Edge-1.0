"""Optional local desktop/Android companion agent.

Binds only to 127.0.0.1 and accepts typed JSON actions. Sensitive operations
are queued until the local owner approves the exact request. An opt-in native
process runner uses argv with shell=False, current-user privileges, a short
execution timeout and bounded output; it is not a privilege-escalation path.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import hmac
import json
import os
import platform
import re
import shutil
import subprocess
import threading
import shlex
import signal
import time
import uuid
import tempfile
from datetime import datetime, timezone
import plistlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .device_bridge import _config_path
from .apps_catalog import APP_CATALOG, get_app
from .app_adapters import adapter_catalog, build_open_argv, inspect_adapter
from . import desktop_context

AGENT_VERSION = "1.5.0"
MAX_BODY = 64 * 1024
MAX_IMAGE = 2_800_000
APPROVAL_TTL_SECONDS = 180
APPROVAL_LOCK = threading.RLock()
APPROVALS: dict[str, dict[str, Any]] = {}
APPROVAL_AUDIT_LOCK = threading.RLock()
APPROVAL_AUDIT_MAX_BYTES = 8 * 1024 * 1024
APPROVAL_REQUIRED_ACTIONS = frozenset({
    "desktop.apps.list", "desktop.apps.installed", "desktop.screen.capture", "desktop.app.launch",
    "desktop.adapter.inspect", "desktop.adapter.open",
    "desktop.window.list", "desktop.window.inspect", "desktop.window.focus", "desktop.window.click",
    "desktop.ui.click", "desktop.ui.set_text",
    "desktop.input.move", "desktop.input.click", "desktop.input.double_click", "desktop.input.drag", "desktop.input.type",
    "desktop.input.press", "desktop.input.scroll", "desktop.input.hotkey", "desktop.command.run",
    "mobile.adb.devices", "mobile.apps.list", "mobile.app.launch", "mobile.input.tap", "mobile.input.swipe",
    "mobile.input.type", "mobile.input.press", "mobile.screen.capture", "mobile.device.info",
    "mobile.screen.info", "mobile.ui.inspect", "mobile.ui.click", "mobile.ui.set_text",
})

def _hotkey_is_blocked(keys: set[str]) -> bool:
    """Reject system shortcuts that escape the focused application."""
    if keys & {"win", "meta"}:
        return True
    if keys & {"cmd", "command"} and not keys <= {"cmd", "command", "shift", "a", "c", "f", "s", "v", "x", "z"}:
        return True
    if {"ctrl", "alt"} <= keys and keys & ({"delete", "backspace", "t"} | {f"f{i}" for i in range(1, 13)}):
        return True
    if {"ctrl", "shift", "escape"} <= keys or ("ctrl" in keys and "escape" in keys):
        return True
    return "alt" in keys and bool(keys & {"f2", "f4", "space", "escape", "tab"})


# Exact, static launcher aliases. Arguments are not accepted from remote callers.
_LAUNCHERS = {
    "blender": {"Windows": ["blender.exe"], "Linux": ["blender"], "Darwin": ["blender"]},
    "vscode": {"Windows": ["code.cmd", "code.exe"], "Linux": ["code"], "Darwin": ["code"]},
    "vscodium": {"Windows": ["codium.cmd", "codium.exe"], "Linux": ["codium"], "Darwin": ["codium"]},
    "cursor": {"Windows": ["cursor.cmd", "cursor.exe"], "Linux": ["cursor"], "Darwin": ["cursor"]},
    "godot": {"Windows": ["godot.exe", "godot4.exe"], "Linux": ["godot", "godot4"], "Darwin": ["godot"]},
    "krita": {"Windows": ["krita.exe"], "Linux": ["krita"], "Darwin": ["krita"]},
    "gimp": {"Windows": ["gimp.exe"], "Linux": ["gimp"], "Darwin": ["gimp"]},
    "inkscape": {"Windows": ["inkscape.exe"], "Linux": ["inkscape"], "Darwin": ["inkscape"]},
    "obs-studio": {"Windows": ["obs64.exe", "obs.exe"], "Linux": ["obs"], "Darwin": ["OBS"]},
    "libreoffice": {"Windows": ["soffice.exe"], "Linux": ["libreoffice", "soffice"], "Darwin": ["soffice"]},
    "chrome": {"Windows": ["chrome.exe"], "Linux": ["google-chrome", "chromium", "chromium-browser"], "Darwin": ["Google Chrome"]},
    "firefox": {"Windows": ["firefox.exe"], "Linux": ["firefox"], "Darwin": ["firefox"]},
    "edge": {"Windows": ["msedge.exe"], "Linux": ["microsoft-edge"], "Darwin": ["Microsoft Edge"]},
    "audacity": {"Windows": ["audacity.exe"], "Linux": ["audacity"], "Darwin": ["Audacity"]},
    "qgis": {"Windows": ["qgis-bin.exe", "qgis.exe"], "Linux": ["qgis"], "Darwin": ["QGIS"]},
    "jupyterlab": {"Windows": ["jupyter-lab.exe", "jupyter.exe"], "Linux": ["jupyter-lab", "jupyter"], "Darwin": ["jupyter-lab", "jupyter"]},
}
_SAFE_ANDROID_KEYS = {"BACK": "4", "HOME": "3", "ENTER": "66", "TAB": "61", "ESC": "111", "SPACE": "62", "DPAD_UP": "19", "DPAD_DOWN": "20", "DPAD_LEFT": "21", "DPAD_RIGHT": "22"}
_SERIAL = re.compile(r"^[A-Za-z0-9._:-]{1,100}$")
_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+){1,15}$")


def _config() -> dict[str, Any]:
    path = _config_path()
    if not path.is_file() or path.is_symlink():
        raise RuntimeError("Device agent configuration is missing or unsafe.")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "nodo.device-agent-config.v1" or data.get("host") != "127.0.0.1":
        raise RuntimeError("Device agent must use the loopback-only configuration.")
    if not isinstance(data.get("token"), str) or len(data["token"]) < 40:
        raise RuntimeError("Device agent bearer token is invalid.")
    return data


def _capabilities(config: dict[str, Any]) -> list[str]:
    values = ["desktop.apps.list", "catalog.apps", "desktop.adapters.catalog"]
    if config.get("enable_app_launch"):
        values.extend(["desktop.app.launch", "desktop.adapter.inspect", "desktop.adapter.open"])
    if config.get("enable_command_execution"):
        values.append("desktop.command.run")
    if config.get("enable_app_discovery"):
        values.append("desktop.apps.installed")
    if config.get("enable_gui_control"):
        system = platform.system()
        if system == "Windows" or (system == "Linux" and (shutil.which("wmctrl") or shutil.which("xdotool"))):
            values.extend(["desktop.window.list", "desktop.window.inspect", "desktop.window.focus"])
        if system == "Linux" and shutil.which("xdotool"):
            values.append("desktop.window.click")
        elif system == "Windows" and importlib.util.find_spec("pyautogui") is not None:
            values.append("desktop.window.click")
        if system == "Windows" and importlib.util.find_spec("pywinauto") is not None:
            values.extend(["desktop.ui.click", "desktop.ui.set_text"])
        elif system == "Linux" and (shutil.which("wmctrl") or shutil.which("xdotool")) and importlib.util.find_spec("pyatspi") is not None:
            values.extend(["desktop.ui.click", "desktop.ui.set_text"])
        if importlib.util.find_spec("pyautogui") is not None:
            # A package may be installed on a headless host; runtime calls still
            # check that the graphical session is reachable.
            values.append("desktop.screen.capture")
            values.extend(["desktop.input.move", "desktop.input.click", "desktop.input.double_click", "desktop.input.drag", "desktop.input.type", "desktop.input.press", "desktop.input.scroll", "desktop.input.hotkey"])
    if config.get("enable_mobile_control") and shutil.which("adb"):
        values.extend(["mobile.adb.devices", "mobile.apps.list", "mobile.app.launch", "mobile.input.tap", "mobile.input.swipe", "mobile.input.type", "mobile.input.press", "mobile.screen.capture", "mobile.device.info", "mobile.screen.info", "mobile.ui.inspect", "mobile.ui.click", "mobile.ui.set_text"])
    return values


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run_fixed(argv: list[str], timeout: float = 12.0, max_output: int = 1024 * 1024) -> subprocess.CompletedProcess:
    completed = subprocess.run(argv, shell=False, capture_output=True, timeout=timeout, check=False)
    if len(completed.stdout) > max_output or len(completed.stderr) > 16_384:
        raise RuntimeError("System command output exceeded the safety limit.")
    return completed


def _processes() -> list[dict[str, Any]]:
    try:
        import psutil  # optional dependency
        rows = []
        for item in psutil.process_iter(["pid", "name"]):
            try:
                rows.append({"pid": int(item.info["pid"]), "name": str(item.info.get("name") or "")[:160]})
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return rows[:200]
    except ImportError:
        if os.name == "nt":
            result = _run_fixed(["tasklist", "/fo", "csv", "/nh"], timeout=8.0, max_output=512 * 1024)
        else:
            result = _run_fixed(["ps", "-eo", "pid=,comm="], timeout=8.0, max_output=512 * 1024)
        rows = []
        for line in result.stdout.decode("utf-8", errors="replace").splitlines()[:200]:
            rows.append({"name": line.strip()[:160]})
        return rows


def _adb(*args: str, timeout: float = 15.0, max_output: int = MAX_IMAGE + 16_384) -> bytes:
    binary = shutil.which("adb")
    if not binary:
        raise RuntimeError("Android Debug Bridge (adb) is not installed or not in PATH.")
    result = _run_fixed([binary, *args], timeout=timeout, max_output=max_output)
    if result.returncode != 0:
        err = result.stderr.decode("utf-8", errors="replace")[:600]
        raise RuntimeError(f"adb operation failed: {err or 'non-zero exit'}")
    return result.stdout


def _check_serial(serial: Any) -> str:
    if not isinstance(serial, str) or not _SERIAL.fullmatch(serial):
        raise ValueError("A valid serial from mobile.adb.devices is required.")
    rows = _adb("devices") .decode("utf-8", errors="replace").splitlines()[1:]
    states = {parts[0]: parts[1] for line in rows if len(parts := line.split()) >= 2}
    if states.get(serial) != "device":
        raise ValueError("Device is not authorized/connected. Pair it manually in Android Developer options first.")
    return serial


def _app_slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", value.casefold()).strip("-")[:48]
    return slug if slug and slug[0].isalpha() else ("app-" + slug)[:48]


def _discover_installed_apps(limit: int = 500) -> list[dict[str, Any]]:
    """Enumerate installed app launch targets without launching or executing them."""
    rows: dict[str, dict[str, Any]] = {}
    current = platform.system()

    def add(name: str, executable: Path, source: str, version: str = "") -> None:
        if len(rows) >= limit or not name.strip() or executable.is_symlink() or not executable.is_file():
            return
        try:
            resolved = executable.resolve(strict=True)
        except OSError:
            return
        if current != "Windows" and not os.access(resolved, os.X_OK):
            return
        key = _app_slug(name)
        # Keep one deterministic candidate per app ID; never execute it here.
        rows.setdefault(key, {
            "app_id": key, "name": name.strip()[:120], "version": version[:60],
            "executable_name": resolved.name[:160], "executable_path": str(resolved),
            "source": source[:40],
        })

    if current == "Windows":
        try:
            import winreg  # type: ignore[import-not-found]
            roots = (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE)
            views = [getattr(winreg, "KEY_WOW64_64KEY", 0), getattr(winreg, "KEY_WOW64_32KEY", 0)]
            uninstall = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
            for hive in roots:
                for view in views:
                    try:
                        root_key = winreg.OpenKey(hive, uninstall, 0, winreg.KEY_READ | view)
                    except OSError:
                        continue
                    with root_key:
                        for index in range(min(winreg.QueryInfoKey(root_key)[0], 4000)):
                            try:
                                with winreg.OpenKey(root_key, winreg.EnumKey(root_key, index), 0, winreg.KEY_READ) as key:
                                    values = {}
                                    for field in ("DisplayName", "DisplayVersion", "DisplayIcon", "InstallLocation"):
                                        try: values[field] = winreg.QueryValueEx(key, field)[0]
                                        except OSError: pass
                                name = str(values.get("DisplayName") or "").strip()
                                if not name: continue
                                raw = str(values.get("DisplayIcon") or "")
                                raw = raw.split(",", 1)[0].strip().strip('"')
                                candidate = Path(raw) if raw else Path(str(values.get("InstallLocation") or ""))
                                if candidate.is_dir():
                                    # Use only the exact main executable hint from the registry;
                                    # do not recursively search or guess a launcher.
                                    continue
                                add(name, candidate, "windows-registry", str(values.get("DisplayVersion") or ""))
                            except (OSError, ValueError, TypeError):
                                continue
        except ImportError:
            pass
    elif current == "Darwin":
        for directory in (Path("/Applications"), Path.home() / "Applications"):
            if not directory.is_dir() or directory.is_symlink(): continue
            try: bundles = sorted(directory.glob("*.app"), key=lambda path: path.name.casefold())
            except OSError: continue
            for bundle in bundles:
                if bundle.is_symlink() or not bundle.is_dir(): continue
                info = bundle / "Contents" / "Info.plist"
                if info.is_symlink() or not info.is_file(): continue
                try:
                    payload = plistlib.loads(info.read_bytes())
                    name = str(payload.get("CFBundleDisplayName") or payload.get("CFBundleName") or bundle.stem)
                    executable_name = str(payload.get("CFBundleExecutable") or "")
                    executable = bundle / "Contents" / "MacOS" / executable_name
                    add(name, executable, "macos-app-bundle", str(payload.get("CFBundleShortVersionString") or ""))
                except (OSError, ValueError, TypeError):
                    continue
    else:
        directories = [Path("/usr/share/applications"), Path("/usr/local/share/applications"), Path.home() / ".local/share/applications"]
        for directory in directories:
            if not directory.is_dir() or directory.is_symlink(): continue
            try: entries = sorted(directory.glob("*.desktop"), key=lambda path: path.name.casefold())
            except OSError: continue
            for entry in entries:
                if entry.is_symlink() or not entry.is_file(): continue
                try: content = entry.read_text(encoding="utf-8", errors="replace")
                except OSError: continue
                fields = {}
                for line in content.splitlines():
                    if "=" in line and not line.lstrip().startswith("#"):
                        key, value = line.split("=", 1)
                        if key in {"Name", "Exec", "Version", "NoDisplay", "Hidden", "Type"}:
                            fields.setdefault(key, value.strip())
                if fields.get("Type") not in {"Application", ""} or fields.get("NoDisplay", "false").casefold() == "true" or fields.get("Hidden", "false").casefold() == "true":
                    continue
                try: argv = shlex.split(fields.get("Exec", ""), posix=True)
                except ValueError: continue
                argv = [part for part in argv if not part.startswith("%")]
                if not argv: continue
                launcher = shutil.which(argv[0]) if not Path(argv[0]).is_absolute() else argv[0]
                if launcher: add(fields.get("Name", entry.stem), Path(launcher), "freedesktop-desktop", fields.get("Version", ""))
    return sorted(rows.values(), key=lambda item: item["name"].casefold())[:limit]


def _capture_desktop() -> dict[str, Any]:
    try:
        import pyautogui  # optional dependency
    except ImportError as exc:
        raise RuntimeError("Desktop screenshot needs the optional pyautogui and Pillow packages.") from exc
    image = pyautogui.screenshot()
    image.thumbnail((1600, 1000))
    from io import BytesIO
    out = BytesIO()
    image.save(out, format="PNG", optimize=True)
    raw = out.getvalue()
    if len(raw) > MAX_IMAGE:
        raise RuntimeError("Screenshot exceeds the image size limit.")
    return {"screenshot_mime_type": "image/png", "screenshot_base64": base64.b64encode(raw).decode("ascii"),
            "width": image.width, "height": image.height, "sha256": hashlib.sha256(raw).hexdigest()}


def _mobile_ui_dump(serial: str) -> bytes:
    """Capture a short-lived UIAutomator hierarchy and remove it in all cases."""
    import secrets as _secrets
    remote_path = f"/sdcard/.nodo-ui-{_secrets.token_hex(10)}.xml"
    try:
        _adb("-s", serial, "shell", "uiautomator", "dump", "--compressed", remote_path, timeout=30.0, max_output=64 * 1024)
        raw = _adb("-s", serial, "exec-out", "cat", remote_path, timeout=12.0, max_output=1024 * 1024)
        if not raw or len(raw) > 1024 * 1024 or b"<hierarchy" not in raw[:4096]:
            raise RuntimeError("UIAutomator no devolvió una jerarquía XML válida o superó 1 MiB.")
        return raw
    finally:
        try:
            _adb("-s", serial, "shell", "rm", "-f", remote_path, timeout=5.0, max_output=16_384)
        except Exception:
            # The path is a unique NODO-owned temporary file; a failed cleanup
            # is reported by the main action only if the hierarchy itself failed.
            pass


def _mobile_ui_nodes(raw: bytes) -> list[dict[str, Any]]:
    import xml.etree.ElementTree as ET
    import re as _re
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise RuntimeError("Android devolvió XML de accesibilidad malformado.") from exc
    nodes: list[dict[str, Any]] = []
    pattern = _re.compile(r"^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$")
    for node in root.iter("node"):
        if len(nodes) >= 120:
            break
        bounds_raw = str(node.attrib.get("bounds", ""))
        match = pattern.match(bounds_raw)
        bounds = None
        if match:
            left, top, right, bottom = (int(value) for value in match.groups())
            if right >= left and bottom >= top and right <= 20000 and bottom <= 20000:
                bounds = {"left": left, "top": top, "right": right, "bottom": bottom,
                          "center_x": (left + right) // 2, "center_y": (top + bottom) // 2}
        nodes.append({"text": str(node.attrib.get("text", ""))[:180],
                      "content_desc": str(node.attrib.get("content-desc", ""))[:180],
                      "resource_id": str(node.attrib.get("resource-id", ""))[:200],
                      "class": str(node.attrib.get("class", ""))[:160],
                      "bounds": bounds, "clickable": node.attrib.get("clickable") == "true",
                      "enabled": node.attrib.get("enabled") == "true",
                      "focusable": node.attrib.get("focusable") == "true",
                      "editable": node.attrib.get("editable") == "true" or str(node.attrib.get("class", "")).endswith("EditText")})
    return nodes


def _select_mobile_node(nodes: list[dict[str, Any]], selector: dict[str, Any]) -> dict[str, Any]:
    allowed = {"resource_id", "text", "content_desc"}
    keys = {key: value for key, value in selector.items() if key in allowed and isinstance(value, str) and value}
    if not keys or len(keys) != len(selector):
        raise ValueError("selector debe contener resource_id, text o content_desc como texto no vacío.")
    matches = [node for node in nodes if node.get("bounds") and node.get("enabled") and
               all(node.get(key) == value for key, value in keys.items())]
    if len(matches) != 1:
        raise RuntimeError(f"El selector Android debe coincidir con un único elemento habilitado; coincidencias: {len(matches)}.")
    return matches[0]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean_approval_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    """Bound approval data and redact obvious credentials before it reaches the UI."""
    raw = json.dumps(arguments, ensure_ascii=False, allow_nan=False)
    if len(raw.encode("utf-8")) > 48 * 1024:
        raise ValueError("Approval arguments exceed 48 KiB.")
    def clean(value: Any, key: str = "") -> Any:
        lowered = key.casefold()
        if any(part in lowered for part in ("password", "passwd", "secret", "token", "authorization", "api_key", "apikey")):
            return "[REDACTED]"
        if isinstance(value, dict):
            return {str(k)[:80]: clean(v, str(k)) for k, v in list(value.items())[:80]}
        if isinstance(value, list):
            return [clean(item, key) for item in value[:100]]
        if isinstance(value, str):
            return value[:8000]
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return str(value)[:500]
    return clean(arguments)


def _approval_audit_path() -> Path:
    """Private append-only audit file beside the local companion config."""
    return _config_path().parent / "device_agent_approval_audit.jsonl"


def _append_approval_audit(approval_id: str, action: str, status: str, note: str = "") -> dict[str, Any]:
    """Append a hash-chained metadata-only event; never persist action arguments."""
    if not re.fullmatch(r"apr_[0-9a-f]{32}", approval_id):
        raise ValueError("Invalid approval identifier for audit.")
    if status not in {"pending", "executing", "completed", "denied", "expired", "failed"}:
        raise ValueError("Invalid approval audit status.")
    path = _approval_audit_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with APPROVAL_AUDIT_LOCK:
        if path.exists() and (path.is_symlink() or not path.is_file() or path.stat().st_size > APPROVAL_AUDIT_MAX_BYTES):
            raise RuntimeError("Approval audit file is unsafe or exceeds its size limit.")
        previous = "0" * 64
        if path.exists() and path.stat().st_size:
            with path.open("rb") as stream:
                stream.seek(max(0, path.stat().st_size - 8192))
                tail = stream.read().splitlines()
            if tail:
                try:
                    last = json.loads(tail[-1].decode("utf-8"))
                    previous = str(last.get("event_hash", ""))
                except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
                    raise RuntimeError("Approval audit chain is malformed; refusing to append.")
                if not re.fullmatch(r"[0-9a-f]{64}", previous):
                    raise RuntimeError("Approval audit chain is invalid; refusing to append.")
        event = {"timestamp": _utc_now(), "approval_id": approval_id, "action": action[:100],
                 "status": status, "note": note[:240], "previous_hash": previous}
        canonical = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        event["event_hash"] = hashlib.sha256(canonical).hexdigest()
        line = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
        if path.exists() and path.stat().st_size + len(line) > APPROVAL_AUDIT_MAX_BYTES:
            raise RuntimeError("Approval audit reached its storage limit; archive it before accepting new actions.")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "ab", closefd=False) as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(fd)
        return event


def verify_approval_audit(limit: int = 500) -> dict[str, Any]:
    """Verify the full local hash chain and return only the newest metadata events."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 2000:
        raise ValueError("limit must be between 1 and 2000.")
    path = _approval_audit_path()
    if not path.exists():
        return {"valid": True, "events": [], "total": 0, "head_hash": "0" * 64}
    if path.is_symlink() or not path.is_file() or path.stat().st_size > APPROVAL_AUDIT_MAX_BYTES:
        return {"valid": False, "events": [], "total": 0, "error": "unsafe_or_oversized_audit"}
    previous = "0" * 64
    rows: list[dict[str, Any]] = []
    try:
        with APPROVAL_AUDIT_LOCK, path.open("rb") as stream:
            for raw in stream:
                if len(raw) > 16_384:
                    raise ValueError("oversized_event")
                event = json.loads(raw.decode("utf-8"))
                digest = event.pop("event_hash")
                if event.get("previous_hash") != previous:
                    raise ValueError("broken_link")
                canonical = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
                expected = hashlib.sha256(canonical).hexdigest()
                if not isinstance(digest, str) or not hmac.compare_digest(digest, expected):
                    raise ValueError("hash_mismatch")
                previous = digest
                event["event_hash"] = digest
                rows.append(event)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, KeyError, TypeError) as exc:
        return {"valid": False, "events": [], "total": len(rows), "error": str(exc)[:120]}
    return {"valid": True, "events": rows[-limit:], "total": len(rows), "head_hash": previous}


def _expire_approvals_locked() -> None:
    now = time.time()
    for approval_id, item in list(APPROVALS.items()):
        if item.get("status") == "pending" and float(item.get("expires_epoch", 0)) <= now:
            item["status"] = "expired"
            item["completed_at"] = _utc_now()
            _append_approval_audit(approval_id, str(item.get("action", "")), "expired", "La solicitud venció sin ejecución.")
        elif item.get("status") != "pending" and now - float(item.get("created_epoch", now)) > 900:
            APPROVALS.pop(approval_id, None)


def _approval_public(item: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in item.items() if not key.endswith("_epoch") and key not in {"execution_arguments"}}


def _queue_approval(action: str, arguments: dict[str, Any]) -> dict[str, Any]:
    now = time.time()
    approval_id = "apr_" + uuid.uuid4().hex
    safe_args = _clean_approval_arguments(arguments)
    record = {
        "approval_id": approval_id, "action": action, "arguments": safe_args,
        "execution_arguments": arguments, "status": "pending", "requested_at": _utc_now(),
        "expires_at": datetime.fromtimestamp(now + APPROVAL_TTL_SECONDS, timezone.utc).isoformat(timespec="seconds"),
        "created_epoch": now, "expires_epoch": now + APPROVAL_TTL_SECONDS,
        "note": "No se ejecutó nada. Requiere aprobación humana desde el panel local de NODO.",
    }
    with APPROVAL_LOCK:
        _expire_approvals_locked()
        pending = sum(1 for item in APPROVALS.values() if item.get("status") == "pending")
        if pending >= 40:
            raise RuntimeError("La cola local alcanzó 40 solicitudes pendientes. Revisá o rechazá algunas antes de continuar.")
        APPROVALS[approval_id] = record
        _append_approval_audit(approval_id, action, "pending", "Solicitud recibida; requiere revisión humana.")
    return {"status": "pending_approval", "approval_id": approval_id, "action": action,
            "expires_at": record["expires_at"], "note": record["note"]}


def list_approvals() -> dict[str, Any]:
    with APPROVAL_LOCK:
        _expire_approvals_locked()
        rows = sorted(APPROVALS.values(), key=lambda item: item.get("created_epoch", 0), reverse=True)[:50]
        items = []
        for item in rows:
            summary = _approval_public(item)
            # Keep the polling payload compact; never fan out screenshots/base64.
            result = summary.pop("result", None)
            if isinstance(result, dict):
                preview = {}
                for key, value in list(result.items())[:30]:
                    if any(marker in str(key).casefold() for marker in ("base64", "image", "bytes", "binary")):
                        continue
                    if isinstance(value, str): preview[key] = value[:1200]
                    elif isinstance(value, (bool, int, float)) or value is None: preview[key] = value
                    elif isinstance(value, list): preview[key] = value[:12]
                    elif isinstance(value, dict): preview[key] = {str(k): str(v)[:240] for k, v in list(value.items())[:12]}
                if preview: summary["result_preview"] = preview
            summary.pop("execution_arguments", None)
            items.append(summary)
    return {"approvals": items, "pending": sum(1 for item in items if item.get("status") == "pending"),
            "approval_required": True, "ttl_seconds": APPROVAL_TTL_SECONDS}


def get_approval(approval_id: str) -> dict[str, Any]:
    if not isinstance(approval_id, str) or not re.fullmatch(r"apr_[0-9a-f]{32}", approval_id):
        raise ValueError("approval_id is invalid.")
    with APPROVAL_LOCK:
        _expire_approvals_locked()
        item = APPROVALS.get(approval_id)
        if item is None:
            raise KeyError("Approval request was not found or has expired from history.")
        return _approval_public(item)


def decide_approval(approval_id: str, decision: str, config: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(approval_id, str) or not re.fullmatch(r"apr_[0-9a-f]{32}", approval_id):
        raise ValueError("approval_id is invalid.")
    if decision not in {"approve", "deny"}:
        raise ValueError("decision must be approve or deny.")
    with APPROVAL_LOCK:
        _expire_approvals_locked()
        item = APPROVALS.get(approval_id)
        if item is None:
            raise KeyError("Approval request was not found or has expired from history.")
        if item.get("status") != "pending":
            raise RuntimeError(f"Approval is already {item.get('status')}.")
        if decision == "deny":
            item.update(status="denied", completed_at=_utc_now(), note="La persona responsable rechazó la solicitud. No se ejecutó.")
            _append_approval_audit(approval_id, str(item.get("action", "")), "denied", "Rechazada por la persona responsable.")
            return _approval_public(item)
        item["status"] = "executing"
        _append_approval_audit(approval_id, str(item.get("action", "")), "executing", "Aprobación humana recibida; ejecución iniciada.")
        action = str(item["action"])
        arguments = item["execution_arguments"]
    try:
        result = _execute(action, arguments, True, config)
        with APPROVAL_LOCK:
            item.update(status="completed", completed_at=_utc_now(), result=result,
                        note="La solicitud fue aprobada y ejecutada por el agente local.")
            _append_approval_audit(approval_id, action, "completed", "Ejecución finalizada.")
            return _approval_public(item)
    except Exception as exc:
        with APPROVAL_LOCK:
            item.update(status="failed", completed_at=_utc_now(), error=f"{type(exc).__name__}: {str(exc)[:700]}",
                        note="La persona aprobó la solicitud, pero la ejecución falló.")
            _append_approval_audit(approval_id, action, "failed", "La ejecución falló después de la aprobación.")
            return _approval_public(item)


def _prepare_approved_command(args: dict[str, Any]) -> dict[str, Any]:
    """Resolve and fingerprint the exact executable before the human sees approval."""
    argv = args.get("argv")
    cwd_raw = args.get("cwd")
    timeout = args.get("timeout_seconds", 30)
    if not isinstance(argv, list) or not 1 <= len(argv) <= 64 or any(not isinstance(item, str) or not item or len(item) > 8192 or "\x00" in item for item in argv):
        raise ValueError("argv must be a list of 1-64 non-empty argument strings; shell command strings are not accepted.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1 <= timeout <= 45:
        raise ValueError("timeout_seconds must be between 1 and 45.")
    raw_executable = argv[0]
    resolved = shutil.which(raw_executable) if not Path(raw_executable).is_absolute() else raw_executable
    if not resolved:
        raise FileNotFoundError("The requested executable was not found in PATH.")
    executable_path = Path(resolved).expanduser().resolve(strict=True)
    if not executable_path.is_file() or (os.name != "nt" and not os.access(executable_path, os.X_OK)):
        raise PermissionError("The approved command must resolve to an executable file.")
    if os.name == "nt" and executable_path.suffix.casefold() not in {".exe", ".com"}:
        raise PermissionError("Windows command execution accepts native .exe/.com programs only; scripts must be launched through an explicitly reviewed interpreter.")
    working_directory = None
    if cwd_raw is not None:
        if not isinstance(cwd_raw, str) or not cwd_raw.strip() or len(cwd_raw) > 1024 or "\x00" in cwd_raw:
            raise ValueError("cwd must be an existing absolute directory path.")
        cwd_path = Path(cwd_raw).expanduser()
        if not cwd_path.is_absolute() or cwd_path.is_symlink() or not cwd_path.is_dir():
            raise ValueError("cwd must be an existing absolute non-symlink directory.")
        working_directory = str(cwd_path.resolve(strict=True))
    prepared = dict(args)
    prepared["_resolved_executable"] = str(executable_path)
    prepared["_executable_sha256"] = _sha256_file(executable_path)
    prepared["_resolved_cwd"] = working_directory
    prepared["timeout_seconds"] = float(timeout)
    return prepared


def _terminate_process_tree(process: subprocess.Popen) -> None:
    """Stop a command's process group on POSIX; no shell or command string is used."""
    if os.name != "nt":
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=1.5)
            return
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            try: process.wait(timeout=2)
            except subprocess.TimeoutExpired: pass
            return
    process.terminate()
    try:
        process.wait(timeout=1.5)
    except subprocess.TimeoutExpired:
        process.kill()
        try: process.wait(timeout=2)
        except subprocess.TimeoutExpired: pass


def _run_approved_command(args: dict[str, Any]) -> dict[str, Any]:
    prepared = _prepare_approved_command(args) if "_resolved_executable" not in args else args
    argv = prepared.get("argv")
    executable_path = Path(str(prepared.get("_resolved_executable", "")))
    expected_digest = str(prepared.get("_executable_sha256", ""))
    if not executable_path.is_absolute() or executable_path.is_symlink() or not executable_path.is_file():
        raise PermissionError("The reviewed executable is no longer available at its approved path.")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest) or not hmac.compare_digest(_sha256_file(executable_path), expected_digest):
        raise PermissionError("The reviewed executable changed after approval. Request a new approval.")
    if not isinstance(argv, list) or not argv:
        raise ValueError("The approved argv is invalid.")
    working_directory = prepared.get("_resolved_cwd")
    timeout = float(prepared.get("timeout_seconds", 30))
    safe_env = {key: os.environ[key] for key in ("PATH", "HOME", "USERPROFILE", "TEMP", "TMP", "SystemRoot", "WINDIR", "LANG", "LC_ALL") if key in os.environ}
    safe_argv = [str(executable_path), *argv[1:]]
    output_limit = 64 * 1024
    started = time.monotonic()
    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        popen_args: dict[str, Any] = {"cwd": working_directory, "env": safe_env, "stdin": subprocess.DEVNULL,
            "stdout": stdout_file, "stderr": stderr_file, "shell": False, "close_fds": (os.name != "nt")}
        if os.name != "nt":
            popen_args["start_new_session"] = True
        else:
            popen_args["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        process = subprocess.Popen(safe_argv, **popen_args)
        deadline = started + timeout
        output_cap = 2 * 1024 * 1024
        timed_out = False
        output_capped = False
        while process.poll() is None:
            total_output = stdout_file.tell() + stderr_file.tell()
            if total_output > output_cap:
                output_capped = True
                _terminate_process_tree(process)
                break
            if time.monotonic() >= deadline:
                timed_out = True
                _terminate_process_tree(process)
                break
            time.sleep(0.05)
        exit_code = process.returncode
        def read_tail(stream: Any) -> str:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - output_limit))
            return stream.read(output_limit).decode("utf-8", errors="replace")
        stdout_text, stderr_text = read_tail(stdout_file), read_tail(stderr_file)
    elapsed = int((time.monotonic() - started) * 1000)
    return {"executed": True, "executable": executable_path.name, "executable_path": str(executable_path),
            "argv": argv[1:], "cwd": working_directory, "exit_code": exit_code, "timed_out": timed_out,
            "output_capped": output_capped, "stdout": stdout_text, "stderr": stderr_text,
            "duration_ms": elapsed, "execution_mode": "approved_native_process_no_shell",
            "privilege_level": "current_user"}


def _execute(action: str, args: dict[str, Any], confirmed: bool, config: dict[str, Any]) -> dict[str, Any]:
    if action == "catalog.apps":
        return {"items": list(APP_CATALOG), "total": len(APP_CATALOG)}
    if action == "desktop.adapters.catalog":
        return adapter_catalog()
    if action == "desktop.adapter.inspect":
        if not config.get("enable_app_launch"):
            raise PermissionError("Los adaptadores de aplicaciones están deshabilitados en la configuración local.")
        if not confirmed:
            raise PermissionError("La inspección de versión requiere aprobación humana.")
        app_id = args.get("app_id")
        if not isinstance(app_id, str):
            raise ValueError("app_id es obligatorio.")
        return inspect_adapter(app_id)
    if action == "desktop.adapter.open":
        if not config.get("enable_app_launch"):
            raise PermissionError("El lanzamiento de adaptadores está deshabilitado en la configuración local.")
        if not confirmed:
            raise PermissionError("Abrir proyectos/documentos requiere aprobación humana.")
        app_id = args.get("app_id")
        target = args.get("target")
        if not isinstance(app_id, str):
            raise ValueError("app_id es obligatorio.")
        launch_argv = build_open_argv(app_id, target)
        subprocess.Popen(launch_argv, shell=False, close_fds=(os.name != "nt"),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        return {"opened": True, "app_id": app_id, "target_name": str(target)[:240],
                "executable": Path(launch_argv[0]).name, "execution_mode": "allowlisted_app_adapter_no_shell",
                "deep_semantic_control": "requires_separate_app_plugin_api_or_mcp"}
    if action == "desktop.window.list":
        if not config.get("enable_gui_control"):
            raise PermissionError("El contexto de ventanas está deshabilitado. Activá primero el permiso GUI local.")
        if not confirmed:
            raise PermissionError("Leer títulos, procesos y geometría de ventanas requiere aprobación humana.")
        return desktop_context.list_windows()
    if action == "desktop.window.inspect":
        if not config.get("enable_gui_control") or not confirmed:
            raise PermissionError("Inspeccionar controles de una ventana requiere permiso GUI y aprobación humana.")
        window_id, title, pid = args.get("window_id"), args.get("expected_title"), args.get("expected_pid")
        if not isinstance(title, str) or isinstance(pid, bool) or not isinstance(pid, int):
            raise ValueError("expected_title y expected_pid deben proceder de desktop.window.list.")
        include_elements = args.get("include_elements", True)
        if not isinstance(include_elements, bool):
            raise ValueError("include_elements debe ser boolean.")
        return desktop_context.inspect_window(window_id, title, pid, include_elements)
    if action == "desktop.window.focus":
        if not config.get("enable_gui_control") or not confirmed:
            raise PermissionError("Enfocar una ventana requiere permiso GUI y aprobación humana.")
        window_id, title, pid = args.get("window_id"), args.get("expected_title"), args.get("expected_pid")
        if not isinstance(title, str) or isinstance(pid, bool) or not isinstance(pid, int):
            raise ValueError("expected_title y expected_pid deben proceder de desktop.window.list.")
        return desktop_context.focus_window(window_id, title, pid)
    if action == "desktop.window.click":
        if not config.get("enable_gui_control") or not confirmed:
            raise PermissionError("El clic contextual requiere permiso GUI y aprobación humana.")
        window_id, title, pid = args.get("window_id"), args.get("expected_title"), args.get("expected_pid")
        if not isinstance(title, str) or isinstance(pid, bool) or not isinstance(pid, int):
            raise ValueError("expected_title y expected_pid deben proceder de desktop.window.list.")
        return desktop_context.click_window(window_id, title, pid, args.get("x"), args.get("y"))
    if action in {"desktop.ui.click", "desktop.ui.set_text"}:
        if not config.get("enable_gui_control") or not confirmed:
            raise PermissionError("La interacción mediante selectores de accesibilidad requiere permiso GUI y aprobación humana.")
        window_id, title, pid, selector = args.get("window_id"), args.get("expected_title"), args.get("expected_pid"), args.get("selector")
        if not isinstance(title, str) or isinstance(pid, bool) or not isinstance(pid, int) or not isinstance(selector, dict):
            raise ValueError("window_id, expected_title, expected_pid y selector son obligatorios.")
        if action == "desktop.ui.click":
            return desktop_context.click_accessible(window_id, title, pid, selector)
        value = args.get("text")
        if not isinstance(value, str):
            raise ValueError("text es obligatorio para desktop.ui.set_text.")
        return desktop_context.click_accessible(window_id, title, pid, selector, set_text=value)
    if action == "desktop.apps.list":
        return {"platform": platform.platform(), "processes": _processes()}
    if action == "desktop.apps.installed":
        if not config.get("enable_app_discovery"):
            raise PermissionError("Installed app discovery is disabled in the local device agent settings.")
        if not confirmed:
            raise PermissionError("Installed app discovery requires the local user's explicit confirmation.")
        apps = _discover_installed_apps()
        return {"platform": platform.platform(), "apps": apps, "total": len(apps),
                "note": "Metadata only. No application was launched, modified or registered."}
    if action == "desktop.command.run":
        if not config.get("enable_command_execution"):
            raise PermissionError("Command execution is disabled in the local device agent settings.")
        if not confirmed:
            raise PermissionError("Command execution requires a completed human approval from the NODO local approval queue.")
        return _run_approved_command(args)
    if action == "desktop.screen.capture":
        if not config.get("enable_gui_control"):
            raise PermissionError("Screen capture is disabled. Enable local GUI control only after reviewing the privacy implications.")
        if not confirmed:
            raise PermissionError("Screen capture requires confirmed=true after user approval.")
        return _capture_desktop()
    if action == "desktop.app.launch":
        if not config.get("enable_app_launch"):
            raise PermissionError("App launch is disabled in the local device agent settings.")
        if not confirmed:
            raise PermissionError("App launch requires confirmed=true after user approval.")
        app_id = args.get("app_id")
        app = get_app(app_id) if isinstance(app_id, str) else None
        aliases = _LAUNCHERS.get(app_id)
        registered = config.get("registered_apps", {}) if isinstance(config.get("registered_apps", {}), dict) else {}
        custom = registered.get(app_id) if isinstance(app_id, str) else None
        if custom:
            kind = custom.get("kind", "native_executable")
            if kind == "mac_app_bundle":
                if platform.system() != "Darwin":
                    raise RuntimeError("This registered application bundle can only be opened on macOS.")
                bundle_path = Path(custom.get("path", ""))
                executable_path = Path(custom.get("executable_path", ""))
                if (bundle_path.is_symlink() or not bundle_path.is_dir() or bundle_path.suffix.casefold() != ".app"
                        or executable_path.is_symlink() or not executable_path.is_file() or not os.access(executable_path, os.X_OK)
                        or not executable_path.resolve().is_relative_to(bundle_path.resolve())):
                    raise RuntimeError("The registered macOS app bundle is no longer valid.")
                digest = _sha256_file(executable_path)
                if not hmac.compare_digest(digest, str(custom.get("sha256", ""))):
                    raise RuntimeError("The registered app binary changed after registration; register and review it again.")
                open_command = shutil.which("open")
                if not open_command:
                    raise RuntimeError("The macOS Launch Services 'open' command was not found.")
                launch_argv = [open_command, "-a", str(bundle_path)]
                executable = Path(open_command).name
                display_name = str(custom.get("name", app_id))
            elif kind == "native_executable":
                executable_path = Path(custom.get("path", ""))
                if executable_path.is_symlink() or not executable_path.is_file() or (os.name != "nt" and not os.access(executable_path, os.X_OK)):
                    raise RuntimeError("The registered app executable is no longer a valid native executable.")
                digest = _sha256_file(executable_path)
                if not hmac.compare_digest(digest, str(custom.get("sha256", ""))):
                    raise RuntimeError("The registered app binary changed after registration; register and review it again.")
                launch_argv = [str(executable_path)]
                executable = str(executable_path)
                display_name = str(custom.get("name", app_id))
            else:
                raise RuntimeError("The registered app has an unsupported launcher kind.")
        else:
            if not app or not aliases:
                raise ValueError("No safe built-in launcher is configured. Register its native executable locally or open it manually and use GUI control.")
            executable = next((shutil.which(name) for name in aliases.get(platform.system(), []) if shutil.which(name)), None)
            if not executable:
                raise RuntimeError(f"{app['name']} launcher was not found in PATH on this host.")
            launch_argv = [executable]
            display_name = app["name"]
        subprocess.Popen(launch_argv, shell=False, close_fds=(os.name != "nt"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        return {"launched": True, "app_id": app_id, "name": display_name, "executable": Path(executable).name}
    if action in {"desktop.input.move", "desktop.input.click", "desktop.input.double_click", "desktop.input.drag", "desktop.input.type", "desktop.input.press", "desktop.input.scroll", "desktop.input.hotkey"}:
        if not config.get("enable_gui_control"):
            raise PermissionError("GUI input is disabled. Reconfigure with enable_gui_control=true after local review.")
        if not confirmed:
            raise PermissionError("GUI input requires confirmed=true after user approval.")
        try:
            import pyautogui
        except ImportError as exc:
            raise RuntimeError("GUI input requires the optional pyautogui package.") from exc
        if action == "desktop.input.move":
            x, y = args.get("x"), args.get("y")
            duration = args.get("duration", 0.2)
            if any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 100_000 for v in (x, y)):
                raise ValueError("x and y must be bounded integer screen coordinates.")
            if isinstance(duration, bool) or not isinstance(duration, (int, float)) or not 0 <= duration <= 3:
                raise ValueError("duration must be between 0 and 3 seconds.")
            pyautogui.moveTo(x, y, duration=float(duration))
            return {"moved": True, "x": x, "y": y}
        if action == "desktop.input.double_click":
            x, y = args.get("x"), args.get("y")
            if any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 100_000 for v in (x, y)):
                raise ValueError("x and y must be bounded integer screen coordinates.")
            pyautogui.doubleClick(x=x, y=y)
            return {"double_clicked": True, "x": x, "y": y}
        if action == "desktop.input.drag":
            coordinates = [args.get("x1"), args.get("y1"), args.get("x2"), args.get("y2")]
            if any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 100_000 for v in coordinates):
                raise ValueError("Drag coordinates must be bounded screen integers.")
            duration = args.get("duration", 0.35)
            if isinstance(duration, bool) or not isinstance(duration, (int, float)) or not 0.05 <= duration <= 4:
                raise ValueError("duration must be between 0.05 and 4 seconds.")
            pyautogui.moveTo(coordinates[0], coordinates[1])
            pyautogui.dragTo(coordinates[2], coordinates[3], duration=float(duration))
            return {"dragged": True, "from": coordinates[:2], "to": coordinates[2:]}
        if action == "desktop.input.click":
            x, y = args.get("x"), args.get("y")
            if any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 100_000 for v in (x, y)):
                raise ValueError("x and y must be bounded integer screen coordinates.")
            pyautogui.click(x=x, y=y)
            return {"clicked": True, "x": x, "y": y}
        if action == "desktop.input.scroll":
            amount = args.get("amount")
            if isinstance(amount, bool) or not isinstance(amount, int) or not -20 <= amount <= 20 or amount == 0:
                raise ValueError("amount must be a non-zero integer between -20 and 20.")
            x, y = args.get("x"), args.get("y")
            if (x is None) != (y is None) or (x is not None and any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 100_000 for v in (x, y))):
                raise ValueError("x and y must both be omitted or bounded integer screen coordinates.")
            if x is None:
                pyautogui.scroll(amount)
            else:
                pyautogui.scroll(amount, x=x, y=y)
            return {"scrolled": True, "amount": amount, "x": x, "y": y}
        if action == "desktop.input.hotkey":
            combo = args.get("keys")
            modifiers = {"ctrl", "shift", "alt", "win", "command", "option", "cmd", "meta"}
            regular_keys = (set("abcdefghijklmnopqrstuvwxyz0123456789") | {f"f{i}" for i in range(1, 25)} |
                {"tab", "enter", "escape", "backspace", "delete", "home", "end", "pageup", "pagedown", "up", "down", "left", "right", "space", "insert", "capslock", "printscreen", "pause", "numlock"})
            if not isinstance(combo, list) or not 2 <= len(combo) <= 4 or any(not isinstance(key, str) for key in combo):
                raise ValueError("keys must be a list of 2-4 supported key names.")
            normalized = tuple(key.casefold() for key in combo)
            if len(set(normalized)) != len(normalized) or not set(normalized) <= (modifiers | regular_keys) or not set(normalized) & modifiers or not set(normalized) & regular_keys:
                raise ValueError("Shortcut must contain a supported modifier and at least one supported key, without duplicates.")
            if _hotkey_is_blocked(set(normalized)):
                raise ValueError("Shortcut is not in the local allowlist: it can run commands, close or lock the session.")
            pyautogui.hotkey(*normalized)
            return {"hotkey": "+".join(normalized)}
        if action == "desktop.input.type":
            value = args.get("text")
            if not isinstance(value, str) or len(value) > 2000 or any(ord(ch) < 32 and ch not in "\n\t" for ch in value):
                raise ValueError("text must be up to 2,000 printable characters.")
            pyautogui.write(value, interval=0.01)
            return {"typed_characters": len(value)}
        key = args.get("key")
        allowed = ({"enter", "tab", "escape", "backspace", "delete", "home", "end", "pageup", "pagedown", "up", "down", "left", "right", "space", "insert", "capslock", "printscreen", "pause", "numlock", "ctrl", "shift", "alt", "win", "command", "option", "cmd", "meta"} | {f"f{i}" for i in range(1, 25)})
        if not isinstance(key, str) or key.casefold() not in allowed:
            raise ValueError("key is not in the allowed key list.")
        pyautogui.press(key.casefold())
        return {"pressed": key.casefold()}
    if action == "mobile.adb.devices":
        if not config.get("enable_mobile_control"):
            raise PermissionError("Android device discovery is disabled. Enable the local Android permission first.")
        raw = _adb("devices", "-l").decode("utf-8", errors="replace")
        devices = []
        for line in raw.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2:
                devices.append({"serial": parts[0], "state": parts[1], "description": " ".join(parts[2:])[:240]})
        return {"devices": devices, "pairing_note": "Authorize the device manually in Android Developer options. Unauthorized/offline devices cannot be controlled."}
    if action == "mobile.apps.list":
        if not config.get("enable_mobile_control"):
            raise PermissionError("Mobile control is disabled in the local device agent settings.")
        serial = _check_serial(args.get("serial"))
        third_party_only = args.get("third_party_only", False)
        if not isinstance(third_party_only, bool):
            raise ValueError("third_party_only must be boolean.")
        command = ("-s", serial, "shell", "pm", "list", "packages") + (("-3",) if third_party_only else tuple())
        raw = _adb(*command, timeout=20.0, max_output=MAX_IMAGE).decode("utf-8", errors="replace")
        packages = sorted({line.partition(":")[2].strip() for line in raw.splitlines()
                           if line.startswith("package:") and _PACKAGE.fullmatch(line.partition(":")[2].strip())})
        limit = 1000
        return {"serial": serial, "packages": packages[:limit], "total_packages": len(packages),
                "truncated": len(packages) > limit, "third_party_only": third_party_only,
                "note": "Se devuelven identificadores de paquete. La apertura posterior requiere confirmar la acción."}
    if action.startswith("mobile."):
        if not config.get("enable_mobile_control"):
            raise PermissionError("Mobile control is disabled in the local device agent settings.")
        if not confirmed:
            raise PermissionError("El control Android requiere aprobación humana previa.")
        serial = _check_serial(args.get("serial"))
        if action == "mobile.device.info":
            keys = ("ro.product.manufacturer", "ro.product.model", "ro.product.device", "ro.build.version.release", "ro.build.version.sdk", "ro.product.cpu.abi")
            properties = {}
            for key in keys:
                try:
                    properties[key] = _adb("-s", serial, "shell", "getprop", key, timeout=5.0, max_output=4096).decode("utf-8", errors="replace").strip()[:160]
                except Exception:
                    properties[key] = "unavailable"
            return {"serial": serial, "properties": properties, "authorization": "authorized_device", "source": "adb_getprop"}
        if action == "mobile.screen.info":
            size = _adb("-s", serial, "shell", "wm", "size", timeout=5.0, max_output=4096).decode("utf-8", errors="replace").strip()[:300]
            density = _adb("-s", serial, "shell", "wm", "density", timeout=5.0, max_output=4096).decode("utf-8", errors="replace").strip()[:300]
            return {"serial": serial, "size": size, "density": density, "note": "Información técnica de pantalla; no modifica el dispositivo."}
        if action == "mobile.ui.inspect":
            raw_hierarchy = _mobile_ui_dump(serial)
            nodes = _mobile_ui_nodes(raw_hierarchy)
            return {"serial": serial, "node_count": len(nodes), "nodes": nodes,
                    "hierarchy_sha256": hashlib.sha256(raw_hierarchy).hexdigest(),
                    "privacy_note": "La jerarquía puede incluir texto visible de la app; esta acción solo se ejecutó tras aprobación humana."}
        if action in {"mobile.ui.click", "mobile.ui.set_text"}:
            selector = args.get("selector")
            if not isinstance(selector, dict):
                raise ValueError("selector es obligatorio y debe identificar un elemento Android.")
            nodes = _mobile_ui_nodes(_mobile_ui_dump(serial))
            node = _select_mobile_node(nodes, selector)
            bounds = node["bounds"]
            value = None
            if action == "mobile.ui.set_text":
                if not node.get("editable"):
                    raise ValueError("mobile.ui.set_text solo admite un control editable identificado como EditText.")
                value = args.get("text")
                if not isinstance(value, str) or not 1 <= len(value) <= 500 or not re.fullmatch(r"[A-Za-z0-9 _.@+-]+", value):
                    raise ValueError("El texto Android admite 1-500 caracteres ASCII seguros: letras, números, espacios y . _ - @ +.")
            _adb("-s", serial, "shell", "input", "tap", str(bounds["center_x"]), str(bounds["center_y"]))
            if action == "mobile.ui.click":
                return {"clicked": True, "serial": serial, "selector": selector,
                        "element_class": node["class"], "bounds": bounds,
                        "method": "uiautomator_exact_selector_then_adb_tap"}
            _adb("-s", serial, "shell", "input", "text", value.replace(" ", "%s"))
            return {"text_set": True, "serial": serial, "characters": len(value),
                    "element_class": node["class"], "method": "uiautomator_exact_selector_then_adb_input"}
        if action == "mobile.screen.capture":
            raw = _adb("-s", serial, "exec-out", "screencap", "-p", timeout=20.0)
            if len(raw) > MAX_IMAGE or not raw.startswith(b"\x89PNG\r\n\x1a\n"):
                raise RuntimeError("Device screenshot is not a valid bounded PNG.")
            return {"screenshot_mime_type": "image/png", "screenshot_base64": base64.b64encode(raw).decode("ascii"),
                    "sha256": hashlib.sha256(raw).hexdigest()}
        if action == "mobile.app.launch":
            package = args.get("package")
            if not isinstance(package, str) or not _PACKAGE.fullmatch(package):
                raise ValueError("A valid Android package id is required.")
            _adb("-s", serial, "shell", "monkey", "-p", package, "1")
            return {"launched": True, "package": package, "serial": serial}
        if action == "mobile.input.tap":
            x, y = args.get("x"), args.get("y")
            if any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 20_000 for v in (x, y)):
                raise ValueError("tap coordinates must be bounded non-negative integers.")
            _adb("-s", serial, "shell", "input", "tap", str(x), str(y))
            return {"tapped": True, "x": x, "y": y, "serial": serial}
        if action == "mobile.input.swipe":
            coords = [args.get(key) for key in ("x1", "y1", "x2", "y2")]
            if any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 20_000 for v in coords):
                raise ValueError("Swipe coordinates must be bounded non-negative integers.")
            duration = args.get("duration_ms", 350)
            if isinstance(duration, bool) or not isinstance(duration, int) or not 50 <= duration <= 5_000:
                raise ValueError("duration_ms must be between 50 and 5000.")
            _adb("-s", serial, "shell", "input", "swipe", *(str(v) for v in coords), str(duration))
            return {"swiped": True, "coordinates": coords, "duration_ms": duration, "serial": serial}
        if action == "mobile.input.type":
            value = args.get("text")
            if not isinstance(value, str) or not 1 <= len(value) <= 500 or not re.fullmatch(r"[A-Za-z0-9 .,!?@_:+/=-]+", value):
                raise ValueError("Mobile text must be 1-500 safe ASCII characters.")
            encoded = value.replace(" ", "%s")
            _adb("-s", serial, "shell", "input", "text", encoded)
            return {"typed_characters": len(value), "serial": serial}
        if action == "mobile.input.press":
            key = args.get("key")
            if not isinstance(key, str) or key not in _SAFE_ANDROID_KEYS:
                raise ValueError("Android key is not allowlisted.")
            _adb("-s", serial, "shell", "input", "keyevent", _SAFE_ANDROID_KEYS[key])
            return {"pressed": key, "serial": serial}
        raise ValueError("Unsupported mobile action.")
    raise ValueError("Unsupported action. Use the capability catalog for the fixed action list.")


class _Handler(BaseHTTPRequestHandler):
    server_version = "NODO-Device-Agent/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # no request bodies or tokens in access logs
        return

    def _authorized(self) -> bool:
        # Reload configuration on every request so permission changes take effect
        # without restarting the companion; token rotation invalidates old clients.
        try:
            config = _config()
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError):
            return False
        self.server.agent_config = config  # type: ignore[attr-defined]
        supplied = self.headers.get("Authorization", "")
        expected = "Bearer " + config["token"]
        return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.headers.get("Host") not in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}:  # type: ignore[attr-defined]
            return self._send(400, {"ok": False, "error": "Invalid Host header."})
        if not self._authorized():
            return self._send(401, {"ok": False, "error": "Unauthorized."})
        config = self.server.agent_config  # type: ignore[attr-defined]
        if self.path == "/health":
            return self._send(200, {"ok": True, "agent_version": AGENT_VERSION, "platform": platform.platform(), "capabilities": _capabilities(config),
                "permissions": {"gui_control": bool(config.get("enable_gui_control")), "mobile_control": bool(config.get("enable_mobile_control")), "app_launch": bool(config.get("enable_app_launch")), "app_discovery": bool(config.get("enable_app_discovery")), "command_execution": bool(config.get("enable_command_execution")), "human_approval_queue": True}})
        if self.path == "/v1/catalog":
            registered = config.get("registered_apps", {}) if isinstance(config.get("registered_apps", {}), dict) else {}
            app_rows = [{"app_id": key, "name": str(value.get("name", key))[:100],
                         "executable_name": Path(str(value.get("path", ""))).name}
                        for key, value in sorted(registered.items()) if isinstance(value, dict)]
            return self._send(200, {"ok": True, "actions": _capabilities(config), "applications": len(APP_CATALOG),
                                    "registered_apps": app_rows})
        if self.path == "/v1/approvals":
            return self._send(200, {"ok": True, **list_approvals()})
        if self.path == "/v1/audit":
            return self._send(200, {"ok": True, **verify_approval_audit()})
        match = re.fullmatch(r"/v1/approvals/(apr_[0-9a-f]{32})", self.path)
        if match:
            try:
                return self._send(200, {"ok": True, "approval": get_approval(match.group(1))})
            except KeyError as exc:
                return self._send(404, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                return self._send(422, {"ok": False, "error": str(exc)})
        self._send(404, {"ok": False, "error": "Not found."})

    def do_POST(self) -> None:  # noqa: N802
        if self.headers.get("Host") not in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}:  # type: ignore[attr-defined]
            return self._send(400, {"ok": False, "error": "Invalid Host header."})
        decision_match = re.fullmatch(r"/v1/approvals/(apr_[0-9a-f]{32})/decision", self.path)
        if self.path != "/v1/execute" and not decision_match:
            return self._send(404, {"ok": False, "error": "Not found."})
        if not self._authorized():
            return self._send(401, {"ok": False, "error": "Unauthorized."})
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or int(length) > MAX_BODY:
            return self._send(413, {"ok": False, "error": "Request body exceeds limit."})
        try:
            payload = json.loads(self.rfile.read(int(length)).decode("utf-8"))
            if decision_match:
                if not isinstance(payload, dict) or set(payload) != {"decision"} or not isinstance(payload["decision"], str):
                    raise ValueError("Approval decision body must contain only decision.")
                result = decide_approval(decision_match.group(1), payload["decision"], self.server.agent_config)  # type: ignore[attr-defined]
                return self._send(200, {"ok": True, "approval": result})
            if not isinstance(payload, dict) or set(payload) != {"action", "arguments", "confirmed"}:
                raise ValueError("Body must contain only action, arguments and confirmed.")
            if not isinstance(payload["action"], str) or not isinstance(payload["arguments"], dict) or not isinstance(payload["confirmed"], bool):
                raise ValueError("Invalid action, arguments or confirmation field.")
            action = payload["action"]
            config = self.server.agent_config  # type: ignore[attr-defined]
            if action not in _capabilities(config) and action != "catalog.apps":
                raise PermissionError("This action is not available in the local device agent capabilities.")
            if action in APPROVAL_REQUIRED_ACTIONS:
                approval_arguments = payload["arguments"]
                if action == "desktop.command.run":
                    if not config.get("enable_command_execution"):
                        raise PermissionError("Command execution is disabled in the local device agent settings.")
                    approval_arguments = _prepare_approved_command(approval_arguments)
                result = _queue_approval(action, approval_arguments)
            else:
                result = _execute(action, payload["arguments"], False, config)
            self._send(200, {"ok": True, "result": result})
        except PermissionError as exc:
            self._send(403, {"ok": False, "error": str(exc)[:700]})
        except Exception as exc:
            self._send(400, {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:700]}"})


def serve() -> None:
    config = _config()
    host, port = "127.0.0.1", int(config["port"])
    server = ThreadingHTTPServer((host, port), _Handler)
    server.daemon_threads = True
    server.agent_config = config  # type: ignore[attr-defined]
    print(f"NODO Device Agent {AGENT_VERSION} listening on {host}:{port}; Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="NODO local desktop and Android companion agent")
    parser.add_argument("--serve", action="store_true", help="start loopback-only local API")
    args = parser.parse_args()
    if not args.serve:
        parser.error("Use --serve")
    serve()


if __name__ == "__main__":
    main()
