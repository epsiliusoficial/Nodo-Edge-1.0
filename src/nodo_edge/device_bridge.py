"""Authenticated localhost client/configuration for the optional desktop/mobile agent."""
from __future__ import annotations

import json
import os
import platform
import plistlib
import re
import secrets
import hashlib
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_PORT = 8766
MAX_BODY = 2 * 1024 * 1024
MAX_RESPONSE = 4 * 1024 * 1024


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class DeviceBridgeError(ValueError):
    pass


def _config_path() -> Path:
    configured = os.environ.get("NODO_CONFIG_DIR", "").strip()
    if configured:
        base = Path(configured).expanduser()
    else:
        from .config import private_home_dir
        base = private_home_dir()
    return base / "device_agent.json"


def configure_device_bridge(*, port: int = DEFAULT_PORT, rotate_token: bool = False,
                             enable_gui_control: bool = False, enable_mobile_control: bool = False,
                             enable_app_launch: bool = True, enable_app_discovery: bool = False, enable_command_execution: bool = False) -> dict[str, Any]:
    if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
        raise DeviceBridgeError("port must be an integer between 1024 and 65535.")
    for key, value in (("rotate_token", rotate_token), ("enable_gui_control", enable_gui_control),
                       ("enable_mobile_control", enable_mobile_control), ("enable_app_launch", enable_app_launch),
                       ("enable_app_discovery", enable_app_discovery), ("enable_command_execution", enable_command_execution)):
        if not isinstance(value, bool):
            raise DeviceBridgeError(f"{key} must be boolean.")
    path = _config_path()
    if path.is_symlink():
        raise DeviceBridgeError("Device agent configuration cannot be a symlink.")
    from .config import secure_private_directory, secure_private_file
    secure_private_directory(path.parent)
    current: dict[str, Any] = {}
    if path.exists():
        try:
            current = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            current = {}
    old_token = current.get("token")
    token = old_token if not rotate_token and isinstance(old_token, str) and len(old_token) >= 40 else secrets.token_urlsafe(48)
    payload = {
        "schema": "nodo.device-agent-config.v1", "host": "127.0.0.1", "port": port,
        "token": token, "enable_gui_control": enable_gui_control,
        "enable_mobile_control": enable_mobile_control, "enable_app_launch": enable_app_launch,
        "enable_app_discovery": enable_app_discovery, "enable_command_execution": enable_command_execution,
        "registered_apps": current.get("registered_apps", {}) if isinstance(current.get("registered_apps", {}), dict) else {},
    }
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    os.replace(temp, path)
    secure_private_file(path)
    return {"configured": True, "host": "127.0.0.1", "port": port, "config_path": str(path),
            "token_created_or_rotated": token != old_token, "token_exposed": False,
            "permissions": {"gui_control": enable_gui_control, "mobile_control": enable_mobile_control, "app_launch": enable_app_launch, "app_discovery": enable_app_discovery, "command_execution": enable_command_execution, "human_approval_queue": True},
            "start_command": "python -m nodo_edge.desktop_agent --serve",
            "security": "Loopback only; bearer token stays private. Native argv execution is opt-in, individually approved, shell=False and never elevated automatically."}


def register_local_application(app_id: str, display_name: str, executable_path: str, *, confirmed: bool = False) -> dict[str, Any]:
    """Register one user-selected native executable or macOS app bundle; never launch it here."""
    if not isinstance(confirmed, bool) or not confirmed:
        raise DeviceBridgeError("Registering an application requires confirmed=true after the user selects its executable.")
    if not isinstance(app_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]{1,47}", app_id):
        raise DeviceBridgeError("app_id must be a lowercase slug of 2-48 characters.")
    if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 100:
        raise DeviceBridgeError("display_name must contain 1-100 characters.")
    if not isinstance(executable_path, str) or not executable_path.strip() or len(executable_path) > 1024 or "\x00" in executable_path:
        raise DeviceBridgeError("executable_path must be a valid absolute path.")
    requested = Path(executable_path).expanduser()
    if not requested.is_absolute() or requested.is_symlink():
        raise DeviceBridgeError("Select an absolute, non-symlink executable path on the computer running NODO.")
    try:
        resolved = requested.resolve(strict=True)
    except OSError as exc:
        raise DeviceBridgeError("The selected application executable does not exist.") from exc

    kind = "native_executable"
    stored_path = str(resolved)
    if platform.system() == "Darwin" and resolved.suffix.casefold() == ".app":
        if not resolved.is_dir():
            raise DeviceBridgeError("The selected .app bundle is not a directory.")
        info_path = resolved / "Contents" / "Info.plist"
        if info_path.is_symlink() or not info_path.is_file():
            raise DeviceBridgeError("The .app bundle has no safe Contents/Info.plist.")
        try:
            with info_path.open("rb") as info_stream:
                bundle_info = plistlib.load(info_stream)
        except (OSError, plistlib.InvalidFileException, ValueError) as exc:
            raise DeviceBridgeError("The .app bundle Info.plist is invalid.") from exc
        executable_name = bundle_info.get("CFBundleExecutable") if isinstance(bundle_info, dict) else None
        if not isinstance(executable_name, str) or not re.fullmatch(r"[A-Za-z0-9._ -]{1,200}", executable_name) or Path(executable_name).name != executable_name:
            raise DeviceBridgeError("The .app bundle does not declare a safe native CFBundleExecutable.")
        binary = resolved / "Contents" / "MacOS" / executable_name
        if binary.is_symlink() or not binary.is_file() or not os.access(binary, os.X_OK):
            raise DeviceBridgeError("The .app bundle main executable is missing or not executable.")
        executable = binary.resolve(strict=True)
        if not executable.is_relative_to(resolved) or executable != binary:
            raise DeviceBridgeError("The .app bundle executable resolves outside the selected bundle.")
        kind = "mac_app_bundle"
        digest = _sha256_file(executable)
        stored_record = {"name": display_name.strip(), "path": stored_path, "kind": kind,
                         "executable_path": str(executable), "sha256": digest,
                         "bundle_identifier": str(bundle_info.get("CFBundleIdentifier", ""))[:200]}
        executable_name = resolved.name
    else:
        if not resolved.is_file():
            raise DeviceBridgeError("Select the application's executable file, not a folder or project document.")
        suffix = resolved.suffix.casefold()
        if os.name == "nt":
            if suffix != ".exe":
                raise DeviceBridgeError("Only .exe applications can be registered; batch, command and script files are refused.")
        else:
            if suffix in {".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".command", ".bat", ".cmd", ".ps1"} or not os.access(resolved, os.X_OK):
                raise DeviceBridgeError("Select a native executable binary with execute permission; scripts are refused.")
        digest = _sha256_file(resolved)
        executable_name = resolved.name
        stored_record = {"name": display_name.strip(), "path": stored_path, "kind": kind, "sha256": digest}

    config = _read_config()
    registered = config.get("registered_apps", {})
    if not isinstance(registered, dict):
        registered = {}
    registered[app_id] = stored_record
    config["registered_apps"] = registered
    path = _config_path()
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(config, indent=2), encoding="utf-8")
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    os.replace(temp, path)
    from .config import secure_private_file
    secure_private_file(path)
    return {"registered": True, "app_id": app_id, "name": display_name.strip(), "executable_name": executable_name,
            "sha256": digest, "application_kind": kind, "launch_requires_confirmation": True,
            "path_exposed": False, "registration_does_not_launch": True}


def _read_config() -> dict[str, Any]:
    path = _config_path()
    if not path.is_file() or path.is_symlink():
        raise DeviceBridgeError("Device agent is not configured. Call dev_device_agent_configure first.")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DeviceBridgeError("Cannot read device agent configuration.") from exc
    if config.get("schema") != "nodo.device-agent-config.v1" or config.get("host") != "127.0.0.1":
        raise DeviceBridgeError("Device agent configuration is invalid or not loopback-only.")
    if not isinstance(config.get("token"), str) or len(config["token"]) < 40:
        raise DeviceBridgeError("Device agent token is invalid.")
    if isinstance(config.get("port"), bool) or not isinstance(config.get("port"), int) or not 1024 <= config["port"] <= 65535:
        raise DeviceBridgeError("Device agent port is invalid.")
    return config


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _request(method: str, route: str, payload: dict[str, Any] | None = None, timeout: float = 20.0) -> dict[str, Any]:
    config = _read_config()
    allowed = route in {"/health", "/v1/catalog", "/v1/execute", "/v1/approvals", "/v1/audit"}
    allowed = allowed or bool(re.fullmatch(r"/v1/approvals/apr_[0-9a-f]{32}(?:/decision)?", route))
    if not allowed or (method == "POST" and not route.endswith("/decision") and route != "/v1/execute"):
        raise DeviceBridgeError("Unsupported device agent route.")
    body = None if payload is None else json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if body is not None and len(body) > MAX_BODY:
        raise DeviceBridgeError("Device agent request exceeds the configured size limit.")
    request = urllib.request.Request(f"http://127.0.0.1:{config['port']}{route}", data=body, method=method,
        headers={"Authorization": f"Bearer {config['token']}", "Content-Type": "application/json", "Accept": "application/json", "Host": f"127.0.0.1:{config['port']}", "Connection": "close"})
    try:
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise DeviceBridgeError("Device agent response exceeds the configured size limit.")
        data = json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read(4096).decode("utf-8", errors="replace")
        raise DeviceBridgeError(f"Device agent HTTP {exc.code}: {detail[:700]}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DeviceBridgeError(f"Device agent is not reachable on 127.0.0.1:{config['port']}: {exc}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DeviceBridgeError("Device agent returned invalid JSON.") from exc
    if not isinstance(data, dict):
        raise DeviceBridgeError("Device agent returned an invalid response shape.")
    if data.get("ok") is False:
        raise DeviceBridgeError(str(data.get("error", "Device agent operation failed"))[:1000])
    return data


def device_agent_status() -> dict[str, Any]:
    try:
        config = _read_config()
    except DeviceBridgeError as exc:
        return {"configured": False, "reachable": False, "token_exposed": False, "error": str(exc)}
    try:
        health = _request("GET", "/health", timeout=3.0)
        return {"configured": True, "reachable": bool(health.get("ok")), "host": "127.0.0.1", "port": config["port"],
                "agent_version": health.get("agent_version"), "platform": health.get("platform"),
                "capabilities": health.get("capabilities", []), "permissions": health.get("permissions", {}), "token_exposed": False}
    except DeviceBridgeError as exc:
        return {"configured": True, "reachable": False, "host": "127.0.0.1", "port": config["port"], "token_exposed": False, "error": str(exc)}


def execute_device_action(action: str, arguments: dict[str, Any] | None = None, *, confirmed: bool = False) -> dict[str, Any]:
    if not isinstance(action, str) or len(action) > 80:
        raise DeviceBridgeError("action must be a short string.")
    if not isinstance(arguments, dict):
        raise DeviceBridgeError("arguments must be an object.")
    if not isinstance(confirmed, bool):
        raise DeviceBridgeError("confirmed must be boolean.")
    response = _request("POST", "/v1/execute", {"action": action, "arguments": arguments, "confirmed": confirmed}, timeout=45.0)
    result = response.get("result")
    return result if isinstance(result, dict) else response


def device_agent_approvals() -> dict[str, Any]:
    response = _request("GET", "/v1/approvals", timeout=5.0)
    return {"approvals": response.get("approvals", []), "pending": response.get("pending", 0),
            "approval_required": response.get("approval_required", True), "ttl_seconds": response.get("ttl_seconds", 180)}


def device_agent_approval_audit(limit: int = 500) -> dict[str, Any]:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 2000:
        raise DeviceBridgeError("limit must be between 1 and 2000.")
    response = _request("GET", "/v1/audit", timeout=8.0)
    return {"valid": bool(response.get("valid")), "events": response.get("events", []),
            "total": response.get("total", 0), "head_hash": response.get("head_hash"),
            "error": response.get("error")}


def device_agent_action_status(approval_id: str) -> dict[str, Any]:
    if not isinstance(approval_id, str) or not re.fullmatch(r"apr_[0-9a-f]{32}", approval_id):
        raise DeviceBridgeError("approval_id is invalid.")
    response = _request("GET", f"/v1/approvals/{approval_id}", timeout=5.0)
    item = response.get("approval")
    if not isinstance(item, dict):
        raise DeviceBridgeError("Device agent approval status is malformed.")
    return item


def device_agent_decide_approval(approval_id: str, decision: str) -> dict[str, Any]:
    if not isinstance(approval_id, str) or not re.fullmatch(r"apr_[0-9a-f]{32}", approval_id):
        raise DeviceBridgeError("approval_id is invalid.")
    if decision not in {"approve", "deny"}:
        raise DeviceBridgeError("decision must be approve or deny.")
    response = _request("POST", f"/v1/approvals/{approval_id}/decision", {"decision": decision}, timeout=55.0)
    item = response.get("approval")
    if not isinstance(item, dict):
        raise DeviceBridgeError("Device agent approval response is malformed.")
    return item


def device_agent_catalog() -> dict[str, Any]:
    return _request("GET", "/v1/catalog", timeout=5.0)
