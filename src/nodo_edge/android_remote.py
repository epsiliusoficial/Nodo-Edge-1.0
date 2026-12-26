"""Secure client for NODO's remote Android build-and-test worker.

The client never runs remote source locally. It uploads only the NODO-managed
Android subproject (excluding credentials, caches and build outputs), verifies
all returned artifact hashes and stores APK/screenshot artifacts privately.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import io
import json
import os
import re
import urllib.parse
import zipfile
from datetime import datetime, timezone
from typing import Any

from . import net_policy
from .config import secure_private_directory, secure_private_file
from .android_studio import AndroidAppError, AndroidAppStudio, MAX_SCREENSHOT_BYTES

MAX_SOURCE_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_REMOTE_RESPONSE_BYTES = 260 * 1024 * 1024
MAX_REMOTE_APK_BYTES = 150 * 1024 * 1024
MAX_SOURCE_FILES = 2000
PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")


class AndroidRemoteError(AndroidAppError):
    """Safe remote-worker configuration, transport or protocol error."""


class AndroidRemoteRunner:
    def __init__(self, studio: AndroidAppStudio) -> None:
        self.studio = studio

    @staticmethod
    def _config() -> tuple[str, str]:
        endpoint = os.environ.get("NODO_ANDROID_REMOTE_URL", "").strip().rstrip("/")
        token = os.environ.get("NODO_ANDROID_REMOTE_TOKEN", "").strip()
        if not endpoint or not token:
            raise AndroidRemoteError(
                "Remote Android mode is not configured. Set NODO_ANDROID_REMOTE_URL and "
                "NODO_ANDROID_REMOTE_TOKEN once; the remote worker must already be deployed."
            )
        if len(token) < 32 or len(token) > 512:
            raise AndroidRemoteError("NODO_ANDROID_REMOTE_TOKEN must contain 32-512 characters.")
        try:
            parsed = urllib.parse.urlsplit(endpoint)
            port = parsed.port
        except ValueError as exc:
            raise AndroidRemoteError("NODO_ANDROID_REMOTE_URL is not a valid URL.") from exc
        if parsed.scheme != "https":
            local_hosts = {"localhost", "127.0.0.1", "::1"}
            if not (parsed.scheme == "http" and parsed.hostname in local_hosts and os.environ.get("NODO_ANDROID_REMOTE_ALLOW_HTTP_LOCAL") == "1"):
                raise AndroidRemoteError("Remote Android worker requires HTTPS; plain HTTP is allowed only for localhost with explicit development opt-in.")
        if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise AndroidRemoteError("Remote worker URL must have a hostname and cannot contain credentials, query strings or fragments.")
        if parsed.path not in {"", "/"}:
            raise AndroidRemoteError("Remote worker URL must be an origin only, without a path prefix.")
        if port is not None and not 1 <= port <= 65535:
            raise AndroidRemoteError("Remote worker URL has an invalid port.")
        return endpoint, token

    @classmethod
    def configured(cls) -> bool:
        try:
            cls._config()
            return True
        except AndroidRemoteError:
            return False

    @staticmethod
    def _open(url: str, token: str, *, method: str = "GET", payload: bytes | None = None, timeout: int = 30) -> bytes:
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json", "User-Agent": "NODO-Android-Remote/1.0"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(payload))
        limit_error = "Remote worker response exceeded NODO's size limit."
        parsed = urllib.parse.urlsplit(url)
        try:
            if parsed.scheme == "http":
                # Explicit development opt-in, loopback only (validated in _config).
                connection = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=timeout)
                try:
                    connection.request(method, parsed.path or "/", body=payload, headers=headers)
                    response = connection.getresponse()
                    status, data = response.status, response.read(MAX_REMOTE_RESPONSE_BYTES + 1)
                finally:
                    connection.close()
            else:
                result = net_policy.https_request(
                    url, method=method, body=payload, headers=headers, timeout=timeout,
                    max_bytes=MAX_REMOTE_RESPONSE_BYTES,
                )
                status, data = result.status, result.body
        except net_policy.EgressBlocked as exc:
            raise AndroidRemoteError(
                f"Remote worker blocked by egress policy: {exc} "
                f"For a worker on your own network add it to {net_policy.ALLOW_ENV}."
            ) from exc
        except TimeoutError as exc:
            raise AndroidRemoteError("Remote Android worker request timed out.") from exc
        except (OSError, http.client.HTTPException) as exc:
            raise AndroidRemoteError(f"Could not reach the configured Android worker: {type(exc).__name__}.") from exc
        if len(data) > MAX_REMOTE_RESPONSE_BYTES:
            raise AndroidRemoteError(limit_error)
        if status != 200:
            detail = data[:1500].decode("utf-8", errors="replace")
            raise AndroidRemoteError(f"Remote worker rejected the request (HTTP {status}): {detail}")
        return data

    def status(self) -> dict[str, Any]:
        endpoint, token = self._config()
        raw = self._open(endpoint + "/health", token, timeout=12)
        try:
            report = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AndroidRemoteError("Remote worker health response was not valid JSON.") from exc
        if not isinstance(report, dict) or report.get("service") != "nodo-android-worker":
            raise AndroidRemoteError("Remote endpoint did not identify itself as a NODO Android worker.")
        return {"configured": True, "reachable": True, "endpoint_host": urllib.parse.urlsplit(endpoint).hostname, **report}

    def _source_archive(self, project_id: Any) -> tuple[bytes, dict[str, Any]]:
        safe_id = self.studio._project_id(project_id)
        android, metadata = self.studio._metadata(safe_id)
        if metadata.get("project_id") != safe_id:
            raise AndroidRemoteError("Android project metadata does not match its ID.")
        buffer = io.BytesIO()
        excluded_dirs = {".gradle", "build", ".idea", ".nodo-captures", ".git", "captures"}
        excluded_names = {"local.properties", "gradle-wrapper.jar"}
        excluded_suffixes = {".jks", ".keystore", ".p12", ".pfx", ".pem", ".key"}
        files = 0
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for path in sorted(android.rglob("*")):
                if path.is_symlink():
                    raise AndroidRemoteError("Remote upload blocked: Android project contains a symbolic link.")
                if path.is_dir():
                    continue
                relative = path.relative_to(android)
                if any(part in excluded_dirs for part in relative.parts) or path.name in excluded_names or path.name.startswith(".env") or path.suffix.casefold() in excluded_suffixes:
                    continue
                if len(relative.parts) > 16:
                    raise AndroidRemoteError("Remote upload blocked: Android project path is too deep.")
                if path.stat().st_size > 15 * 1024 * 1024:
                    raise AndroidRemoteError(f"Remote upload blocked: file {relative.as_posix()} is larger than 15 MiB.")
                archive.write(path, "android/" + relative.as_posix())
                files += 1
                if files > MAX_SOURCE_FILES:
                    raise AndroidRemoteError(f"Remote upload blocked: more than {MAX_SOURCE_FILES} files.")
        raw = buffer.getvalue()
        if not raw or len(raw) > MAX_SOURCE_ARCHIVE_BYTES:
            raise AndroidRemoteError("Remote Android source archive is empty or exceeds 20 MiB.")
        self.studio._verify_managed_build_files(android, metadata)
        return raw, metadata

    @staticmethod
    def _validate_apk(raw: bytes, expected_sha256: str) -> None:
        if not isinstance(raw, bytes) or not 64 <= len(raw) <= MAX_REMOTE_APK_BYTES:
            raise AndroidRemoteError("Remote worker returned an empty or oversized APK (remote limit: 150 MiB).")
        digest = hashlib.sha256(raw).hexdigest()
        if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or digest != expected_sha256:
            raise AndroidRemoteError("Remote APK SHA-256 does not match the worker's manifest.")
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                names = set(archive.namelist())
                if "AndroidManifest.xml" not in names or not any(name.startswith("classes") and name.endswith(".dex") for name in names):
                    raise AndroidRemoteError("Remote artifact is not a structurally valid Android APK.")
                if archive.testzip() is not None:
                    raise AndroidRemoteError("Remote APK contains a corrupted ZIP member.")
        except zipfile.BadZipFile as exc:
            raise AndroidRemoteError("Remote worker returned an invalid APK archive.") from exc

    def pipeline(self, project_id: Any, variant: str = "debug", timeout_seconds: int = 900, ui_steps: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        if variant != "debug":
            raise AndroidRemoteError("Automatic remote visual testing currently supports debug APKs. Build unsigned release artifacts separately.")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 60 <= timeout_seconds <= 1800:
            raise AndroidRemoteError("timeout_seconds must be between 60 and 1800.")
        if ui_steps is not None and (not isinstance(ui_steps, list) or len(ui_steps) > 40):
            raise AndroidRemoteError("ui_steps must contain no more than 40 bounded operations.")
        archive, metadata = self._source_archive(project_id)
        endpoint, token = self._config()
        payload = {
            "schema": "nodo.android.remote-pipeline.v1",
            "project_id": self.studio._project_id(project_id),
            "variant": variant,
            "timeout_seconds": timeout_seconds,
            "run_tests": True,
            "ui_steps": ui_steps or [],
            "source_sha256": hashlib.sha256(archive).hexdigest(),
            "source_archive_base64": base64.b64encode(archive).decode("ascii"),
            "project_metadata": metadata,
        }
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        raw = self._open(endpoint + "/v1/android/pipeline", token, method="POST", payload=body, timeout=timeout_seconds + 120)
        try:
            report = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AndroidRemoteError("Remote pipeline response was not valid JSON.") from exc
        if not isinstance(report, dict) or report.get("schema") != "nodo.android.remote-result.v1":
            raise AndroidRemoteError("Remote worker returned an unsupported pipeline response.")
        if report.get("project_id") != self.studio._project_id(project_id):
            raise AndroidRemoteError("Remote worker response project ID mismatch.")
        encoded_apk = report.pop("apk_base64", None)
        expected_hash = report.get("apk_sha256")
        if not isinstance(encoded_apk, str) or len(encoded_apk) > (MAX_REMOTE_APK_BYTES * 4 // 3 + 16):
            raise AndroidRemoteError("Remote worker omitted the APK or exceeded the artifact limit.")
        try:
            apk_bytes = base64.b64decode(encoded_apk, validate=True)
        except (ValueError, base64.binascii.Error) as exc:
            raise AndroidRemoteError("Remote worker APK payload is not valid base64.") from exc
        self._validate_apk(apk_bytes, expected_hash)
        project = self.studio._project(project_id)
        android = self.studio._android_dir(project_id)
        artifacts_root = android / "artifacts"
        artifact_dir = artifacts_root / "remote"
        if artifacts_root.is_symlink() or artifact_dir.is_symlink():
            raise AndroidRemoteError("Remote artifact directory cannot contain symbolic links.")
        artifact_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        secure_private_directory(artifact_dir)
        apk_path = artifact_dir / "app-debug.apk"
        apk_path.write_bytes(apk_bytes)
        secure_private_file(apk_path)
        report["apk_path"] = apk_path.relative_to(project).as_posix()
        report["apk_bytes"] = len(apk_bytes)
        screenshot = report.pop("screenshot_base64", None)
        if isinstance(screenshot, str):
            try:
                image_bytes = base64.b64decode(screenshot, validate=True)
            except (ValueError, base64.binascii.Error) as exc:
                raise AndroidRemoteError("Remote screenshot payload is not valid base64.") from exc
            if not image_bytes.startswith(b"\x89PNG\r\n\x1a\n") or len(image_bytes) > MAX_SCREENSHOT_BYTES:
                raise AndroidRemoteError("Remote screenshot is invalid or oversized.")
            capture_dir = android / ".nodo-captures"
            if capture_dir.is_symlink():
                raise AndroidRemoteError("Remote capture directory cannot be a symbolic link.")
            capture_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            image_path = capture_dir / f"remote_{stamp}.png"
            image_path.write_bytes(image_bytes)
            secure_private_file(image_path)
            report["screenshot_path"] = image_path.relative_to(project).as_posix()
            report["screenshot_base64"] = screenshot
            report["screenshot_mime_type"] = "image/png"
        return report


    def status_report(self) -> dict[str, Any]:
        if not self.configured():
            return {
                "schema": "nodo.android.remote-status.v1", "configured": False,
                "reachable": False, "mode": "local_or_unconfigured",
                "message": "No remote worker is configured. Local Android toolchain remains available if installed.",
            }
        try:
            report = self.status()
            return {"schema": "nodo.android.remote-status.v1", "configured": True, "reachable": True, "mode": "remote", **report}
        except AndroidRemoteError as exc:
            return {
                "schema": "nodo.android.remote-status.v1", "configured": True,
                "reachable": False, "mode": "remote_unreachable", "error": str(exc),
            }

    def auto_pipeline(
        self,
        project_id: Any,
        backend: str = "auto",
        variant: str = "debug",
        timeout_seconds: int = 900,
        start_emulator: bool = True,
        avd_name: str | None = None,
        device_id: str | None = None,
        ui_steps: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Build, install, launch, inspect and test with one tool call.

        Auto mode prefers the remote worker (so client machines need no Android
        SDK/JDK/Gradle/Emulator), falling back to the local toolchain if absent.
        Physical devices are never selected implicitly.
        """
        if backend not in {"auto", "local", "remote"}:
            raise AndroidRemoteError("backend must be auto, local or remote.")
        if variant != "debug":
            raise AndroidRemoteError("Automated visual pipeline currently supports debug APKs. Use dev_android_build for unsigned release output.")
        if not isinstance(start_emulator, bool):
            raise AndroidRemoteError("start_emulator must be boolean.")
        if device_id is not None and (not isinstance(device_id, str) or not re.fullmatch(r"emulator-\d+", device_id)):
            raise AndroidRemoteError("Automatic mode accepts only an emulator serial; physical devices require the explicit device tools.")
        if avd_name is not None and (not isinstance(avd_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", avd_name)):
            raise AndroidRemoteError("avd_name contains unsupported characters.")
        if ui_steps is None:
            ui_steps = []
        if not isinstance(ui_steps, list) or len(ui_steps) > 40:
            raise AndroidRemoteError("ui_steps must contain no more than 40 operations.")

        selected_backend = backend
        remote_available = self.configured()
        remote_preflight = None
        if backend == "auto":
            if remote_available:
                remote_preflight = self.status_report()
                remote_available = bool(remote_preflight.get("reachable") and remote_preflight.get("ready") and remote_preflight.get("runtime_test_ready"))
            selected_backend = "remote" if remote_available else "local"
        if selected_backend == "remote":
            preflight = self.status_report()
            if not preflight.get("reachable") or not preflight.get("ready") or not preflight.get("runtime_test_ready"):
                raise AndroidRemoteError("Remote worker is reachable but not build-ready: " + str(preflight.get("error") or preflight.get("readiness", "check its JDK/Gradle/Android SDK and AVD configuration")))
            return self.pipeline(project_id, variant, timeout_seconds, ui_steps)

        environment = self.studio.environment()
        if not environment.get("build_ready"):
            remote_hint = " The configured remote worker is unavailable for full build-and-test: " + str(remote_preflight.get("error") or remote_preflight.get("readiness") or "it is not runtime-test-ready") if remote_preflight else ""
            raise AndroidRemoteError(
                "Local Android toolchain is not ready and no reachable remote worker is available. "
                "Deploy NODO's remote worker once and set NODO_ANDROID_REMOTE_URL/TOKEN, "
                "or install the local JDK/Gradle/Android SDK." + remote_hint
            )
        build = self.studio.build(project_id, variant, timeout_seconds=timeout_seconds)
        devices_report = self.studio.devices()
        emulators = sorted(
            (item for item in devices_report.get("devices", []) if item.get("kind") == "emulator" and item.get("state") == "device"),
            key=lambda item: item.get("serial", ""),
        )
        newly_started = False
        if device_id:
            match = next((item for item in emulators if item.get("serial") == device_id), None)
            if not match:
                raise AndroidRemoteError("Requested emulator serial is not online in dev_android_devices.")
            selected_device = device_id
        elif emulators:
            selected_device = emulators[0]["serial"]
        elif start_emulator:
            avds = self.studio.list_emulators().get("avds", [])
            chosen_avd = avd_name or (avds[0] if avds else None)
            if not chosen_avd:
                return {
                    "schema": "nodo.android.auto-pipeline.v1", "status": "built_needs_emulator",
                    "backend": "local", "project_id": self.studio._project_id(project_id),
                    "build": build, "remote_fallback": remote_preflight if remote_preflight and not remote_preflight.get("reachable") else None,
                "next_action": "Create an AVD or configure the NODO remote Android worker.",
                }
            started = self.studio.start_emulator(chosen_avd, headless=True, gpu_mode="auto", timeout_seconds=240)
            selected_device = started["device_id"]
            newly_started = True
        else:
            return {
                "schema": "nodo.android.auto-pipeline.v1", "status": "built_needs_emulator",
                "backend": "local", "project_id": self.studio._project_id(project_id),
                "build": build, "remote_fallback": remote_preflight if remote_preflight and not remote_preflight.get("reachable") else None,
                "next_action": "Set start_emulator=true or connect an emulator.",
            }

        try:
            install = self.studio.install(project_id, selected_device, variant)
            launch = self.studio.launch(project_id, selected_device, variant)
            import time
            time.sleep(1.0)
            capture = self.studio.capture(project_id, selected_device)
            hierarchy = self.studio._ui_hierarchy(self.studio._adb(), selected_device)
            crash = self.studio.logcat_errors(project_id, selected_device)
            ui_report = self.studio.ui_test(project_id, selected_device, ui_steps) if ui_steps else None
            screenshot = capture.pop("screenshot_base64", None)
            status = "passed" if not crash.get("fatal_exception_found") and bool(hierarchy) and (not ui_report or ui_report.get("status") == "passed") else "needs_attention"
            project = self.studio._project(project_id)
            apk, metadata = self.studio._apk(project_id, variant)
            return {
                "schema": "nodo.android.auto-pipeline.v1", "status": status,
                "backend": "local", "project_id": self.studio._project_id(project_id),
                "package_name": metadata["package_name"], "device_id": selected_device,
                "build": build, "install": install, "launch": launch,
                "apk_path": apk.relative_to(project).as_posix(), "apk_sha256": self.studio._sha(apk),
                "capture": capture, "screenshot_base64": screenshot, "screenshot_mime_type": "image/png",
                "visible_ui_nodes": hierarchy[:120],
                "fatal_exception_found": crash.get("fatal_exception_found", False),
                "crash_excerpt": crash.get("crash_excerpt", ""), "ui_test": ui_report,
                "emulator_stopped_after_pipeline": newly_started,
                "checks": ["managed Gradle integrity", "APK build", "APK installation", "app launch", "PNG capture", "UI hierarchy", "AndroidRuntime crash scan"] + (["bounded UI assertions/actions"] if ui_report else []),
            }
        finally:
            if newly_started:
                try:
                    self.studio.stop_emulator(selected_device, force=True)
                except AndroidAppError:
                    pass
