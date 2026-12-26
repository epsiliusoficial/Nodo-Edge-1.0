"""Optional NODO Android remote build worker API.

Deploy this service once on a private Linux build host with JDK, Gradle,
Android SDK and a NODO-owned AVD. Client PCs do not need that toolchain.
Uploaded Android projects are extracted with strict ZIP/path limits and built
only after AndroidAppStudio verifies NODO-managed Gradle files.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import io
import json
import os
import re
import tempfile
import threading
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from .android_studio import AndroidAppError, AndroidAppStudio

MAX_REQUEST_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_UNPACKED_BYTES = 80 * 1024 * 1024
MAX_FILES = 2000
MAX_REMOTE_APK_BYTES = 150 * 1024 * 1024
MAX_JSON_DEPTH = 16
PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")


def _safe_extract_android_archive(raw: bytes, destination: Path) -> int:
    if not raw or len(raw) > MAX_ARCHIVE_BYTES:
        raise AndroidAppError("Source archive is empty or exceeds the worker's 20 MiB limit.")
    total = 0
    count = 0
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as exc:
        raise AndroidAppError("Uploaded source archive is not a valid ZIP.") from exc
    with archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            count += 1
            if count > MAX_FILES:
                raise AndroidAppError("Source archive contains too many files.")
            name = info.filename
            path = PurePosixPath(name)
            mode = (info.external_attr >> 16) & 0o170000
            if path.is_absolute() or ".." in path.parts or "\\" in name or not path.parts or path.parts[0] != "android":
                raise AndroidAppError("Source archive contains an unsafe path.")
            if mode == 0o120000:
                raise AndroidAppError("Source archive cannot contain symbolic links.")
            if len(path.parts) > 18 or info.file_size > 15 * 1024 * 1024:
                raise AndroidAppError("Source archive contains a path or file larger than the worker limit.")
            total += info.file_size
            if total > MAX_UNPACKED_BYTES:
                raise AndroidAppError("Unpacked Android project exceeds 80 MiB.")
            output = destination.joinpath(*path.parts)
            try:
                output.resolve().relative_to(destination.resolve())
            except ValueError as exc:
                raise AndroidAppError("Source archive path escaped its project directory.") from exc
            output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if output.exists() or output.is_symlink():
                raise AndroidAppError("Source archive contains duplicate paths.")
            with archive.open(info, "r") as source, output.open("xb") as target:
                remaining = info.file_size
                while remaining:
                    chunk = source.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise AndroidAppError("Source archive ended unexpectedly.")
                    target.write(chunk)
                    remaining -= len(chunk)
                if source.read(1):
                    raise AndroidAppError("Source archive member exceeded its declared size.")
    required = [
        destination / "android" / "settings.gradle.kts",
        destination / "android" / "build.gradle.kts",
        destination / "android" / "gradle.properties",
        destination / "android" / "app" / "build.gradle.kts",
        destination / "android" / "app" / "src" / "main" / "AndroidManifest.xml",
    ]
    if any(not item.is_file() or item.is_symlink() for item in required):
        raise AndroidAppError("Uploaded project is missing required NODO-managed Android files.")
    return count


def _validate_json_depth(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise AndroidAppError("Request JSON is nested too deeply.")
    if isinstance(value, dict):
        for child in value.values():
            _validate_json_depth(child, depth + 1)
    elif isinstance(value, list):
        if len(value) > 2000:
            raise AndroidAppError("Request JSON contains an oversized array.")
        for child in value:
            _validate_json_depth(child, depth + 1)


def _configured_avds() -> list[str]:
    raw = os.environ.get("NODO_ANDROID_WORKER_AVD_MATRIX", "")
    if not raw.strip():
        raw = os.environ.get("NODO_ANDROID_WORKER_AVD", "")
    names = [item.strip() for item in raw.split(",") if item.strip()]
    if len(names) > 4 or any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", item) for item in names):
        raise AndroidAppError("Worker AVD matrix must contain at most four safe AVD names.")
    return names


def _worker_pipeline(payload: dict[str, Any]) -> dict[str, Any]:
    project_id = payload.get("project_id")
    variant = payload.get("variant", "debug")
    timeout_seconds = payload.get("timeout_seconds", 900)
    if not isinstance(project_id, str) or not PROJECT_ID_RE.fullmatch(project_id):
        raise AndroidAppError("Invalid project_id.")
    if variant != "debug":
        raise AndroidAppError("Remote visual pipeline currently accepts debug APKs only.")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 60 <= timeout_seconds <= 1800:
        raise AndroidAppError("timeout_seconds must be between 60 and 1800.")
    metadata = payload.get("project_metadata")
    if not isinstance(metadata, dict) or metadata.get("schema") != "nodo.android.project.v1" or metadata.get("project_id") != project_id:
        raise AndroidAppError("Project metadata is missing or does not match project_id.")
    encoded = payload.get("source_archive_base64")
    if not isinstance(encoded, str) or len(encoded) > (MAX_ARCHIVE_BYTES * 4 // 3 + 16):
        raise AndroidAppError("Source archive is missing or too large.")
    try:
        archive_raw = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise AndroidAppError("Source archive is not valid base64.") from exc
    expected_sha = payload.get("source_sha256")
    actual_sha = hashlib.sha256(archive_raw).hexdigest()
    if not isinstance(expected_sha, str) or not hmac.compare_digest(expected_sha, actual_sha):
        raise AndroidAppError("Source archive SHA-256 mismatch.")
    ui_steps = payload.get("ui_steps", [])
    if not isinstance(ui_steps, list) or len(ui_steps) > 40:
        raise AndroidAppError("ui_steps must be an array of no more than 40 operations.")

    with tempfile.TemporaryDirectory(prefix="nodo-android-worker-") as temporary:
        projects_root = Path(temporary) / "projects"
        project_root = projects_root / project_id
        project_root.mkdir(parents=True, mode=0o700)
        file_count = _safe_extract_android_archive(archive_raw, project_root)
        metadata_dir = projects_root / ".nodo_android" / project_id
        metadata_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        metadata_file = metadata_dir / "project.json"
        metadata_file.write_text(json.dumps(metadata, ensure_ascii=False), encoding="utf-8")
        configured_cache = os.environ.get("NODO_ANDROID_WORKER_GRADLE_HOME", "").strip()
        cache_home = Path(configured_cache).expanduser() if configured_cache else (Path.home() / ".cache" / "nodo-android-worker" / "gradle-home")
        studio = AndroidAppStudio(projects_root, gradle_home=cache_home)
        # build() verifies the exact NODO-generated hashes and refuses agent-supplied Gradle logic.
        build = studio.build(project_id, variant, timeout_seconds=timeout_seconds, approve_sensitive_permissions=False)
        apk_path, _ = studio._apk(project_id, variant)
        apk_raw = apk_path.read_bytes()
        if len(apk_raw) > MAX_REMOTE_APK_BYTES:
            raise AndroidAppError("Built APK exceeds the remote worker's 150 MiB artifact limit.")

        tests: dict[str, Any] = {"status": "not_run", "reason": "No remote emulator AVD is configured."}
        screenshot_base64 = None
        avd_names = _configured_avds()
        if payload.get("run_tests", True):
            try:
                devices = studio.devices()
            except AndroidAppError as exc:
                devices = {"devices": []}
                tests = {"status": "not_run", "reason": f"Worker build succeeded, but ADB is unavailable: {str(exc)[:300]}"}
            matrix: list[dict[str, Any]] = []
            running_emulators = sorted(
                (item["serial"] for item in devices.get("devices", []) if item.get("kind") == "emulator" and item.get("state") == "device")
            )
            targets: list[tuple[str | None, str]] = []
            if avd_names:
                targets = [(name, "") for name in avd_names]
            elif running_emulators:
                targets = [(None, running_emulators[0])]
            for avd in targets:
                configured_avd, existing_device = avd
                device_id = existing_device
                started_by_worker = False
                profile_name = configured_avd or "connected-emulator"
                try:
                    if configured_avd:
                        started = studio.start_emulator(configured_avd, headless=True, gpu_mode="auto", timeout_seconds=240)
                        device_id = started["device_id"]
                        started_by_worker = True
                    if not device_id:
                        raise AndroidAppError("No emulator serial available.")
                    install = studio.install(project_id, device_id, variant)
                    launch = studio.launch(project_id, device_id, variant)
                    import time
                    time.sleep(1.0)
                    capture = studio.capture(project_id, device_id)
                    screenshot = capture.pop("screenshot_base64", None)
                    if screenshot_base64 is None:
                        screenshot_base64 = screenshot
                    hierarchy = studio._ui_hierarchy(studio._adb(), device_id)
                    crash = studio.logcat_errors(project_id, device_id)
                    ui_report = studio.ui_test(project_id, device_id, ui_steps) if ui_steps else None
                    profile_status = "passed" if not crash["fatal_exception_found"] and bool(hierarchy) and (not ui_report or ui_report["status"] == "passed") else "needs_attention"
                    matrix.append({
                        "profile": profile_name, "device_id": device_id, "status": profile_status,
                        "install": install, "launch": launch, "screenshot": capture,
                        "visible_ui_nodes": hierarchy[:120], "fatal_exception_found": crash["fatal_exception_found"],
                        "crash_excerpt": crash["crash_excerpt"], "ui_test": ui_report,
                    })
                except AndroidAppError as exc:
                    matrix.append({"profile": profile_name, "device_id": device_id, "status": "failed", "reason": str(exc)[:1000]})
                finally:
                    if started_by_worker and device_id:
                        try:
                            studio.stop_emulator(device_id, force=True)
                        except AndroidAppError:
                            pass
            if matrix:
                tests = {
                    "status": "passed" if all(item["status"] == "passed" for item in matrix) else "needs_attention",
                    "matrix_profiles": len(matrix), "matrix": matrix,
                    "device_id": matrix[0].get("device_id"),
                    "note": "Each configured AVD was booted/tested sequentially; screenshots are returned for the first successful profile.",
                }
            elif tests.get("status") == "not_run":
                tests["reason"] = tests.get("reason", "No connected emulator or configured AVD was available.")

        return {
            "schema": "nodo.android.remote-result.v1",
            "status": "passed" if tests.get("status") == "passed" else ("built_needs_device" if tests.get("status") == "not_run" else "needs_attention"),
            "project_id": project_id,
            "variant": variant,
            "source_sha256": actual_sha,
            "source_files": file_count,
            "build": {key: build.get(key) for key in ("status", "variant", "package_name", "min_sdk", "target_sdk", "compile_sdk", "apk_bytes", "sha256", "duration_seconds") if key in build},
            "apk_sha256": hashlib.sha256(apk_raw).hexdigest(),
            "apk_bytes": len(apk_raw),
            "apk_base64": base64.b64encode(apk_raw).decode("ascii"),
            "tests": tests,
            "screenshot_base64": screenshot_base64,
            "worker": {"service": "nodo-android-worker", "version": "1.0", "avd_profiles_configured": len(avd_names), "persistent_gradle_cache": True},
        }


def create_app() -> FastAPI:
    app = FastAPI(title="NODO Android Remote Worker", version="1.0.0", docs_url=None, redoc_url=None)
    try:
        configured_parallel = int(os.environ.get("NODO_ANDROID_WORKER_CONCURRENCY", "1"))
    except ValueError:
        configured_parallel = 1
    max_parallel = max(1, min(4, configured_parallel))
    app.state.pipeline_slots = threading.BoundedSemaphore(max_parallel)
    app.state.max_parallel = max_parallel

    @app.get("/health")
    async def health(request: Request):
        token = os.environ.get("NODO_ANDROID_WORKER_TOKEN", "")
        if not token or len(token) < 32:
            raise HTTPException(status_code=503, detail="worker token is not configured")
        supplied = request.headers.get("authorization", "")
        expected = "Bearer " + token
        if not hmac.compare_digest(supplied, expected):
            raise HTTPException(status_code=401, detail="unauthorized")
        avds = _configured_avds()
        with tempfile.TemporaryDirectory(prefix="nodo-android-health-") as temporary:
            studio_probe = AndroidAppStudio(Path(temporary) / "projects")
            probe = studio_probe.environment()
            running_emulator = False
            if probe.get("device_tools_ready"):
                try:
                    running_emulator = any(
                        item.get("kind") == "emulator" and item.get("state") == "device"
                        for item in studio_probe.devices().get("devices", [])
                    )
                except AndroidAppError:
                    running_emulator = False
        build_ready = bool(probe.get("build_ready"))
        device_ready = bool(probe.get("device_tools_ready"))
        emulator_binary = bool(probe.get("toolchain", {}).get("emulator", {}).get("available"))
        runtime_ready = device_ready and (running_emulator or (bool(avds) and emulator_binary))
        return {
            "service": "nodo-android-worker", "version": "1.0", "ready": build_ready,
            "build_ready": build_ready, "device_tools_ready": device_ready,
            "runtime_test_ready": runtime_ready, "running_emulator_detected": running_emulator,
            "remote_emulator_configured": bool(avds), "configured_avd_profiles": len(avds),
            "readiness": "ready" if build_ready else "missing JDK, Gradle or Android SDK components",
            "max_source_archive_bytes": MAX_ARCHIVE_BYTES, "max_apk_bytes": MAX_REMOTE_APK_BYTES,
            "parallel_jobs": app.state.max_parallel,
        }

    @app.post("/v1/android/pipeline")
    async def pipeline(request: Request):
        token = os.environ.get("NODO_ANDROID_WORKER_TOKEN", "")
        if not token or len(token) < 32:
            raise HTTPException(status_code=503, detail="worker token is not configured")
        supplied = request.headers.get("authorization", "")
        if not hmac.compare_digest(supplied, "Bearer " + token):
            raise HTTPException(status_code=401, detail="unauthorized")
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_REQUEST_BYTES:
                    raise HTTPException(status_code=413, detail="request too large")
            except ValueError:
                raise HTTPException(status_code=400, detail="invalid content-length")
        chunks = bytearray()
        async for chunk in request.stream():
            if len(chunks) + len(chunk) > MAX_REQUEST_BYTES:
                raise HTTPException(status_code=413, detail="request too large")
            chunks.extend(chunk)
        try:
            payload = json.loads(chunks.decode("utf-8"))
            if not isinstance(payload, dict) or payload.get("schema") != "nodo.android.remote-pipeline.v1":
                raise AndroidAppError("Unsupported remote pipeline request schema.")
            _validate_json_depth(payload)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="invalid JSON request") from exc
        except AndroidAppError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not app.state.pipeline_slots.acquire(blocking=False):
            raise HTTPException(status_code=429, detail="worker is at its configured concurrency limit")
        try:
            result = await asyncio.to_thread(_worker_pipeline, payload)
            return JSONResponse(result)
        except AndroidAppError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            # Do not return exception messages or host paths to untrusted clients.
            raise HTTPException(status_code=500, detail=f"worker failed safely ({type(exc).__name__})") from exc
        finally:
            app.state.pipeline_slots.release()

    return app


def main() -> None:
    import argparse
    import uvicorn

    parser = argparse.ArgumentParser(description="Run the optional NODO Android remote worker.")
    parser.add_argument("--host", default=os.environ.get("NODO_ANDROID_WORKER_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("NODO_ANDROID_WORKER_PORT", "8766")))
    args = parser.parse_args()
    if not os.environ.get("NODO_ANDROID_WORKER_TOKEN") or len(os.environ["NODO_ANDROID_WORKER_TOKEN"]) < 32:
        parser.error("Set NODO_ANDROID_WORKER_TOKEN to a random secret of at least 32 characters.")
    if args.host not in {"127.0.0.1", "::1", "localhost"} and os.environ.get("NODO_ANDROID_WORKER_TLS_TERMINATED") != "1":
        parser.error("For non-loopback binding, terminate HTTPS at a reverse proxy and set NODO_ANDROID_WORKER_TLS_TERMINATED=1.")
    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info", access_log=False)


app = create_app()
