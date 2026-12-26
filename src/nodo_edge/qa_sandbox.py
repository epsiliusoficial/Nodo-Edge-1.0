"""Opt-in, fail-closed OCI runner for project-owned Python test suites.

The project is snapshotted read-only, execution has no network or host secrets, and
only the fixed pytest runner is invoked. This is containment, not a security proof.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import tool_environment
from .sandbox import SandboxError, SandboxLimits, OciSandbox, _PINNED_BASE_IMAGE_RE

_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
_QA_TARGETS = {"tests", "qa/tests"}
_IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build", ".nodo", "secrets", "credentials"}
_SENSITIVE_NAMES = {".env", ".env.local", "id_rsa", "id_ed25519", "authorized_keys", "credentials.json", "secrets.json"}
_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".p7b", ".p7c")


class ProjectQASandbox:
    IMAGE = "nodo-project-qa:1.0.0"
    MAX_FILES = 1200
    MAX_SNAPSHOT_BYTES = 24 * 1024 * 1024
    MAX_OUTPUT_BYTES = 128 * 1024

    def __init__(self, projects_root: Path | str, data_dir: Path | str, *, runtime: str | None = None) -> None:
        self.projects_root = Path(projects_root).expanduser().resolve()
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.runtime_preference = (runtime or os.getenv("NODO_QA_SANDBOX_RUNTIME", "auto")).casefold()
        self.attestation_path = self.data_dir / "qa-sandbox-image-attestation.json"
        self.limits = SandboxLimits(timeout_seconds=180, memory="512m", memory_swap="512m", cpus="1.00", pids=48, max_input_bytes=1024, max_output_bytes=self.MAX_OUTPUT_BYTES)
        self._lock = threading.Lock()

    def _runtime(self) -> str | None:
        candidates = [self.runtime_preference] if self.runtime_preference in {"docker", "podman"} else ["docker", "podman"]
        for candidate in candidates:
            path = shutil.which(candidate)
            if path:
                return path
        return None

    def _material_digest(self) -> str:
        root = Path(__file__).parent / "qa_runtime"
        digest = hashlib.sha256()
        for name in ("Dockerfile", "qa_runner.py"):
            path = root / name
            if path.is_symlink() or not path.is_file():
                raise SandboxError(f"QA sandbox build material {name} is missing or unsafe.")
            content = path.read_bytes()
            digest.update(name.encode("utf-8") + b"\0" + hashlib.sha256(content).digest())
        return digest.hexdigest()

    def _inspect_image(self, runtime: str) -> str | None:
        try:
            result = subprocess.run([runtime, "image", "inspect", "--format", "{{.Id}}", self.IMAGE], capture_output=True, text=True, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        value = (result.stdout or "").strip()
        return value if result.returncode == 0 and re.fullmatch(r"sha256:[a-f0-9]{64}", value) else None

    def _read_attestation(self) -> dict[str, Any] | None:
        if self.attestation_path.is_symlink() or not self.attestation_path.is_file():
            return None
        try:
            if self.attestation_path.stat().st_size > 16 * 1024:
                return None
            data = json.loads(self.attestation_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def status(self) -> dict[str, Any]:
        runtime = self._runtime()
        if not runtime:
            return {"status": "unavailable", "runtime": None, "image": self.IMAGE, "execution_enabled": False,
                    "reason": "No Docker/Podman runtime. Project tests will not execute in the NODO host process.",
                    "isolation": self._isolation_profile()}
        image_id = self._inspect_image(runtime)
        attestation = self._read_attestation()
        try:
            material_digest = self._material_digest()
        except SandboxError:
            material_digest = None
        if image_id is None:
            state, reason = "image_missing", "The QA image is not installed. Build it explicitly with nodo-edge qa-sandbox build."
        elif not attestation or attestation.get("schema") != "nodo.project-qa.image.v1":
            state, reason = "image_unattested", "The image has no local build attestation."
        elif attestation.get("image_id") != image_id or attestation.get("image") != self.IMAGE:
            state, reason = "image_mismatch", "The image ID differs from its local attestation."
        elif not isinstance(attestation.get("base_image"), str) or not _PINNED_BASE_IMAGE_RE.fullmatch(attestation["base_image"]):
            state, reason = "base_unpinned", "The build attestation does not pin its base image by SHA-256 digest."
        elif not material_digest or attestation.get("build_material_sha256") != material_digest:
            state, reason = "build_material_changed", "QA sandbox build materials changed; rebuild the image."
        else:
            state, reason = "ready", "Attested OCI QA image is ready."
        return {"status": state, "runtime": Path(runtime).name, "image": self.IMAGE, "image_id": image_id,
                "image_attestation": bool(attestation), "execution_enabled": state == "ready", "reason": reason,
                "isolation": self._isolation_profile()}

    @staticmethod
    def _isolation_profile() -> dict[str, Any]:
        return {"network": "none", "root_filesystem": "read-only", "project_mount": "read-only snapshot",
                "host_secrets": "not mounted", "host_environment": "not forwarded", "capabilities": "all dropped",
                "no_new_privileges": True, "user": "65534:65534", "memory": "512m", "cpus": "1.00",
                "pids": 48, "timeout_seconds": 180, "note": "OCI containment is defense-in-depth, not a security certification."}

    def build_image(self, *, timeout_seconds: int = 900) -> dict[str, Any]:
        runtime = self._runtime()
        if not runtime:
            raise SandboxError("Docker or Podman is unavailable; refusing to run tests on the host.")
        base_image = os.getenv("NODO_QA_SANDBOX_BASE_IMAGE", "").strip()
        if not base_image or not _PINNED_BASE_IMAGE_RE.fullmatch(base_image):
            raise SandboxError("NODO_QA_SANDBOX_BASE_IMAGE must be a reviewed immutable image@sha256:digest.")
        runtime_name = Path(runtime).name.casefold()
        pull_flag = "--pull=true" if runtime_name.startswith("docker") else "--pull=missing"
        root = Path(__file__).parent / "qa_runtime"
        command = [runtime, "build", pull_flag, "--build-arg", f"PYTHON_BASE_IMAGE={base_image}", "-t", self.IMAGE, "-f", str(root / "Dockerfile"), str(root)]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout_seconds, check=False)
        except subprocess.TimeoutExpired as exc:
            raise SandboxError("QA image build exceeded its time limit.") from exc
        if result.returncode != 0:
            raise SandboxError("QA image build failed: " + (result.stderr or result.stdout or "unknown build error")[-2000:])
        image_id = self._inspect_image(runtime)
        if not image_id:
            raise SandboxError("Built QA image did not return an immutable image ID.")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        attestation = {"schema": "nodo.project-qa.image.v1", "image": self.IMAGE, "image_id": image_id,
                       "base_image": base_image, "build_material_sha256": self._material_digest(),
                       "runtime": runtime_name, "built_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                       "pytest_version": "9.2.0", "note": "Local build attestation; protect the data directory and review the pinned base image."}
        temporary = self.attestation_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(attestation, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, self.attestation_path)
        return {"status": "built", "image": self.IMAGE, "image_id": image_id, "attestation": True, "execution_enabled": True}

    def _project_path(self, project_id: str) -> Path:
        if not isinstance(project_id, str) or not _PROJECT_ID_RE.fullmatch(project_id):
            raise SandboxError("Invalid project identifier.")
        candidate = self.projects_root / project_id
        if candidate.is_symlink() or not candidate.is_dir():
            raise SandboxError("Project was not found or is not a regular directory.")
        resolved = candidate.resolve(strict=True)
        try:
            resolved.relative_to(self.projects_root)
        except ValueError as exc:
            raise SandboxError("Project path escapes NODO_PROJECTS_DIR.") from exc
        return resolved

    def _snapshot_project(self, source: Path, destination: Path) -> tuple[str, int, int]:
        destination.mkdir(mode=0o700, parents=True, exist_ok=False)
        digest = hashlib.sha256()
        file_count = 0
        total_bytes = 0
        for current, dirnames, filenames in os.walk(source, topdown=True, followlinks=False):
            current_path = Path(current)
            filtered: list[str] = []
            for dirname in sorted(dirnames):
                child = current_path / dirname
                try:
                    mode = child.lstat().st_mode
                except OSError as exc:
                    raise SandboxError("Cannot inspect project directory.") from exc
                if stat.S_ISLNK(mode):
                    raise SandboxError("Project snapshot contains a symbolic link.")
                if not stat.S_ISDIR(mode):
                    raise SandboxError("Project snapshot contains a non-directory entry.")
                if dirname.casefold() in _IGNORED_DIRS or dirname.startswith(".nodo-"):
                    continue
                filtered.append(dirname)
                (destination / child.relative_to(source)).mkdir(parents=True, exist_ok=True, mode=0o700)
            dirnames[:] = filtered
            for filename in sorted(filenames):
                lower = filename.casefold()
                if lower in _SENSITIVE_NAMES or lower.startswith(".env") or lower.endswith(_SECRET_SUFFIXES):
                    continue
                file_path = current_path / filename
                try:
                    before = file_path.lstat()
                except OSError as exc:
                    raise SandboxError("Cannot inspect project file.") from exc
                if stat.S_ISLNK(before.st_mode):
                    raise SandboxError("Project snapshot contains a symbolic link.")
                if not stat.S_ISREG(before.st_mode) or before.st_nlink > 1:
                    raise SandboxError("Project snapshot contains a hard link or special file.")
                file_count += 1
                total_bytes += before.st_size
                if file_count > self.MAX_FILES or total_bytes > self.MAX_SNAPSHOT_BYTES:
                    raise SandboxError("Project snapshot exceeds 1200 files / 24 MiB limits.")
                relative = file_path.relative_to(source)
                target = destination / relative
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                digest.update(relative.as_posix().encode("utf-8") + b"\0")
                with file_path.open("rb") as reader, target.open("xb") as writer:
                    current_stat = os.fstat(reader.fileno())
                    if not stat.S_ISREG(current_stat.st_mode) or current_stat.st_nlink > 1:
                        raise SandboxError("Project file changed during snapshot.")
                    remaining = self.MAX_SNAPSHOT_BYTES - (total_bytes - before.st_size)
                    copied = 0
                    while chunk := reader.read(64 * 1024):
                        copied += len(chunk)
                        if copied > before.st_size or copied > remaining:
                            raise SandboxError("Project file changed size during snapshot.")
                        writer.write(chunk)
                        digest.update(chunk)
                    if copied != before.st_size:
                        raise SandboxError("Project file changed size during snapshot.")
                try:
                    target.chmod(0o444)
                except OSError:
                    pass
        if file_count == 0:
            raise SandboxError("Project snapshot contains no files.")
        # The container bind mount is explicitly read-only. Keep host directory mode
        # writable so TemporaryDirectory can clean the snapshot reliably afterward.
        return digest.hexdigest(), file_count, total_bytes

    def _container_command(self, runtime: str, snapshot: Path, target: str, cidfile: Path, image_id: str) -> list[str]:
        if "," in str(snapshot):
            raise SandboxError("Temporary snapshot path contains an unsupported comma.")
        return [runtime, "run", "--rm", "--pull=never", f"--cidfile={cidfile}", "--network=none", "--read-only",
                "--cap-drop=ALL", "--security-opt=no-new-privileges", "--ipc=none", "--pids-limit=48",
                "--memory=512m", "--memory-swap=512m", "--cpus=1.00", "--ulimit=nofile=64:64",
                "--ulimit=fsize=1048576:1048576", "--ulimit=core=0:0", "--user=65534:65534",
                "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m", "-e", "PYTHONDONTWRITEBYTECODE=1",
                "-e", "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1", "--mount", f"type=bind,source={snapshot},target=/workspace,readonly",
                "--workdir=/workspace", "--entrypoint=python", image_id, "-I", "/opt/nodo/qa_runner.py", "--target", target]

    @staticmethod
    def _bounded_execute(command: list[str], timeout_seconds: int, max_output_bytes: int) -> tuple[bytes, bytes, int, bool, bool]:
        try:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=tool_environment())
        except OSError as exc:
            raise SandboxError("Could not start OCI runtime.") from exc
        outputs = {"stdout": bytearray(), "stderr": bytearray()}
        overflow = threading.Event()

        def drain(name: str, pipe: Any) -> None:
            total = 0
            try:
                while chunk := pipe.read(4096):
                    total += len(chunk)
                    remaining = max_output_bytes - len(outputs[name])
                    if remaining > 0:
                        outputs[name].extend(chunk[:remaining])
                    if total > max_output_bytes:
                        overflow.set()
                        process.kill()
                        break
            finally:
                pipe.close()
        readers = [threading.Thread(target=drain, args=(name, pipe), daemon=True) for name, pipe in (("stdout", process.stdout), ("stderr", process.stderr))]
        for reader in readers:
            reader.start()
        timed_out = False
        try:
            code = process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            code = process.wait(timeout=3)
        for reader in readers:
            reader.join(timeout=3)
        return bytes(outputs["stdout"]), bytes(outputs["stderr"]), code, timed_out, overflow.is_set()

    def run_pytest(self, project_id: str, *, target: str = "tests") -> dict[str, Any]:
        if target not in _QA_TARGETS:
            raise SandboxError("QA target must be tests or qa/tests; arbitrary commands are not accepted.")
        runtime = self._runtime()
        if not runtime:
            raise SandboxError("Docker/Podman unavailable. NODO will not execute project tests in the host process.")
        state = self.status()
        if not state.get("execution_enabled"):
            raise SandboxError(f"QA sandbox is not ready: {state.get('reason', 'unknown state')}")
        project = self._project_path(project_id)
        tests_path = project / target
        if tests_path.is_symlink() or not tests_path.is_dir():
            raise SandboxError(f"Project does not contain a regular {target}/ directory.")
        with self._lock, tempfile.TemporaryDirectory(prefix="nodo-project-qa-") as temporary:
            temp_root = Path(temporary)
            snapshot = temp_root / "workspace"
            snapshot_sha256, files, size_bytes = self._snapshot_project(project, snapshot)
            cidfile = temp_root / "container.cid"
            image_id = state.get("image_id")
            if not isinstance(image_id, str):
                raise SandboxError("QA image ID is unavailable.")
            command = self._container_command(runtime, snapshot, target, cidfile, image_id)
            started = time.perf_counter()
            stdout, stderr, returncode, timed_out, overflow = self._bounded_execute(command, self.limits.timeout_seconds, self.MAX_OUTPUT_BYTES)
            if timed_out or overflow:
                OciSandbox._stop_container(runtime, cidfile)
                raise SandboxError("QA container timed out or exceeded the output limit and was stopped.")
            try:
                result = json.loads(stdout.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                safe_error = stderr.decode("utf-8", errors="replace")[-2000:]
                raise SandboxError(f"QA runner returned invalid JSON: {safe_error}") from exc
            if not isinstance(result, dict) or result.get("schema") != "nodo.project-qa.result.v1":
                raise SandboxError("QA runner returned an invalid report.")
            logs = str(result.get("output", ""))[-24000:]
            return {"schema": "nodo.project-qa.run.v1", "status": "passed" if returncode == 0 else "failed",
                    "project_id": project_id, "target": target, "exit_code": returncode,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                    "snapshot": {"sha256": snapshot_sha256, "files": files, "size_bytes": size_bytes},
                    "tests": {key: result.get(key, 0) for key in ("passed", "failed", "skipped", "errors")},
                    "output": logs, "sandboxed": True, "isolation": self._isolation_profile(),
                    "note": "The suite ran inside an attested, network-disabled OCI container against a read-only project snapshot."}
