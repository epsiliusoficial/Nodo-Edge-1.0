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
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .marketplace import ConnectorMarketplace, _compatibility
from .plugins import ConnectorPackageInspector
from .signing import _atomic_write


class SandboxError(RuntimeError):
    """A sandbox execution was unavailable or rejected by policy."""


@dataclass(frozen=True)
class SandboxLimits:
    timeout_seconds: int = 12
    memory: str = "128m"
    memory_swap: str = "128m"
    cpus: str = "0.50"
    pids: int = 32
    max_input_bytes: int = 16 * 1024
    max_output_bytes: int = 64 * 1024


_ENTRYPOINT_RE = re.compile(r"^(?P<file>[A-Za-z0-9_./-]+\.py):(?P<callable>[A-Za-z_][A-Za-z0-9_]*)$")
_PACKAGE_KEY_RE = re.compile(r"^([a-z][a-z0-9-]{2,47})@(\d+\.\d+\.\d+)$")


_PINNED_BASE_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9./:_-]{0,254}@sha256:[a-f0-9]{64}$")


class OciSandbox:
    """Fail-closed OCI sandbox for trusted connector packages.

    It never falls back to importing plugin code in the NODO host process.
    Docker/Podman must run a dedicated image built from sandbox_runtime/.
    """

    def __init__(
        self,
        marketplace: ConnectorMarketplace,
        *,
        image: str | None = None,
        runtime: str | None = None,
        limits: SandboxLimits | None = None,
    ) -> None:
        self.marketplace = marketplace
        self.image = image or os.getenv("NODO_SANDBOX_IMAGE", "nodo-connector-sandbox:0.40.0")
        self.runtime_preference = (runtime or os.getenv("NODO_SANDBOX_RUNTIME", "auto")).lower()
        self.limits = limits or SandboxLimits()
        self._lock = threading.Lock()
        self.image_attestation_path = self.marketplace.root.parent / "sandbox-image-attestation.json"

    def _runtime(self) -> str | None:
        candidates = [self.runtime_preference] if self.runtime_preference in {"docker", "podman"} else ["docker", "podman"]
        for name in candidates:
            path = shutil.which(name)
            if path:
                return path
        return None

    def _build_material_digest(self) -> str:
        runtime_dir = Path(__file__).parent / "sandbox_runtime"
        digest = hashlib.sha256()
        for name in ("Dockerfile", "sandbox_runner.py"):
            path = runtime_dir / name
            if path.is_symlink() or not path.is_file():
                raise SandboxError(f"Sandbox build material {name} is missing or unsafe.")
            data = path.read_bytes()
            digest.update(name.encode("utf-8"))
            digest.update(b"\0")
            digest.update(hashlib.sha256(data).digest())
        return digest.hexdigest()

    def _inspect_image_id(self, runtime: str) -> str | None:
        try:
            result = subprocess.run([runtime, "image", "inspect", "--format", "{{.Id}}", self.image], capture_output=True, text=True, timeout=4, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        candidate = (result.stdout or "").strip()
        return candidate if result.returncode == 0 and re.fullmatch(r"sha256:[a-f0-9]{64}", candidate) else None

    def _read_image_attestation(self) -> dict[str, Any] | None:
        path = self.image_attestation_path
        if path.is_symlink() or not path.is_file():
            return None
        try:
            raw = path.read_bytes()
            if len(raw) > 16 * 1024:
                return None
            value = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        return value if isinstance(value, dict) else None

    def _verified_image_id(self, runtime: str) -> str:
        image_id = self._inspect_image_id(runtime)
        if image_id is None:
            raise SandboxError(f"La imagen {self.image} no está instalada o no devolvió un ID OCI inmutable.")
        attestation = self._read_image_attestation()
        if not attestation or attestation.get("schema") != "nodo.sandbox.image.v1":
            raise SandboxError("La imagen OCI no tiene una atestación local de construcción. Ejecutá `nodo-edge sandbox build` desde este nodo.")
        if not isinstance(attestation.get("base_image"), str) or not _PINNED_BASE_IMAGE_RE.fullmatch(attestation["base_image"]):
            raise SandboxError("La atestación no fija la imagen base por digest SHA-256; la ejecución queda bloqueada.")
        if attestation.get("image") != self.image or attestation.get("image_id") != image_id:
            raise SandboxError("La imagen OCI cambió respecto de la atestación local; reconstruí y verificá el sandbox.")
        if attestation.get("build_material_sha256") != self._build_material_digest():
            raise SandboxError("Los archivos locales del Sandbox cambiaron desde la construcción. Reconstruí la imagen OCI.")
        return image_id

    def status(self) -> dict[str, Any]:
        runtime = self._runtime()
        if not runtime:
            return {
                "status": "unavailable", "runtime": None, "image": self.image,
                "execution_enabled": False,
                "reason": "No se encontró Docker ni Podman. NODO no ejecutará plugins en el proceso principal.",
                "isolation": self._isolation_profile(),
            }
        image_id = self._inspect_image_id(runtime)
        attestation = self._read_image_attestation()
        try:
            material_digest = self._build_material_digest()
        except SandboxError:
            material_digest = None
        if image_id is None:
            status = "image_missing"
            reason = "El runtime existe, pero la imagen OCI no está instalada. Construí el sandbox desde este nodo."
        elif not attestation or attestation.get("schema") != "nodo.sandbox.image.v1":
            status = "image_unattested"
            reason = "La imagen existe, pero no fue construida y fijada por este nodo. Ejecutá `nodo-edge sandbox build`."
        elif not isinstance(attestation.get("base_image"), str) or not _PINNED_BASE_IMAGE_RE.fullmatch(attestation["base_image"]):
            status = "image_base_unpinned"
            reason = "La atestación usa una imagen base sin digest SHA-256; la ejecución permanece bloqueada. Reconstruí con NODO_SANDBOX_BASE_IMAGE fijada por digest."
        elif attestation.get("image") != self.image or attestation.get("image_id") != image_id:
            status = "image_attestation_mismatch"
            reason = "La etiqueta OCI apunta a una imagen distinta de la registrada. Reconstruí y revisá la imagen."
        elif not material_digest or attestation.get("build_material_sha256") != material_digest:
            status = "build_material_changed"
            reason = "Dockerfile o runner cambió después de construir la imagen. Reconstruí el sandbox."
        else:
            status = "ready"
            reason = "Sandbox OCI e imagen local verificados contra la atestación de construcción."
        return {
            "status": status,
            "runtime": Path(runtime).name,
            "image": self.image,
            "image_id": image_id,
            "image_ready": status == "ready",
            "execution_enabled": status == "ready",
            "image_attestation": bool(attestation),
            "reason": reason,
            "isolation": self._isolation_profile(),
        }

    @staticmethod
    def _isolation_profile() -> dict[str, Any]:
        return {
            "network": "none",
            "ipc": "none",
            "root_filesystem": "read-only",
            "capabilities": "all-dropped",
            "no_new_privileges": True,
            "user": "65534:65534",
            "pids_limit": 32,
            "cpu_limit": "0.50",
            "memory_limit": "128m",
            "file_size_limit": "1 MiB",
            "open_files_limit": 64,
            "core_dumps": False,
            "plugin_mount": "private snapshot, read-only",
            "host_secrets_mounted": False,
            "host_environment_forwarded": False,
            "note": "Usa el aislamiento OCI del runtime y su perfil seccomp predeterminado; no equivale a una certificación de seguridad.",
        }

    def build_image(self, *, timeout_seconds: int = 600) -> dict[str, Any]:
        runtime = self._runtime()
        if not runtime:
            raise SandboxError("Docker o Podman no está instalado. No se intentará una ejecución sin aislamiento.")
        runtime_name = Path(runtime).name.lower()
        runtime_dir = Path(__file__).parent / "sandbox_runtime"
        dockerfile = runtime_dir / "Dockerfile"
        if not dockerfile.is_file() or not (runtime_dir / "sandbox_runner.py").is_file():
            raise SandboxError("Los archivos de construcción del sandbox no están instalados.")
        pull_flag = "--pull=true" if runtime_name.startswith("docker") else "--pull=missing"
        base_image = os.getenv("NODO_SANDBOX_BASE_IMAGE", "").strip()
        if not base_image or not _PINNED_BASE_IMAGE_RE.fullmatch(base_image):
            raise SandboxError("NODO_SANDBOX_BASE_IMAGE es obligatorio y debe incluir un digest SHA-256 de 64 caracteres hexadecimales revisado. No se aceptan etiquetas mutables.")
        command = [runtime, "build", pull_flag, "--build-arg", f"PYTHON_BASE_IMAGE={base_image}", "-t", self.image, "-f", str(dockerfile), str(runtime_dir)]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout_seconds, check=False)
        except subprocess.TimeoutExpired as exc:
            raise SandboxError("La construcción de la imagen superó el tiempo límite.") from exc
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "build failed")[-3000:]
            raise SandboxError(f"No se pudo construir la imagen OCI: {detail}")
        image_id = self._inspect_image_id(runtime)
        if image_id is None:
            raise SandboxError("La construcción terminó, pero el runtime no devolvió un ID sha256 inmutable.")
        if self.image_attestation_path.is_symlink():
            raise SandboxError("El archivo de atestación del sandbox no puede ser un enlace simbólico.")
        attestation = {
            "schema": "nodo.sandbox.image.v1",
            "image": self.image,
            "image_id": image_id,
            "build_material_sha256": self._build_material_digest(),
            "runtime": runtime_name,
            "built_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "base_image": base_image,
            "note": "Local build record; protect the NODO data directory and review the base image digest.",
        }
        _atomic_write(self.image_attestation_path, (json.dumps(attestation, sort_keys=True, indent=2) + "\n").encode("utf-8"), 0o600)
        return {"status": "built", "runtime": runtime_name, "image": self.image, "image_id": image_id, "image_attestation": True, "execution_enabled": True}

    def inspect_executable_package(self, package_key: str) -> dict[str, Any]:
        """Return sanitized metadata for a package that currently passes execution policy.

        This method intentionally does not return host paths or package contents.
        It is suitable for runtime binding and status checks.
        """
        _package_dir, manifest = self._resolve_catalog_package(package_key)
        return {
            "package_key": package_key,
            "connector_id": manifest.get("id"),
            "version": manifest.get("version"),
            "capabilities": list(manifest.get("capabilities", [])),
            "entrypoint": manifest.get("entrypoint"),
            "status": "executable",
        }

    def _resolve_catalog_package(self, package_key: str) -> tuple[Path, dict[str, Any]]:
        if not isinstance(package_key, str) or not _PACKAGE_KEY_RE.fullmatch(package_key):
            raise SandboxError("Identificador de paquete inválido.")
        package_dir, inspector, lifecycle = self.marketplace._resolve(package_key)
        if lifecycle != "catalog":
            raise SandboxError("Solo se pueden ejecutar paquetes promovidos al catálogo.")
        root = self.marketplace.installed.resolve()
        resolved = package_dir.resolve()
        if resolved.parent != root or package_dir.is_symlink() or not resolved.is_dir():
            raise SandboxError("La ruta del paquete no está dentro del catálogo seguro.")
        inspection = inspector.inspect(package_dir.name)
        if inspection.get("status") in {"rejected", "invalid_manifest", "integrity_mismatch"}:
            raise SandboxError("El paquete no superó la inspección estructural.")
        if inspection.get("declared_integrity") != "match":
            raise SandboxError("El paquete no declara una huella firmada coincidente.")
        signature = inspection.get("publisher_signature") or {}
        if signature.get("status") != "signature_valid" or signature.get("trusted") is not True:
            raise SandboxError("La ejecución requiere firma Ed25519 válida de un publicador confiable localmente.")
        if inspection.get("static_risk") == "high":
            raise SandboxError("El análisis estático detectó patrones de alto riesgo; ejecución bloqueada.")
        compatibility = _compatibility(inspection.get("manifest") or {})
        if compatibility.get("status") != "compatible":
            raise SandboxError("El paquete no declara compatibilidad SDK válida.")
        manifest = inspection.get("manifest") or {}
        entrypoint = manifest.get("entrypoint")
        match = _ENTRYPOINT_RE.fullmatch(entrypoint) if isinstance(entrypoint, str) else None
        if not match or match.group("callable") != "handle":
            raise SandboxError("El entrypoint v0.9 debe tener el formato archivo.py:handle.")
        entry_file = (resolved / match.group("file")).resolve()
        if resolved not in entry_file.parents or not entry_file.is_file() or entry_file.is_symlink():
            raise SandboxError("El entrypoint no apunta a un archivo Python regular del paquete.")
        requirements = resolved / "requirements.txt"
        if requirements.exists() or requirements.is_symlink():
            if requirements.is_symlink() or not requirements.is_file():
                raise SandboxError("requirements.txt debe ser un archivo regular.")
            try:
                lines = [line.strip() for line in requirements.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")]
            except (OSError, UnicodeDecodeError) as exc:
                raise SandboxError("requirements.txt no se puede leer de forma segura.") from exc
            if lines:
                raise SandboxError("La imagen base no instala dependencias del plugin. Los paquetes con dependencias no vacías quedan bloqueados en v0.9.")
        pyproject = resolved / "pyproject.toml"
        if pyproject.exists() or pyproject.is_symlink():
            if pyproject.is_symlink() or not pyproject.is_file():
                raise SandboxError("pyproject.toml debe ser un archivo regular.")
            try:
                import tomllib
                project_data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            except ImportError as exc:
                raise SandboxError("No se puede verificar pyproject.toml de forma segura en esta instalación.") from exc
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                raise SandboxError("pyproject.toml no es TOML válido.") from exc
            project = project_data.get("project", {}) if isinstance(project_data, dict) else {}
            poetry = project_data.get("tool", {}).get("poetry", {}) if isinstance(project_data, dict) else {}
            dependencies = project.get("dependencies", []) if isinstance(project, dict) else []
            optional_dependencies = project.get("optional-dependencies", {}) if isinstance(project, dict) else {}
            dynamic = project.get("dynamic", []) if isinstance(project, dict) else []
            poetry_dependencies = poetry.get("dependencies", {}) if isinstance(poetry, dict) else {}
            poetry_dependencies = {key: value for key, value in poetry_dependencies.items() if key.lower() != "python"} if isinstance(poetry_dependencies, dict) else {"invalid": True}
            if dependencies or optional_dependencies or "dependencies" in dynamic or poetry_dependencies:
                raise SandboxError("El paquete declara dependencias Python en pyproject.toml. El sandbox v0.9 solo admite biblioteca estándar.")
        return resolved, manifest

    @staticmethod
    def _copy_package_snapshot(source: Path, destination: Path) -> None:
        """Copy a bounded package snapshot while rejecting links and special files.

        The staged copy is re-inspected before execution, preventing a changed
        catalog directory from being mounted based only on an earlier check.
        """
        source = source.resolve()
        destination.mkdir(parents=True, mode=0o755, exist_ok=False)
        try:
            destination.chmod(0o755)
        except OSError:
            pass
        file_count = 0
        total_bytes = 0
        for current, dirnames, filenames in os.walk(source, topdown=True, followlinks=False):
            current_path = Path(current)
            safe_dirs: list[str] = []
            for dirname in sorted(dirnames):
                candidate = current_path / dirname
                try:
                    mode = candidate.lstat().st_mode
                except OSError as exc:
                    raise SandboxError("No se pudo inspeccionar un directorio del paquete.") from exc
                if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
                    raise SandboxError("El paquete contiene un enlace o directorio no regular.")
                safe_dirs.append(dirname)
                relative = candidate.relative_to(source)
                target_dir = destination / relative
                target_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
                try:
                    target_dir.chmod(0o755)
                except OSError:
                    pass
            dirnames[:] = safe_dirs
            for filename in sorted(filenames):
                candidate = current_path / filename
                try:
                    before = candidate.lstat()
                except OSError as exc:
                    raise SandboxError("No se pudo inspeccionar un archivo del paquete.") from exc
                if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode) or before.st_nlink > 1:
                    raise SandboxError("El paquete contiene un enlace, hard link o archivo especial.")
                file_count += 1
                total_bytes += before.st_size
                if file_count > 500 or total_bytes > 8 * 1024 * 1024:
                    raise SandboxError("El paquete excede los límites de snapshot (500 archivos / 8 MiB).")
                relative = candidate.relative_to(source)
                target = destination / relative
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                nofollow = getattr(os, "O_NOFOLLOW", 0)
                try:
                    fd = os.open(candidate, os.O_RDONLY | nofollow)
                    with os.fdopen(fd, "rb") as reader, target.open("xb") as writer:
                        opened = os.fstat(reader.fileno())
                        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink > 1:
                            raise SandboxError("El archivo del paquete cambió durante el snapshot.")
                        copied = 0
                        while True:
                            chunk = reader.read(64 * 1024)
                            if not chunk:
                                break
                            copied += len(chunk)
                            if copied > before.st_size or copied > 8 * 1024 * 1024:
                                raise SandboxError("El archivo cambió de tamaño durante el snapshot.")
                            writer.write(chunk)
                        if copied != before.st_size:
                            raise SandboxError("El archivo cambió de tamaño durante el snapshot.")
                    try:
                        target.chmod(0o444)
                    except OSError:
                        pass
                except SandboxError:
                    raise
                except OSError as exc:
                    raise SandboxError("No se pudo crear una copia segura del paquete.") from exc
        if file_count == 0:
            raise SandboxError("El paquete no contiene archivos ejecutables.")

    def _build_run_command(self, runtime: str, package_dir: Path, entrypoint: str, cidfile: Path, image_id: str | None = None) -> list[str]:
        # Do not pass the host environment, network, workspace, home directory, or secrets.
        return [
            runtime, "run", "--rm", "--pull=never", f"--cidfile={cidfile}",
            "--network=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--ipc=none",
            f"--pids-limit={self.limits.pids}",
            f"--memory={self.limits.memory}", f"--memory-swap={self.limits.memory_swap}",
            "--memory-reservation=96m", f"--cpus={self.limits.cpus}",
            "--ulimit=nofile=64:64", "--ulimit=fsize=1048576:1048576", "--ulimit=core=0:0",
            "--user=65534:65534",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=8m",
            "--mount", f"type=bind,source={package_dir},target=/plugin,readonly",
            "--workdir=/plugin", "--entrypoint=python", image_id or self.image,
            "-I", "-S", "/opt/nodo/sandbox_runner.py", "--entrypoint", entrypoint,
        ]

    def run_package(self, package_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise SandboxError("La entrada del conector debe ser un objeto JSON.")
        try:
            input_bytes = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise SandboxError("La entrada no es JSON válido o contiene números no finitos.") from exc
        if len(input_bytes) > self.limits.max_input_bytes:
            raise SandboxError(f"La entrada supera {self.limits.max_input_bytes} bytes.")
        runtime = self._runtime()
        if not runtime:
            raise SandboxError("Sandbox no disponible: instalá Docker o Podman. NODO no ejecutará código en el proceso principal.")
        try:
            package_dir, manifest = self._resolve_catalog_package(package_key)
        except SandboxError:
            raise
        except (ValueError, KeyError, OSError, RuntimeError) as exc:
            raise SandboxError(f"No se pudo preparar el paquete: {exc}") from exc
        with self._lock:
            image_id = self._verified_image_id(runtime)
            with tempfile.TemporaryDirectory(prefix="nodo-sbx-") as temp_dir:
                temp_root = Path(temp_dir)
                stage_root = temp_root / "catalog"
                stage_root.mkdir(mode=0o700)
                staged_package = stage_root / "plugin"
                self._copy_package_snapshot(package_dir, staged_package)
                staged_inspector = ConnectorPackageInspector(stage_root, self.marketplace.trusted_publishers_dir)
                staged_inspection = staged_inspector.inspect("plugin")
                staged_signature = staged_inspection.get("publisher_signature") or {}
                if staged_inspection.get("declared_integrity") != "match" or staged_signature.get("status") != "signature_valid" or staged_signature.get("trusted") is not True:
                    raise SandboxError("El snapshot aislado no conserva una firma e integridad válidas; ejecución cancelada.")
                staged_manifest = staged_inspection.get("manifest") or {}
                if staged_manifest.get("entrypoint") != manifest.get("entrypoint") or staged_manifest.get("id") != manifest.get("id"):
                    raise SandboxError("El snapshot cambió de identidad o entrypoint; ejecución cancelada.")
                if "," in str(staged_package):
                    raise SandboxError("La ruta temporal contiene una coma no compatible con el formato de montaje OCI.")
                cidfile = temp_root / "container.cid"
                command = self._build_run_command(runtime, staged_package, staged_manifest["entrypoint"], cidfile, image_id=image_id)
                stdout, stderr, returncode, timed_out, overflow = self._execute(command, input_bytes)
                if timed_out:
                    self._stop_container(runtime, cidfile)
                    raise SandboxError("El conector superó el tiempo máximo de ejecución y fue detenido.")
                if overflow:
                    self._stop_container(runtime, cidfile)
                    raise SandboxError("El conector superó el límite de salida y fue detenido.")
                if returncode != 0:
                    detail = stderr.decode("utf-8", errors="replace")[-2000:]
                    raise SandboxError(f"El conector terminó con error ({returncode}): {detail or 'sin detalle'}")
                try:
                    response = json.loads(stdout.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise SandboxError("El sandbox devolvió una respuesta que no es JSON válido.") from exc
                if not isinstance(response, dict) or response.get("ok") is not True or not isinstance(response.get("result"), dict):
                    raise SandboxError("El conector debe devolver un objeto mediante handle(input) -> dict.")
                return {
                    "status": "completed", "package_key": package_key,
                    "connector_id": manifest["id"], "result": response["result"],
                    "duration_ms": response.get("duration_ms"), "sandboxed": True,
                    "runtime": Path(runtime).name, "isolation": self._isolation_profile(),
                }

    def _execute(self, command: list[str], input_bytes: bytes) -> tuple[bytes, bytes, int, bool, bool]:
        try:
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as exc:
            raise SandboxError(f"No se pudo iniciar el runtime OCI: {exc}") from exc
        outputs: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
        overflow = threading.Event()

        def drain(name: str, pipe: Any) -> None:
            total = 0
            try:
                while True:
                    chunk = pipe.read(4096)
                    if not chunk:
                        break
                    total += len(chunk)
                    remaining = self.limits.max_output_bytes - len(outputs[name])
                    if remaining > 0:
                        outputs[name].extend(chunk[:remaining])
                    if total > self.limits.max_output_bytes:
                        overflow.set()
                        try:
                            proc.kill()
                        except OSError:
                            pass
                        break
            finally:
                pipe.close()

        def write_input() -> None:
            try:
                if proc.stdin:
                    proc.stdin.write(input_bytes)
                    proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass

        readers = [
            threading.Thread(target=drain, args=("stdout", proc.stdout), daemon=True),
            threading.Thread(target=drain, args=("stderr", proc.stderr), daemon=True),
        ]
        writer = threading.Thread(target=write_input, daemon=True)
        for thread in readers:
            thread.start()
        writer.start()
        timed_out = False
        try:
            returncode = proc.wait(timeout=self.limits.timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            returncode = proc.wait(timeout=2)
        writer.join(timeout=1)
        for thread in readers:
            thread.join(timeout=2)
        return bytes(outputs["stdout"]), bytes(outputs["stderr"]), returncode, timed_out, overflow.is_set()

    @staticmethod
    def _stop_container(runtime: str, cidfile: Path) -> None:
        try:
            container_id = cidfile.read_text(encoding="ascii").strip()
        except OSError:
            return
        if re.fullmatch(r"[a-f0-9]{12,64}", container_id):
            for action in ("kill", "rm"):
                try:
                    subprocess.run([runtime, action, "--force", container_id], capture_output=True, timeout=3, check=False)
                except (OSError, subprocess.TimeoutExpired):
                    pass
