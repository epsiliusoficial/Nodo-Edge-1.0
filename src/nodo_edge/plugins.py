from __future__ import annotations

import ast
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from .connectors.manifest import validate_manifest


MAX_PACKAGE_FILES = 500
MAX_PACKAGE_DIRS = 1000
MAX_PACKAGE_BYTES = 8 * 1024 * 1024
IGNORED_PARTS = {"__pycache__", ".git", ".venv", "venv", "node_modules", "dist", "build"}


class ConnectorPackageInspector:
    """Inspects connector bundles without importing or executing any third-party code."""

    def __init__(self, root: Path, trusted_publishers_dir: Path | None = None) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.trusted_publishers_dir = trusted_publishers_dir.resolve() if trusted_publishers_dir else None

    def scan(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        candidates: list[Path] = []
        try:
            with os.scandir(self.root) as iterator:
                for entry in iterator:
                    if entry.name.startswith("."):
                        continue
                    if entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
                        candidates.append(Path(entry.path))
                        if len(candidates) > 500:
                            return [self._failed("registry", "Marketplace exceeds the 500-package scan limit.")]
        except OSError as exc:
            return [self._failed("registry", f"Marketplace scan failed: {type(exc).__name__}.")]
        for package_dir in sorted(candidates, key=lambda path: path.name.lower()):
            try:
                results.append(self.inspect(package_dir.name))
            except (OSError, ValueError) as exc:
                # A malformed local package must not make the entire registry unavailable.
                results.append(self._failed(package_dir.name[:80], f"Package inspection failed: {type(exc).__name__}."))
        return results

    def inspect(self, package_id: str) -> dict[str, Any]:
        if not isinstance(package_id, str) or not package_id or len(package_id) > 80 or "/" in package_id or "\\" in package_id or package_id in {".", ".."}:
            raise ValueError("Invalid connector package identifier.")
        requested_package_dir = self.root / package_id
        if requested_package_dir.is_symlink():
            raise ValueError("Connector package directory cannot be a symbolic link.")
        package_dir = requested_package_dir.resolve()
        if package_dir.parent != self.root or not package_dir.is_dir():
            raise ValueError("Connector package was not found inside the configured package directory.")
        manifest_path = package_dir / "manifest.json"
        if not manifest_path.is_file() or manifest_path.is_symlink():
            return self._failed(package_id, "manifest.json is missing or is a symlink.")
        try:
            if manifest_path.stat().st_size > 64 * 1024:
                return self._failed(package_id, "manifest.json exceeds 64 KiB.")
            raw = manifest_path.read_bytes()
            if len(raw) > 64 * 1024:
                return self._failed(package_id, "manifest.json exceeds 64 KiB.")
            manifest = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return self._failed(package_id, "manifest.json is not valid UTF-8 JSON.")
        errors = validate_manifest(manifest)
        if errors:
            return {"package_id": package_id, "status": "invalid_manifest", "errors": errors, "execution_enabled": False}

        digest, file_count, total_bytes, package_errors = self._digest(package_dir)
        if package_errors:
            return {"package_id": package_id, "manifest": manifest, "status": "rejected", "errors": package_errors, "execution_enabled": False}
        declared = manifest.get("files_sha256")
        if declared:
            integrity = "match" if declared == digest else "mismatch"
        else:
            integrity = "not_declared"
        if integrity == "mismatch":
            status = "integrity_mismatch"
        else:
            status = "inspected_untrusted"
        findings = self._static_scan(package_dir)
        risk = "high" if any(item["severity"] == "high" for item in findings) else "review" if findings else "no_static_findings"
        if integrity == "mismatch":
            status = "integrity_mismatch"
        elif risk == "high":
            status = "high_risk_patterns"
        from .signing import verify_connector_signature
        publisher_signature = verify_connector_signature(manifest, digest, self.trusted_publishers_dir)
        return {
            "package_id": package_id,
            "manifest": manifest,
            "status": status,
            "content_sha256": digest,
            "declared_integrity": integrity,
            "static_risk": risk,
            "static_findings": findings,
            "publisher_signature": publisher_signature,
            "file_count": file_count,
            "total_bytes": total_bytes,
            "execution_enabled": False,
            "trust_note": "El análisis estático es heurístico: no certifica al editor ni demuestra que el código sea seguro. NODO no ejecuta paquetes de terceros.",
            "errors": [],
        }

    def pin(self, package_id: str) -> dict[str, Any]:
        """Store the current package content hash as a local change-detection pin."""
        result = self.inspect(package_id)
        if result.get("status") in {"rejected", "invalid_manifest", "integrity_mismatch"}:
            raise ValueError("Package cannot be pinned until its manifest and structure are valid.")
        package_dir = (self.root / package_id).resolve()
        manifest_path = package_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["files_sha256"] = result["content_sha256"]
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return self.inspect(package_id)

    def _digest(self, package_dir: Path) -> tuple[str, int, int, list[str]]:
        """Hash package files incrementally; stop scanning as soon as a quota is exceeded."""
        digest = hashlib.sha256()
        count = 0
        total = 0
        directory_count = 0
        errors: list[str] = []
        # Depth-first, deterministic traversal. Each directory materializes at
        # most MAX_PACKAGE_FILES + MAX_PACKAGE_DIRS entries before rejecting.
        pending: list[tuple[str, Path, str, os.stat_result | None]] = [("dir", package_dir, "", None)]
        while pending and not errors:
            kind, path, relative_path, known_stat = pending.pop()
            if kind == "dir":
                entries: list[tuple[str, Path, str, os.stat_result, str]] = []
                try:
                    with os.scandir(path) as iterator:
                        for entry in iterator:
                            relative = (Path(relative_path) / entry.name).as_posix() if relative_path else entry.name
                            parts = Path(relative).parts
                            if any(part in IGNORED_PARTS for part in parts):
                                continue
                            # DirEntry.stat() reports inode, device and link count as 0 on Windows.
                            info = os.lstat(entry.path)
                            if stat.S_ISDIR(info.st_mode):
                                directory_count += 1
                                if directory_count > MAX_PACKAGE_DIRS:
                                    errors.append("Package exceeds the 1000-directory inspection limit.")
                                    break
                                entries.append((entry.name, Path(entry.path), relative, info, "dir"))
                            elif stat.S_ISREG(info.st_mode):
                                if info.st_nlink > 1:
                                    errors.append(f"Hard-linked file is not allowed: {relative}")
                                    break
                                if entry.name == "manifest.json":
                                    continue
                                count += 1
                                if count > MAX_PACKAGE_FILES:
                                    errors.append("Package exceeds the 500-file inspection limit.")
                                    break
                                if info.st_size < 0 or total + info.st_size > MAX_PACKAGE_BYTES:
                                    errors.append("Package exceeds the 8 MiB inspection limit.")
                                    break
                                total += info.st_size
                                entries.append((entry.name, Path(entry.path), relative, info, "file"))
                            else:
                                errors.append(f"Symlink or special filesystem entry is not allowed: {relative}")
                                break
                            if len(entries) > MAX_PACKAGE_FILES + MAX_PACKAGE_DIRS:
                                errors.append("Package directory contains too many entries to inspect safely.")
                                break
                except OSError as exc:
                    errors.append(f"Package read failed: {type(exc).__name__}.")
                    break
                if errors:
                    break
                # Reverse push gives lexicographic depth-first traversal.
                for name, child, relative, info, child_kind in sorted(entries, key=lambda item: item[0], reverse=True):
                    pending.append((child_kind, child, relative, info))
                continue

            # A regular file is opened without following a final symlink, then
            # streamed in bounded chunks with a second inode/type/size check.
            try:
                before = known_stat
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                descriptor = os.open(path, flags)
                with os.fdopen(descriptor, "rb") as handle:
                    opened = os.fstat(handle.fileno())
                    if not stat.S_ISREG(opened.st_mode) or opened.st_nlink > 1:
                        errors.append(f"File changed during inspection: {relative_path}")
                        break
                    if before is None or opened.st_dev != before.st_dev or opened.st_ino != before.st_ino:
                        errors.append(f"File identity changed during inspection: {relative_path}")
                        break
                    digest.update(relative_path.encode("utf-8"))
                    digest.update(b"\0")
                    file_hash = hashlib.sha256()
                    copied = 0
                    while True:
                        chunk = handle.read(64 * 1024)
                        if not chunk:
                            break
                        copied += len(chunk)
                        if copied > before.st_size or copied > MAX_PACKAGE_BYTES:
                            errors.append("Package file changed size while being inspected.")
                            break
                        file_hash.update(chunk)
                    if errors:
                        break
                    if copied != before.st_size:
                        errors.append(f"File changed size during inspection: {relative_path}")
                        break
                    digest.update(file_hash.digest())
            except OSError as exc:
                errors.append(f"Package read failed: {type(exc).__name__}.")
                break
        return digest.hexdigest(), count, total, errors

    def _static_scan(self, package_dir: Path) -> list[dict[str, str]]:
        findings: list[dict[str, str]] = []
        risky_modules = {"subprocess", "socket", "ctypes", "multiprocessing", "importlib", "pickle", "marshal", "smtplib", "ftplib", "telnetlib", "requests", "httpx", "urllib", "websocket", "paramiko"}
        risky_calls = {"eval", "exec", "__import__", "compile", "system", "popen", "Popen", "run", "check_call", "check_output"}
        for path in sorted(package_dir.rglob("*.py")):
            if path.is_symlink() or any(part in IGNORED_PARTS for part in path.relative_to(package_dir).parts):
                continue
            relative = path.relative_to(package_dir).as_posix()
            try:
                source = path.read_text(encoding="utf-8")
                tree = ast.parse(source, filename=relative)
            except (OSError, UnicodeDecodeError, SyntaxError) as exc:
                findings.append({"severity": "high", "file": relative, "rule": "python_parse_error", "detail": f"No se pudo analizar estáticamente ({type(exc).__name__})."})
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".", 1)[0] in risky_modules:
                            findings.append({"severity": "review", "file": relative, "rule": "risky_import", "detail": f"Importación que requiere revisión: {alias.name} (línea {node.lineno})."})
                elif isinstance(node, ast.ImportFrom) and node.module and node.module.split(".", 1)[0] in risky_modules:
                    findings.append({"severity": "review", "file": relative, "rule": "risky_import", "detail": f"Importación que requiere revisión: {node.module} (línea {node.lineno})."})
                elif isinstance(node, ast.Call):
                    func_name = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ""
                    module_name = node.func.value.id if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) else ""
                    if func_name in {"eval", "exec", "__import__"}:
                        findings.append({"severity": "high", "file": relative, "rule": "dynamic_code_execution", "detail": f"Llamada a {func_name}() en línea {node.lineno}."})
                    elif func_name in risky_calls and module_name in {"os", "subprocess"}:
                        findings.append({"severity": "high", "file": relative, "rule": "system_command_execution", "detail": f"Llamada potencialmente sensible {module_name}.{func_name}() en línea {node.lineno}."})
        # Avoid flooding the UI with duplicate findings from repeated constructs.
        unique = {(item["severity"], item["file"], item["rule"], item["detail"]): item for item in findings}
        return list(unique.values())[:100]

    @staticmethod
    def _failed(package_id: str, error: str) -> dict[str, Any]:
        return {"package_id": package_id, "status": "rejected", "errors": [error], "execution_enabled": False}
