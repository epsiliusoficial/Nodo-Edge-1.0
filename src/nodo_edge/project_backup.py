"""Create, verify and atomically restore ``nodo.projects-backup.v1`` archives."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from .config import secure_private_directory, secure_private_file

FORMAT = "nodo.projects-backup.v1"
SECRET_SUFFIXES = (".env", ".key", ".pem", ".pfx", ".p12", ".jks", ".keystore")
CHUNK = 1024 * 1024


class ProjectBackupError(RuntimeError):
    pass


@dataclass(frozen=True)
class Limits:
    max_files: int = 100_000
    max_file_bytes: int = 1024**3
    max_total_bytes: int = 8 * 1024**3
    max_depth: int = 32


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:6]


def is_secret_project_file(name: str) -> bool:
    lowered = name.casefold()
    if lowered in {".env.example", ".env.sample", ".env.template"}:
        return False
    return (lowered.endswith(SECRET_SUFFIXES) or lowered.startswith((".env.", "id_rsa", "id_ed25519", "id_ecdsa"))
            or (lowered.startswith(("credentials", "secrets")) and lowered.endswith(".json")))


def project_files(projects: Path, limits: Limits = Limits()) -> list[Path]:
    """Regular files to back up. Links and special files stop the backup."""
    found: list[Path] = []
    total = 0
    if projects.is_symlink():
        raise ProjectBackupError(f"No se respalda a través de un enlace simbólico: {projects}")
    for folder, dirs, files in os.walk(projects, followlinks=False):
        for name in [*dirs, *files]:
            path = Path(folder) / name
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                raise ProjectBackupError(f"No se respalda un enlace simbólico: {path}")
            if stat.S_ISDIR(info.st_mode):
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ProjectBackupError(f"No se respalda un archivo especial: {path}")
            if is_secret_project_file(name):
                continue
            if info.st_nlink != 1:
                raise ProjectBackupError(f"No se respalda un enlace duro: {path}")
            if len(path.relative_to(projects).parts) > limits.max_depth:
                raise ProjectBackupError(f"Ruta demasiado profunda: {path}")
            total += info.st_size
            found.append(path)
            if info.st_size > limits.max_file_bytes or total > limits.max_total_bytes or len(found) > limits.max_files:
                raise ProjectBackupError("Los proyectos superan los límites de backup (tamaño o cantidad).")
    return sorted(found)


def create_projects_backup(home: Path, backup_dir: Path, limits: Limits = Limits()) -> Path | None:
    home, backup_dir = Path(home), Path(backup_dir)
    projects = home / "projects"
    files = project_files(projects, limits) if projects.is_dir() else []
    if not files:
        return None
    secure_private_directory(backup_dir)
    target = backup_dir / f"nodo-projects-{_stamp()}.zip"
    partial = target.with_suffix(".partial")
    fd = os.open(partial, os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        entries = []
        with os.fdopen(fd, "w+b") as handle:
            secure_private_file(partial)  # Windows ACL before any content
            with zipfile.ZipFile(handle, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
                for source in files:
                    name = source.relative_to(home).as_posix()
                    digest, size = hashlib.sha256(), 0
                    with source.open("rb") as reader, archive.open(name, "w", force_zip64=True) as writer:
                        while block := reader.read(CHUNK):
                            size += len(block)
                            if size > limits.max_file_bytes:
                                raise ProjectBackupError(f"El archivo creció durante el backup: {source}")
                            digest.update(block)
                            writer.write(block)
                    entries.append({"path": name, "bytes": size, "sha256": digest.hexdigest()})
                archive.writestr("manifest.json", json.dumps(
                    {"format": FORMAT, "created_at": datetime.now(timezone.utc).isoformat(), "files": entries,
                     "secrets_included": False, "excluded_suffixes": list(SECRET_SUFFIXES)},
                    ensure_ascii=False, indent=1))
            handle.flush()
            os.fsync(handle.fileno())
        inspect_projects_backup(partial, limits)
        os.replace(partial, target)
    finally:
        partial.unlink(missing_ok=True)
    secure_private_file(target)
    if os.name != "nt" and stat.S_IMODE(target.stat().st_mode) & 0o077:
        target.unlink(missing_ok=True)
        raise ProjectBackupError("El backup no quedó con permisos privados; se eliminó.")
    return target


def _safe_name(name: str, limits: Limits) -> bool:
    parts = name.split("/")
    return (
        len(parts) >= 2 and parts[0] == "projects" and len(parts) <= limits.max_depth + 1
        and "\\" not in name and "\x00" not in name and ":" not in name
        and all(part not in {"", ".", ".."} for part in parts)
        and not PurePosixPath(name).is_absolute()
    )


def inspect_projects_backup(path: Path, limits: Limits = Limits()) -> dict[str, Any]:
    """Validate manifest, names, types, sizes and every SHA-256."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ProjectBackupError("El backup no existe o es un enlace simbólico.")
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)) or len(names) > limits.max_files + 1:
                raise ProjectBackupError("El ZIP tiene rutas duplicadas o demasiados archivos.")
            if "manifest.json" not in names or archive.getinfo("manifest.json").file_size > 64 * 1024 * 1024:
                raise ProjectBackupError("Falta manifest.json o es demasiado grande.")
            manifest = json.loads(archive.read("manifest.json"))
            if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
                raise ProjectBackupError("Formato de backup no compatible.")
            entries = manifest.get("files")
            if not isinstance(entries, list) or {e.get("path") for e in entries} | {"manifest.json"} != set(names) or len(entries) + 1 != len(names):
                raise ProjectBackupError("El contenido no coincide con el manifiesto.")
            total = 0
            for entry in entries:
                name = entry["path"]
                info = archive.getinfo(name)
                if not _safe_name(name, limits) or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG):
                    raise ProjectBackupError(f"Entrada insegura en el backup: {name!r}")
                total += info.file_size
                if info.file_size > limits.max_file_bytes or total > limits.max_total_bytes or info.file_size != entry["bytes"]:
                    raise ProjectBackupError(f"Tamaño inválido: {name}")
                digest = hashlib.sha256()
                with archive.open(info) as reader:
                    while block := reader.read(CHUNK):
                        digest.update(block)
                if digest.hexdigest() != entry["sha256"]:
                    raise ProjectBackupError(f"SHA-256 incorrecto: {name}")
    except (zipfile.BadZipFile, KeyError, TypeError, AttributeError, ValueError) as exc:
        raise ProjectBackupError("El backup está dañado o mal formado.") from exc
    return {"valid": True, "format": FORMAT, "files": entries, "created_at": manifest.get("created_at")}


def restore_projects_backup(
    path: Path, home: Path, *, apply: bool = False, service_stopped: bool = False, limits: Limits = Limits(),
) -> dict[str, Any]:
    """Dry run by default. Applying keeps the previous tree as ``projects.pre-restore-*``."""
    report = inspect_projects_backup(path, limits)
    result: dict[str, Any] = {"valid": True, "files": len(report["files"]), "applied": False, "previous_tree": None}
    if not apply:
        return result
    if not service_stopped:
        raise ProjectBackupError("Para restaurar hay que confirmar que NODO está cerrado (--service-stopped).")
    home = Path(home)
    target = home / "projects"
    if home.is_symlink() or target.is_symlink():
        raise ProjectBackupError("El destino no puede ser un enlace simbólico.")
    secure_private_directory(home)
    staging = home / f".projects-restore-{uuid.uuid4().hex}"
    staging.mkdir(mode=0o700)
    try:
        with zipfile.ZipFile(path) as archive:
            for entry in report["files"]:
                destination = staging / entry["path"]
                destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                digest = hashlib.sha256()
                fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
                with os.fdopen(fd, "wb") as writer, archive.open(entry["path"]) as reader:
                    while block := reader.read(CHUNK):
                        digest.update(block)
                        writer.write(block)
                if digest.hexdigest() != entry["sha256"]:
                    raise ProjectBackupError(f"El contenido cambió durante la restauración: {entry['path']}")
        previous = None
        if target.exists():
            previous = home / f"projects.pre-restore-{_stamp()}"
            os.rename(target, previous)
        try:
            os.rename(staging / "projects", target)
        except OSError:
            if previous:
                os.rename(previous, target)
            raise
        result.update(applied=True, previous_tree=str(previous) if previous else None)
    finally:
        _remove_tree(staging)
    return result


def _remove_tree(path: Path) -> None:
    import shutil

    shutil.rmtree(path, ignore_errors=True)
