from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import stat
import struct
import tempfile
import time
import zipfile
from contextlib import closing
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .config import secure_private_directory, secure_private_file
from . import __version__
from .sqlite_utils import connect_sqlite


_MAGIC = b"NODOBK1\x00"
_AAD = b"nodo-edge-continuity-backup.v1"
_SCHEMA = "nodo.continuity.manifest.v1"
_SALT_BYTES = 16
_NONCE_PREFIX_BYTES = 8
_TAG_BYTES = 16
_CHUNK_BYTES = 1024 * 1024
_MAX_CHUNK_BYTES = 1024 * 1024
_MAX_FILES = 10_000
_MAX_DIRECTORY_ENTRIES = 30_000
_MAX_FILE_BYTES = 512 * 1024 * 1024
_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
_MAX_MANIFEST_BYTES = 16 *  1024 * 1024
_SQLITE_HEADER = b"SQLite format 3\x00"
_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")


class ContinuityError(ValueError):
    pass


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not isinstance(passphrase, str) or not 12 <= len(passphrase) <= 1024:
        raise ContinuityError("La contraseña debe contener entre 12 y 1024 caracteres.")
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(passphrase.encode("utf-8"))


def _sha256(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            block = handle.read(_CHUNK_BYTES)
            if not block:
                break
            size += len(block)
            if size > _MAX_FILE_BYTES:
                raise ContinuityError("Un archivo supera el límite de 512 MiB.")
            digest.update(block)
    return digest.hexdigest(), size


def _copy_bounded_regular_file(source: Path, destination: Path) -> tuple[str, int]:
    """Copy one regular file without following symlinks or exceeding its quota."""
    if source.is_symlink():
        raise ContinuityError("No se permiten enlaces simbólicos dentro de data/.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd: int | None = None
    digest = hashlib.sha256()
    size = 0
    try:
        fd = os.open(source, flags)
        source_stat = os.fstat(fd)
        if not stat.S_ISREG(source_stat.st_mode):
            raise ContinuityError("El directorio de datos contiene un archivo especial no respaldable.")
        with os.fdopen(fd, "rb", closefd=True) as input_handle, destination.open("xb") as output_handle:
            fd = None
            while True:
                block = input_handle.read(_CHUNK_BYTES)
                if not block:
                    break
                size += len(block)
                if size > _MAX_FILE_BYTES:
                    raise ContinuityError("Un archivo supera el límite de 512 MiB.")
                digest.update(block)
                output_handle.write(block)
    except OSError as exc:
        raise ContinuityError("No se pudo leer de forma segura un archivo del directorio de datos.") from exc
    finally:
        if fd is not None:
            os.close(fd)
    return digest.hexdigest(), size


def _sqlite_snapshot(source: Path, destination: Path) -> None:
    if source.is_symlink() or not source.is_file():
        raise ContinuityError("Las bases SQLite deben ser archivos regulares y no enlaces simbólicos.")
    try:
        source_uri = source.resolve().as_uri() + "?mode=ro"
        with closing(connect_sqlite(source_uri, uri=True, timeout=10)) as src, closing(connect_sqlite(destination, timeout=10)) as dst:
            page_count = int(src.execute("PRAGMA page_count").fetchone()[0])
            page_size = int(src.execute("PRAGMA page_size").fetchone()[0])
            if page_count * page_size > _MAX_FILE_BYTES:
                raise ContinuityError("Una base SQLite supera el límite de 512 MiB.")
            src.backup(dst, pages=256, sleep=0.05)
            dst.commit()
        _check_sqlite(destination)
    except sqlite3.Error as exc:
        destination.unlink(missing_ok=True)
        raise ContinuityError("No se pudo crear un snapshot SQLite consistente.") from exc


def _check_sqlite(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise ContinuityError("La base SQLite debe ser un archivo regular.")
    conn: sqlite3.Connection | None = None
    try:
        encoded = path.resolve().as_uri() + "?mode=ro&immutable=1"
        conn = connect_sqlite(encoded, uri=True, timeout=5)
        check = conn.execute("PRAGMA integrity_check").fetchone()
        if not check or check[0] != "ok":
            raise ContinuityError("Una base SQLite no superó integrity_check.")
        if conn.execute("PRAGMA foreign_key_check").fetchall():
            raise ContinuityError("Una base SQLite contiene referencias foráneas inconsistentes.")
    except sqlite3.Error as exc:
        raise ContinuityError("El snapshot SQLite no puede abrirse o verificarse.") from exc
    finally:
        if conn is not None:
            conn.close()


def _safe_archive_path(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 1024 or "\\" in value or "\x00" in value:
        raise ContinuityError("El manifiesto contiene una ruta inválida.")
    pure = PurePosixPath(value)
    reserved_windows = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
    invalid_windows = set('<>:\"|?*')
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        raise ContinuityError("El manifiesto contiene una ruta fuera del directorio de datos.")
    for part in pure.parts:
        device_name = part.split(".", 1)[0].rstrip(" .").upper()
        if (any(ord(char) < 32 or char in invalid_windows for char in part)
                or part.endswith((" ", ".")) or device_name in reserved_windows):
            raise ContinuityError("El manifiesto contiene un nombre de archivo no portable o reservado.")
    normalized = pure.as_posix()
    if normalized != value:
        raise ContinuityError("El manifiesto contiene una ruta no canónica.")
    return normalized


class ContinuityService:
    """Encrypted whole-data-directory backup with verify-before-restore semantics.

    The backup uses per-chunk AES-256-GCM authentication and scrypt key derivation.
    SQLite files are captured through SQLite's online backup API; other files are
    copied as encountered. Stop NODO before backup when a cross-database,
    application-wide point-in-time snapshot is required.
    """

    def __init__(self, data_dir: Path) -> None:
        raw = Path(data_dir).expanduser()
        if raw.is_symlink():
            raise ContinuityError("El directorio de datos no puede ser un enlace simbólico.")
        self.data_dir = raw.resolve()

    def _validate_output(self, output: Path) -> tuple[Path, Path]:
        raw = Path(output).expanduser()
        if raw.is_symlink():
            raise ContinuityError("El archivo de backup no puede ser un enlace simbólico.")
        parent_raw = raw.parent
        if parent_raw.is_symlink():
            raise ContinuityError("El directorio de backup no puede ser un enlace simbólico.")
        parent = parent_raw.resolve()
        target = parent / raw.name
        try:
            target.relative_to(self.data_dir)
        except ValueError:
            pass
        else:
            raise ContinuityError("El backup debe guardarse fuera del directorio de datos para evitar incluirse a sí mismo.")
        if target.exists():
            raise ContinuityError("El archivo de destino ya existe; elegí otro nombre para no sobrescribir backups.")
        if not self.data_dir.is_dir():
            raise ContinuityError("El directorio NODO no existe o no es un directorio seguro.")
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        return target, parent

    def _snapshot_files(self, workspace: Path) -> list[dict[str, Any]]:
        if not self.data_dir.is_dir() or self.data_dir.is_symlink():
            raise ContinuityError("El directorio NODO no existe o no es seguro.")
        snapshot_root = workspace / "snapshot"
        secure_private_directory(snapshot_root)
        records: list[dict[str, Any]] = []
        total = 0
        entries_seen = 0
        pending = [self.data_dir]
        while pending:
            current = pending.pop()
            try:
                with os.scandir(current) as scanner:
                    for entry in scanner:
                        entries_seen += 1
                        if entries_seen > _MAX_DIRECTORY_ENTRIES:
                            raise ContinuityError("El directorio contiene demasiadas entradas para un backup seguro.")
                        source = Path(entry.path)
                        if entry.is_symlink():
                            raise ContinuityError(f"No se permiten enlaces simbólicos dentro de data/: {source.relative_to(self.data_dir)}")
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(source)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            raise ContinuityError("El directorio de datos contiene un archivo especial no respaldable.")
                        rel = _safe_archive_path(source.relative_to(self.data_dir).as_posix())
                        if any(rel.endswith(suffix) for suffix in _SIDECAR_SUFFIXES):
                            # SQLite's backup API includes committed WAL state; copying a
                            # sidecar separately could produce an inconsistent restore.
                            continue
                        if len(records) >= _MAX_FILES:
                            raise ContinuityError("El directorio contiene más de 10.000 archivos.")
                        stat_result = entry.stat(follow_symlinks=False)
                        if stat_result.st_size > _MAX_FILE_BYTES:
                            raise ContinuityError(f"El archivo {rel} supera el límite permitido.")
                        destination = snapshot_root.joinpath(*PurePosixPath(rel).parts)
                        secure_private_directory(destination.parent)
                        with source.open("rb") as handle:
                            is_sqlite = handle.read(len(_SQLITE_HEADER)) == _SQLITE_HEADER
                        if is_sqlite:
                            _sqlite_snapshot(source, destination)
                            kind = "sqlite_snapshot"
                            digest, size = _sha256(destination)
                        else:
                            kind = "file"
                            digest, size = _copy_bounded_regular_file(source, destination)
                        secure_private_file(destination)
                        total += size
                        if total > _MAX_TOTAL_BYTES:
                            raise ContinuityError("El conjunto de datos supera el límite total de 2 GiB.")
                        records.append({"path": rel, "kind": kind, "size_bytes": size, "sha256": digest})
            except OSError as exc:
                raise ContinuityError("No se pudo recorrer de forma segura el directorio de datos.") from exc
        records.sort(key=lambda item: item["path"])
        if not records:
            raise ContinuityError("No hay archivos para respaldar en el directorio NODO.")
        return records

    @staticmethod
    def _encrypt_stream(source: BinaryIO, destination: BinaryIO, passphrase: str) -> dict[str, Any]:
        salt = secrets.token_bytes(_SALT_BYTES)
        nonce_prefix = secrets.token_bytes(_NONCE_PREFIX_BYTES)
        key = _derive_key(passphrase, salt)
        cipher = AESGCM(key)
        header = _MAGIC + salt + nonce_prefix
        destination.write(header)
        counter = 0
        total = 0
        while True:
            block = source.read(_CHUNK_BYTES)
            if not block:
                break
            if len(block) > _MAX_CHUNK_BYTES or counter >= 0xFFFFFFFF:
                raise ContinuityError("El archivo de backup supera la capacidad de cifrado admitida.")
            aad = _AAD + struct.pack(">II", counter, len(block))
            nonce = nonce_prefix + struct.pack(">I", counter)
            encrypted = cipher.encrypt(nonce, block, aad)
            destination.write(struct.pack(">I", len(block)))
            destination.write(encrypted)
            total += len(block)
            counter += 1
        # Authenticated final frame detects truncation and trailing garbage.
        final_aad = _AAD + struct.pack(">I", counter) + b"final"
        final_nonce = nonce_prefix + struct.pack(">I", counter)
        destination.write(struct.pack(">I", 0))
        destination.write(cipher.encrypt(final_nonce, b"", final_aad))
        return {"encrypted_bytes": total, "chunks": counter, "algorithm": "AES-256-GCM-chunked+scrypt"}

    @staticmethod
    def _decrypt_stream(source: BinaryIO, destination: BinaryIO, passphrase: str) -> dict[str, Any]:
        header = source.read(len(_MAGIC) + _SALT_BYTES + _NONCE_PREFIX_BYTES)
        if len(header) != len(_MAGIC) + _SALT_BYTES + _NONCE_PREFIX_BYTES or not header.startswith(_MAGIC):
            raise ContinuityError("El archivo no es un backup NODO Continuity reconocido.")
        salt = header[len(_MAGIC):len(_MAGIC) + _SALT_BYTES]
        nonce_prefix = header[-_NONCE_PREFIX_BYTES:]
        cipher = AESGCM(_derive_key(passphrase, salt))
        counter = 0
        total = 0
        try:
            while True:
                frame_header = source.read(4)
                if len(frame_header) != 4:
                    raise ContinuityError("El backup está truncado o incompleto.")
                length = struct.unpack(">I", frame_header)[0]
                if length == 0:
                    tag = source.read(_TAG_BYTES)
                    if len(tag) != _TAG_BYTES:
                        raise ContinuityError("El cierre autenticado del backup está incompleto.")
                    nonce = nonce_prefix + struct.pack(">I", counter)
                    cipher.decrypt(nonce, tag, _AAD + struct.pack(">I", counter) + b"final")
                    if source.read(1):
                        raise ContinuityError("El backup contiene bytes adicionales después del cierre.")
                    break
                if length > _MAX_CHUNK_BYTES or counter >= 0xFFFFFFFF:
                    raise ContinuityError("El backup contiene un bloque de tamaño inválido.")
                encrypted = source.read(length + _TAG_BYTES)
                if len(encrypted) != length + _TAG_BYTES:
                    raise ContinuityError("El backup contiene un bloque incompleto.")
                nonce = nonce_prefix + struct.pack(">I", counter)
                block = cipher.decrypt(nonce, encrypted, _AAD + struct.pack(">II", counter, length))
                destination.write(block)
                total += len(block)
                if total > _MAX_TOTAL_BYTES + _MAX_MANIFEST_BYTES:
                    raise ContinuityError("El contenido descifrado supera el límite total admitido.")
                counter += 1
        except InvalidTag as exc:
            raise ContinuityError("No se pudo autenticar el backup: contraseña incorrecta o archivo alterado.") from exc
        return {"decrypted_bytes": total, "chunks": counter, "algorithm": "AES-256-GCM-chunked+scrypt"}

    @staticmethod
    def _load_manifest(archive: zipfile.ZipFile) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        infos = archive.infolist()
        names = [item.filename for item in infos]
        if len(infos) > _MAX_FILES + 1 or len(names) != len(set(names)):
            raise ContinuityError("El archivo ZIP contiene demasiadas entradas o nombres duplicados.")
        info_by_name = {item.filename: item for item in infos}
        if "manifest.json" not in info_by_name or info_by_name["manifest.json"].file_size > _MAX_MANIFEST_BYTES:
            raise ContinuityError("El manifiesto del backup falta o es demasiado grande.")
        try:
            manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, zipfile.BadZipFile) as exc:
            raise ContinuityError("El manifiesto no es JSON válido.") from exc
        required = {"schema", "created_at", "source_version", "file_count", "total_bytes", "files", "consistency"}
        if not isinstance(manifest, dict) or set(manifest) != required or manifest.get("schema") != _SCHEMA:
            raise ContinuityError("El esquema del manifiesto no coincide.")
        records = manifest.get("files")
        file_count = manifest.get("file_count")
        total_bytes_declared = manifest.get("total_bytes")
        if (not isinstance(records, list) or not records or len(records) > _MAX_FILES
                or isinstance(file_count, bool) or not isinstance(file_count, int) or file_count != len(records)):
            raise ContinuityError("La lista de archivos del manifiesto es inválida.")
        if isinstance(total_bytes_declared, bool) or not isinstance(total_bytes_declared, int) or not 0 <= total_bytes_declared <= _MAX_TOTAL_BYTES:
            raise ContinuityError("El tamaño total declarado en el manifiesto es inválido.")
        expected = {"manifest.json"}
        total = 0
        seen: set[str] = set()
        seen_casefold: set[str] = set()
        directory_spellings: dict[str, str] = {}
        for item in records:
            if not isinstance(item, dict) or set(item) != {"path", "kind", "size_bytes", "sha256"}:
                raise ContinuityError("El manifiesto contiene una entrada de archivo inválida.")
            rel = _safe_archive_path(item["path"])
            folded = rel.casefold()
            if rel in seen or folded in seen_casefold:
                raise ContinuityError("El manifiesto contiene rutas repetidas o colisiones entre mayúsculas/minúsculas.")
            parts = PurePosixPath(rel).parts
            for index in range(1, len(parts)):
                prefix = PurePosixPath(*parts[:index]).as_posix()
                prefix_folded = prefix.casefold()
                if prefix in seen or prefix_folded in seen_casefold:
                    raise ContinuityError("El manifiesto contiene una ruta dentro de un archivo existente.")
                prior_spelling = directory_spellings.get(prefix_folded)
                if prior_spelling is not None and prior_spelling != prefix:
                    raise ContinuityError("El manifiesto contiene nombres de directorio que colisionan entre mayúsculas/minúsculas.")
                directory_spellings[prefix_folded] = prefix
            if folded in directory_spellings:
                raise ContinuityError("El manifiesto contiene un archivo que reemplaza un directorio existente.")
            if any(existing.startswith(rel + "/") for existing in seen):
                raise ContinuityError("El manifiesto contiene una ruta que reemplaza un directorio existente.")
            seen.add(rel)
            seen_casefold.add(folded)
            if item["kind"] not in {"file", "sqlite_snapshot"}:
                raise ContinuityError("El manifiesto contiene un tipo de archivo desconocido.")
            size = item["size_bytes"]
            digest = item["sha256"]
            if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= _MAX_FILE_BYTES:
                raise ContinuityError("El manifiesto contiene un tamaño inválido.")
            if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ContinuityError("El manifiesto contiene un SHA-256 inválido.")
            total += size
            if total > _MAX_TOTAL_BYTES:
                raise ContinuityError("El manifiesto supera el límite de tamaño total.")
            member = "payload/" + rel
            if member not in info_by_name or info_by_name[member].file_size != size:
                raise ContinuityError("El archivo declarado no coincide con el contenido del ZIP.")
            info = info_by_name[member]
            mode = (info.external_attr >> 16) & 0xFFFF
            file_type = stat.S_IFMT(mode)
            if file_type not in {0, stat.S_IFREG}:
                raise ContinuityError("El backup contiene un enlace simbólico o un archivo especial.")
            if info.flag_bits & 0x1:
                raise ContinuityError("No se permiten entradas ZIP cifradas dentro del contenedor NODO.")
            expected.add(member)
        if expected != set(names):
            raise ContinuityError("El ZIP contiene archivos no declarados por el manifiesto.")
        if manifest.get("total_bytes") != total:
            raise ContinuityError("El tamaño total del manifiesto no coincide.")
        if not isinstance(manifest.get("created_at"), str) or len(manifest["created_at"]) > 64:
            raise ContinuityError("La fecha del manifiesto es inválida.")
        try:
            created_at = datetime.fromisoformat(manifest["created_at"].replace("Z", "+00:00"))
            if created_at.tzinfo is None:
                raise ValueError("timestamp without timezone")
        except ValueError as exc:
            raise ContinuityError("La fecha del manifiesto debe ser ISO-8601 con zona horaria.") from exc
        if not isinstance(manifest.get("source_version"), str) or len(manifest["source_version"]) > 32:
            raise ContinuityError("La versión de origen del manifiesto es inválida.")
        if manifest.get("consistency") != "per_database_sqlite_snapshot_and_file_copy; stop_nodo_for_cross_store_consistency":
            raise ContinuityError("La política de consistencia del manifiesto no es reconocida.")
        return manifest, records

    @classmethod
    def _verify_plain_zip(cls, zip_path: Path, workspace: Path, *, extract_to: Path | None = None) -> dict[str, Any]:
        try:
            with zipfile.ZipFile(zip_path, "r") as archive:
                manifest, records = cls._load_manifest(archive)
                checked = 0
                total = 0
                for item in records:
                    member = "payload/" + item["path"]
                    digest = hashlib.sha256()
                    size = 0
                    destination = None
                    handle = None
                    if extract_to is not None:
                        destination = extract_to.joinpath(*PurePosixPath(item["path"]).parts)
                        secure_private_directory(destination.parent)
                        handle = destination.open("xb")
                    try:
                        with archive.open(member, "r") as source:
                            while True:
                                block = source.read(_CHUNK_BYTES)
                                if not block:
                                    break
                                size += len(block)
                                total += len(block)
                                if size > item["size_bytes"] or total > _MAX_TOTAL_BYTES:
                                    raise ContinuityError("El contenido descomprimido supera los tamaños declarados.")
                                digest.update(block)
                                if handle is not None:
                                    handle.write(block)
                    finally:
                        if handle is not None:
                            handle.close()
                    if size != item["size_bytes"] or digest.hexdigest() != item["sha256"]:
                        raise ContinuityError(f"El archivo {item['path']} no supera la verificación SHA-256.")
                    if destination is not None:
                        secure_private_file(destination)
                        if item["kind"] == "sqlite_snapshot":
                            _check_sqlite(destination)
                    elif item["kind"] == "sqlite_snapshot":
                        temp_db = workspace / ("verify-" + secrets.token_hex(8) + ".sqlite3")
                        try:
                            with archive.open(member, "r") as source, temp_db.open("xb") as target:
                                shutil.copyfileobj(source, target, length=_CHUNK_BYTES)
                            _check_sqlite(temp_db)
                        finally:
                            temp_db.unlink(missing_ok=True)
                    checked += 1
                return {"status": "verified", "schema": _SCHEMA, "created_at": manifest["created_at"], "source_version": manifest["source_version"], "file_count": checked, "total_bytes": total, "sqlite_databases": sum(1 for item in records if item["kind"] == "sqlite_snapshot"), "encryption": "AES-256-GCM-chunked+scrypt", "integrity": "all_files_sha256_and_sqlite_integrity_check"}
        except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
            if isinstance(exc, ContinuityError):
                raise
            raise ContinuityError("El contenedor del backup no es válido o no puede leerse.") from exc

    def create(self, output: Path, passphrase: str) -> dict[str, Any]:
        target, parent = self._validate_output(output)
        workspace_obj = tempfile.TemporaryDirectory(prefix=".nodo-continuity-", dir=parent)
        workspace = Path(workspace_obj.name)
        plain_zip = workspace / "backup.zip"
        encrypted_tmp = workspace / "backup.nodotmp"
        try:
            records = self._snapshot_files(workspace)
            total = sum(item["size_bytes"] for item in records)
            manifest = {
                "schema": _SCHEMA,
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "source_version": __version__,
                "file_count": len(records), "total_bytes": total, "files": records,
                "consistency": "per_database_sqlite_snapshot_and_file_copy; stop_nodo_for_cross_store_consistency",
            }
            manifest_bytes = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
            if len(manifest_bytes) > _MAX_MANIFEST_BYTES:
                raise ContinuityError("El manifiesto supera el tamaño permitido.")
            with zipfile.ZipFile(plain_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as archive:
                archive.writestr("manifest.json", manifest_bytes)
                snapshot_root = workspace / "snapshot"
                for item in records:
                    archive.write(snapshot_root.joinpath(*PurePosixPath(item["path"]).parts), "payload/" + item["path"])
            secure_private_file(plain_zip)
            with plain_zip.open("rb") as source, encrypted_tmp.open("xb") as destination:
                encryption = self._encrypt_stream(source, destination, passphrase)
                destination.flush()
                os.fsync(destination.fileno())
            secure_private_file(encrypted_tmp)
            # Verify the fully encrypted artifact before making it visible.
            verification = self.verify(encrypted_tmp, passphrase)
            try:
                # Hard-link publication is atomic and refuses to replace an existing path.
                os.link(encrypted_tmp, target)
            except FileExistsError as exc:
                raise ContinuityError("El archivo de destino apareció durante la operación; no se sobrescribió.") from exc
            except OSError as exc:
                raise ContinuityError("El sistema de archivos no permite publicar el backup de forma atómica y segura.") from exc
            encrypted_tmp.unlink(missing_ok=True)
            secure_private_file(target)
            return {"status": "created", "backup_file": str(target), "file_count": len(records), "total_bytes": total, "encrypted_file_bytes": target.stat().st_size, "sqlite_databases": sum(1 for item in records if item["kind"] == "sqlite_snapshot"), "encryption": encryption["algorithm"], "verified_before_publish": verification["status"] == "verified", "consistency": manifest["consistency"]}
        finally:
            workspace_obj.cleanup()

    def _decrypt_to_workspace(self, backup_file: Path, passphrase: str, workspace: Path) -> tuple[Path, dict[str, Any]]:
        raw = Path(backup_file).expanduser()
        if raw.is_symlink() or not raw.is_file():
            raise ContinuityError("El backup debe ser un archivo regular y no un enlace simbólico.")
        if raw.stat().st_size > _MAX_TOTAL_BYTES + 64 * 1024 * 1024:
            raise ContinuityError("El archivo cifrado supera el límite de tamaño.")
        plain = workspace / "decrypted.zip"
        with raw.open("rb") as source, plain.open("xb") as destination:
            decryption = self._decrypt_stream(source, destination, passphrase)
        secure_private_file(plain)
        return plain, decryption

    def verify(self, backup_file: Path, passphrase: str) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix=".nodo-continuity-verify-") as temp:
            workspace = Path(temp)
            plain, decryption = self._decrypt_to_workspace(backup_file, passphrase, workspace)
            result = self._verify_plain_zip(plain, workspace)
            return {**result, "backup_file": str(Path(backup_file).expanduser().resolve()), "decryption": decryption}

    def restore(self, backup_file: Path, passphrase: str) -> dict[str, Any]:
        if self.data_dir.is_symlink():
            raise ContinuityError("El directorio de datos de destino no puede ser un enlace simbólico.")
        target_parent = self.data_dir.parent
        target_parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".nodo-continuity-restore-") as temp:
            workspace = Path(temp)
            plain, decryption = self._decrypt_to_workspace(backup_file, passphrase, workspace)
            staging = target_parent / (".nodo-restore-" + secrets.token_hex(8))
            secure_private_directory(staging)
            try:
                verification = self._verify_plain_zip(plain, workspace, extract_to=staging)
                # Ensure all staged directories have private permissions.
                for directory in sorted((p for p in staging.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
                    secure_private_directory(directory)
                rollback: Path | None = None
                if self.data_dir.exists():
                    if not self.data_dir.is_dir():
                        raise ContinuityError("El destino de restauración existe y no es un directorio.")
                    rollback = target_parent / (".nodo-rollback-" + time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4))
                    os.replace(self.data_dir, rollback)
                try:
                    if rollback is not None:
                        secure_private_directory(rollback)
                    os.replace(staging, self.data_dir)
                    secure_private_directory(self.data_dir)
                except Exception:
                    if self.data_dir.exists():
                        failed_tree = target_parent / (".nodo-restore-failed-" + secrets.token_hex(4))
                        try:
                            os.replace(self.data_dir, failed_tree)
                        except OSError:
                            pass
                    if rollback is not None and rollback.exists() and not self.data_dir.exists():
                        os.replace(rollback, self.data_dir)
                    raise
                return {"status": "restored", "data_dir": str(self.data_dir), "rollback_directory": str(rollback) if rollback else None, "file_count": verification["file_count"], "total_bytes": verification["total_bytes"], "sqlite_databases": verification["sqlite_databases"], "decryption": decryption, "note": "Detené NODO antes de restaurar. El directorio anterior se conserva como rollback; protegelo y eliminálo manualmente cuando confirmes el arranque."}
            finally:
                if staging.exists():
                    shutil.rmtree(staging, ignore_errors=True)
