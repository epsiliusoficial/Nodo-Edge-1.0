from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sqlite3
import tempfile
import time
import urllib.parse
from pathlib import Path
from contextlib import closing
from typing import Any

from .sqlite_utils import connect_sqlite

_BACKUP_RE = re.compile(r"^nodo-replica-(\d{10})-([a-f0-9]{8})\.sqlite3$")
_MANIFEST_SCHEMA = "nodo.cloud-replica-backup.v1"
_MAX_BACKUP_BYTES = 256 * 1024 * 1024
_MAX_MANIFEST_BYTES = 16 * 1024


class CloudRecoveryError(ValueError):
    pass


class CloudRecoveryManager:
    """Local offline backup/verify/restore for SyncReplicaStore SQLite databases."""

    def __init__(self, database: Path) -> None:
        self.database = Path(database).expanduser()

    @staticmethod
    def _hash_file(path: Path) -> tuple[str, int]:
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > _MAX_BACKUP_BYTES:
                    raise CloudRecoveryError("Replica backup exceeds 256 MiB.")
                digest.update(chunk)
        return digest.hexdigest(), size

    @staticmethod
    def _inspect_database(path: Path) -> dict[str, Any]:
        if path.is_symlink() or not path.is_file():
            raise CloudRecoveryError("Backup database must be a regular non-symlink file.")
        encoded_path = urllib.parse.quote(path.resolve().as_posix(), safe="/:\\")
        uri = f"file:{encoded_path}?mode=ro&immutable=1"
        try:
            conn = connect_sqlite(uri, uri=True, timeout=5)
            conn.row_factory = sqlite3.Row
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != "ok":
                raise CloudRecoveryError("SQLite integrity_check failed.")
            foreign_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
            if foreign_errors:
                raise CloudRecoveryError("SQLite foreign_key_check detected inconsistent references.")
            tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            required = {"sync_replica_state", "sync_replica_events", "sync_replica_snapshot"}
            if not required.issubset(tables):
                raise CloudRecoveryError("Backup is not a recognized NODO Sync Replica database.")
            state = conn.execute("SELECT cursor,org_id,site_id,snapshot_cursor,snapshot_sha256 FROM sync_replica_state WHERE state_id=1").fetchone()
            if state is None:
                raise CloudRecoveryError("Backup replica state is missing.")
            event_count = int(conn.execute("SELECT COUNT(*) FROM sync_replica_events").fetchone()[0])
            snapshot_count = int(conn.execute("SELECT COUNT(*) FROM sync_replica_snapshot").fetchone()[0])
            return {"cursor": int(state["cursor"]), "org_id": state["org_id"], "site_id": state["site_id"], "snapshot_cursor": state["snapshot_cursor"], "snapshot_sha256": state["snapshot_sha256"], "event_count": event_count, "snapshot_count": snapshot_count}
        except sqlite3.Error as exc:
            raise CloudRecoveryError("Backup is not a readable SQLite database.") from exc
        finally:
            try:
                conn.close()  # type: ignore[possibly-undefined]
            except (NameError, sqlite3.Error):
                pass

    @staticmethod
    def _manifest_path(backup_path: Path) -> Path:
        return backup_path.with_suffix(backup_path.suffix + ".manifest.json")

    def create(self, destination: Path, keep: int = 10) -> dict[str, Any]:
        if isinstance(keep, bool) or not isinstance(keep, int) or not 1 <= keep <= 100:
            raise CloudRecoveryError("keep must be between 1 and 100.")
        source = self.database
        if source.is_symlink() or not source.is_file():
            raise CloudRecoveryError("Replica database must exist as a regular non-symlink file.")
        source = source.resolve()
        raw_target_dir = Path(destination).expanduser()
        if raw_target_dir.is_symlink():
            raise CloudRecoveryError("Backup destination cannot be a symlink.")
        target_dir = raw_target_dir.resolve()
        target_dir.mkdir(parents=True, exist_ok=True)
        if not target_dir.is_dir():
            raise CloudRecoveryError("Backup destination must be a regular directory.")
        stamp = int(time.time())
        suffix = os.urandom(4).hex()
        filename = f"nodo-replica-{stamp}-{suffix}.sqlite3"
        final_db = target_dir / filename
        final_manifest = self._manifest_path(final_db)
        if final_db.exists() or final_manifest.exists():
            raise CloudRecoveryError("Backup filename collision; retry.")
        fd, temp_name = tempfile.mkstemp(prefix=".nodo-replica-", suffix=".tmp", dir=target_dir)
        os.close(fd)
        temp_db = Path(temp_name)
        manifest_temp: Path | None = None
        try:
            with closing(connect_sqlite(source, timeout=10)) as src, closing(connect_sqlite(temp_db, timeout=10)) as dst:
                src.backup(dst)
                dst.commit()
            try:
                temp_db.chmod(0o600)
            except OSError:
                pass
            state = self._inspect_database(temp_db)
            digest, size = self._hash_file(temp_db)
            manifest = {
                "schema": _MANIFEST_SCHEMA,
                "backup_file": filename,
                "created_at": stamp,
                "sha256": digest,
                "size_bytes": size,
                "cursor": state["cursor"],
                "scope": {"org_id": state["org_id"], "site_id": state["site_id"]},
                "event_count": state["event_count"],
                "snapshot_cursor": state["snapshot_cursor"],
                "integrity_check": "ok",
                "authentication": "sha256-integrity-only",
            }
            manifest_bytes = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
            if len(manifest_bytes) > _MAX_MANIFEST_BYTES:
                raise CloudRecoveryError("Backup manifest exceeds the allowed size.")
            manifest_temp = target_dir / f".{final_manifest.name}.{os.urandom(4).hex()}.tmp"
            descriptor = os.open(str(manifest_temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(manifest_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_db, final_db)
            os.replace(manifest_temp, final_manifest)
            try:
                final_db.chmod(0o600)
                final_manifest.chmod(0o600)
            except OSError:
                pass
        finally:
            temp_db.unlink(missing_ok=True)
            if manifest_temp is not None:
                manifest_temp.unlink(missing_ok=True)
        pruned = self._prune(target_dir, keep)
        return {"backup_file": str(final_db), "manifest_file": str(final_manifest), "sha256": digest, "size_bytes": size, "cursor": state["cursor"], "scope": manifest["scope"], "pruned": pruned, "integrity_check": "ok"}

    def _prune(self, directory: Path, keep: int) -> int:
        candidates: list[tuple[int, Path, Path]] = []
        for manifest_path in directory.glob("nodo-replica-*.sqlite3.manifest.json"):
            if manifest_path.is_symlink() or not manifest_path.is_file():
                continue
            db_path = manifest_path.with_name(manifest_path.name.removesuffix(".manifest.json"))
            match = _BACKUP_RE.fullmatch(db_path.name)
            if not match or db_path.is_symlink() or not db_path.is_file():
                continue
            candidates.append((max(int(match.group(1)), int(manifest_path.stat().st_mtime_ns)), db_path, manifest_path))
        candidates.sort(key=lambda item: item[0], reverse=True)
        removed = 0
        for _stamp, db_path, manifest_path in candidates[keep:]:
            db_path.unlink(missing_ok=True)
            manifest_path.unlink(missing_ok=True)
            removed += 1
        return removed

    def verify(self, backup_file: Path) -> dict[str, Any]:
        raw_path = Path(backup_file).expanduser()
        if raw_path.is_symlink():
            raise CloudRecoveryError("Backup file cannot be a symlink.")
        path = raw_path.resolve()
        if not _BACKUP_RE.fullmatch(path.name) or not path.is_file():
            raise CloudRecoveryError("Backup filename or file type is invalid.")
        manifest_path = self._manifest_path(path)
        if manifest_path.is_symlink() or not manifest_path.is_file() or manifest_path.stat().st_size > _MAX_MANIFEST_BYTES:
            raise CloudRecoveryError("Backup manifest is missing, unsafe or too large.")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CloudRecoveryError("Backup manifest is not valid JSON.") from exc
        required = {"schema", "backup_file", "created_at", "sha256", "size_bytes", "cursor", "scope", "event_count", "snapshot_cursor", "integrity_check", "authentication"}
        if not isinstance(manifest, dict) or set(manifest) != required or manifest.get("schema") != _MANIFEST_SCHEMA or manifest.get("backup_file") != path.name:
            raise CloudRecoveryError("Backup manifest schema or filename does not match.")
        integer_fields = ("created_at", "size_bytes", "cursor", "event_count")
        if any(isinstance(manifest.get(name), bool) or not isinstance(manifest.get(name), int) or manifest[name] < 0 for name in integer_fields):
            raise CloudRecoveryError("Backup manifest contains invalid numeric metadata.")
        filename_match = _BACKUP_RE.fullmatch(path.name)
        if filename_match is None or int(filename_match.group(1)) != manifest["created_at"]:
            raise CloudRecoveryError("Backup manifest creation time does not match its filename.")
        if manifest["size_bytes"] > _MAX_BACKUP_BYTES:
            raise CloudRecoveryError("Backup manifest declares a file larger than the permitted backup size.")
        if not isinstance(manifest.get("sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", manifest["sha256"]):
            raise CloudRecoveryError("Backup manifest SHA-256 value is malformed.")
        if manifest.get("snapshot_cursor") is not None and (isinstance(manifest["snapshot_cursor"], bool) or not isinstance(manifest["snapshot_cursor"], int) or manifest["snapshot_cursor"] < 0):
            raise CloudRecoveryError("Backup manifest snapshot cursor is invalid.")
        scope_value = manifest.get("scope")
        if not isinstance(scope_value, dict) or set(scope_value) != {"org_id", "site_id"}:
            raise CloudRecoveryError("Backup manifest scope is invalid.")
        org_value, site_value = scope_value["org_id"], scope_value["site_id"]
        if org_value is not None and (not isinstance(org_value, str) or not re.fullmatch(r"org_[a-f0-9]{16}", org_value)):
            raise CloudRecoveryError("Backup manifest organization ID is invalid.")
        if site_value is not None and (not isinstance(site_value, str) or not re.fullmatch(r"site_[a-f0-9]{16}", site_value)):
            raise CloudRecoveryError("Backup manifest site ID is invalid.")
        if manifest.get("snapshot_cursor") is not None and manifest["snapshot_cursor"] > manifest["cursor"]:
            raise CloudRecoveryError("Backup snapshot cursor cannot exceed the replica cursor.")
        if manifest.get("integrity_check") != "ok" or manifest.get("authentication") != "sha256-integrity-only":
            raise CloudRecoveryError("Backup manifest verification mode is invalid.")
        digest, size = self._hash_file(path)
        if manifest.get("sha256") != digest or manifest.get("size_bytes") != size:
            raise CloudRecoveryError("Backup SHA-256 or size does not match the manifest.")
        state = self._inspect_database(path)
        if manifest.get("integrity_check") != "ok" or manifest.get("cursor") != state["cursor"] or manifest.get("scope") != {"org_id": state["org_id"], "site_id": state["site_id"]} or manifest.get("event_count") != state["event_count"] or manifest.get("snapshot_cursor") != state["snapshot_cursor"]:
            raise CloudRecoveryError("Backup manifest metadata does not match the SQLite replica.")
        return {"status": "verified", "backup_file": str(path), "sha256": digest, "size_bytes": size, **state, "authentication": "sha256-integrity-only"}

    def list_backups(self, directory: Path) -> list[dict[str, Any]]:
        raw_root = Path(directory).expanduser()
        if raw_root.is_symlink():
            raise CloudRecoveryError("Backup directory cannot be a symlink.")
        root = raw_root.resolve()
        if not root.is_dir():
            raise CloudRecoveryError("Backup directory does not exist or is unsafe.")
        items = []
        paths = [path for path in root.glob("nodo-replica-*.sqlite3") if not path.is_symlink()]
        paths.sort(key=lambda path: path.stat().st_mtime_ns if path.exists() else 0, reverse=True)
        for path in paths[:100]:
            if path.is_symlink() or not _BACKUP_RE.fullmatch(path.name):
                continue
            try:
                report = self.verify(path)
                report["status"] = "verified"
            except CloudRecoveryError as exc:
                report = {"backup_file": str(path), "status": "invalid", "error": str(exc)[:200]}
            items.append(report)
        return items

    def restore(self, backup_file: Path, target_database: Path | None = None, expected_org_id: str | None = None, expected_site_id: str | None = None) -> dict[str, Any]:
        verified = self.verify(backup_file)
        raw_target = Path(target_database).expanduser() if target_database else self.database
        if raw_target.is_symlink():
            raise CloudRecoveryError("Restore target cannot be a symlink.")
        target = raw_target.resolve()
        if target.exists() and not target.is_file():
            raise CloudRecoveryError("Restore target must be a regular file or a new path.")
        if target == Path(backup_file).expanduser().resolve():
            raise CloudRecoveryError("Backup and restore target must be different files.")
        scope = {"org_id": verified["org_id"], "site_id": verified["site_id"]}
        if expected_org_id is not None and scope["org_id"] != expected_org_id:
            raise CloudRecoveryError("Backup organization scope does not match the requested restore scope.")
        if expected_site_id is not None and scope["site_id"] != expected_site_id:
            raise CloudRecoveryError("Backup site scope does not match the requested restore scope.")
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".restore", dir=target.parent)
        os.close(fd)
        temporary = Path(temp_name)
        try:
            backup_source = Path(verified["backup_file"])
            if backup_source.is_symlink():
                raise CloudRecoveryError("Backup file changed to a symlink during restore.")
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            source_fd = os.open(str(backup_source), os.O_RDONLY | nofollow)
            opened_stat = os.fstat(source_fd)
            current_stat = backup_source.lstat()
            if not stat.S_ISREG(opened_stat.st_mode) or opened_stat.st_nlink > 1 or not os.path.samestat(opened_stat, current_stat):
                os.close(source_fd)
                raise CloudRecoveryError("Backup file changed identity or is not a regular file during restore.")
            try:
                with os.fdopen(source_fd, "rb") as source, temporary.open("wb") as output:
                    copied = 0
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        copied += len(chunk)
                        if copied > _MAX_BACKUP_BYTES:
                            raise CloudRecoveryError("Backup grew beyond the 256 MiB restore limit.")
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
            except Exception:
                # fdopen owns source_fd after successful construction.
                raise
            try:
                temporary.chmod(0o600)
            except OSError:
                pass
            copied_digest, copied_size = self._hash_file(temporary)
            if copied_digest != verified["sha256"] or copied_size != verified["size_bytes"]:
                raise CloudRecoveryError("Backup changed between verification and restore; atomic replacement was cancelled.")
            restored_state = self._inspect_database(temporary)
            if restored_state["cursor"] != verified["cursor"]:
                raise CloudRecoveryError("Restored database cursor changed during copy.")
            # Remove stale SQLite sidecars only after full validation. Stop the NODO
            # process before restoring to avoid replacing a database in active use.
            for suffix in ("-wal", "-shm"):
                Path(str(target) + suffix).unlink(missing_ok=True)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
        return {"status": "restored", "database": str(target), "cursor": verified["cursor"], "scope": scope, "integrity_check": "ok", "requires_application_restart": True}
