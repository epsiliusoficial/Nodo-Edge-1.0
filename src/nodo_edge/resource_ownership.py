"""Who owns each project folder on disk, so erasing an account can also erase its files.

Rows live in a normal owned table, therefore export, purge and backups already
cover them. Folders without a row are reported as unattributed, never guessed.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DATABASE = "resource-ownership.db"
LOCAL_OPERATOR = "local-operator"
METADATA_FOLDER = ".nodo_android"  # per-project metadata kept outside the project


class ResourceOwnership:
    def __init__(self, projects_root: Path, data_dir: Path | None = None) -> None:
        self.root = Path(projects_root)
        self.database = Path(data_dir) / DATABASE if data_dir else None

    def _connect(self) -> sqlite3.Connection:
        assert self.database is not None
        conn = sqlite3.connect(self.database, timeout=10)
        conn.execute("CREATE TABLE IF NOT EXISTS owned_project_folders("
                     "folder TEXT PRIMARY KEY, owner_id TEXT NOT NULL, created_at TEXT NOT NULL)")
        return conn

    def register(self, folder: str, owner: str | None = None) -> None:
        if self.database is None:
            return
        conn = self._connect()
        try:
            with conn:
                conn.execute("INSERT OR IGNORE INTO owned_project_folders VALUES(?,?,?)",
                             (folder, owner or LOCAL_OPERATOR, datetime.now(timezone.utc).isoformat()))
        finally:
            conn.close()

    def owners(self) -> dict[str, str]:
        if self.database is None or not self.database.is_file():
            return {}
        conn = self._connect()
        try:
            return dict(conn.execute("SELECT folder, owner_id FROM owned_project_folders").fetchall())
        finally:
            conn.close()

    def unattributed(self) -> list[str]:
        """Top-level entries with files that no row explains."""
        if not self.root.is_dir():
            return []
        known = self.owners()
        metadata = self.root / METADATA_FOLDER
        if metadata.is_dir() and all(entry.name in known for entry in metadata.iterdir()):
            known[METADATA_FOLDER] = LOCAL_OPERATOR  # every child belongs to a registered project
        return sorted(entry.name for entry in self.root.iterdir() if entry.name not in known and (
            entry.is_symlink() or entry.is_file() or any(p.is_file() or p.is_symlink() for p in entry.rglob("*"))))

    def claim_existing(self) -> list[str]:
        """Attribute the current unowned folders to the operator; run once after upgrading."""
        folders = self.unattributed()
        for folder in folders:
            self.register(folder, LOCAL_OPERATOR)
        return folders

