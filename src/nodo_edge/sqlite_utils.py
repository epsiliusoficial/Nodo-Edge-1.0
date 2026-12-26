"""SQLite helpers with predictable connection lifetime semantics."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


class ClosingSQLiteConnection(sqlite3.Connection):
    """Connection whose context-manager exit also closes the handle.

    The stdlib sqlite3 connection context manager commits or rolls back but
    deliberately does not close the connection. NODO's short-lived service
    operations consistently use ``with connection``; closing here prevents
    file-handle leaks while preserving the standard transaction semantics.
    """

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> Any:
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


def connect_sqlite(*args: Any, **kwargs: Any) -> sqlite3.Connection:
    """Create a connection that closes when used as a context manager.

    A caller-supplied ``factory`` is honored; specialized factories that need
    automatic context-manager closure should subclass ``ClosingSQLiteConnection``.
    Explicit ``close()`` and ``contextlib.closing`` remain supported.
    """
    kwargs.setdefault("factory", ClosingSQLiteConnection)
    return sqlite3.connect(*args, **kwargs)


@contextmanager
def databases_kept_open(folder: Path) -> Iterator[int]:
    """Hold one idle connection per database while a server runs.

    NODO opens a connection per operation. When the last one closes, SQLite
    checkpoints and deletes the WAL files, and the next operation creates them
    again; an idle connection avoids that round trip on every request. It holds
    no transaction, so it blocks nobody. Tenant databases are left alone because
    erasing an account deletes their files.
    """
    held: list[sqlite3.Connection] = []
    try:
        for path in sorted(Path(folder).glob("*.db")):
            if path.name.startswith("tenant-") or path.is_symlink():
                continue
            try:
                connection = sqlite3.connect(path, timeout=1, check_same_thread=False)
            except sqlite3.Error:
                continue
            try:
                connection.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
                held.append(connection)
            except sqlite3.Error:
                connection.close()  # a damaged database is reported by the health check
        yield len(held)
    finally:
        for connection in held:
            connection.close()
