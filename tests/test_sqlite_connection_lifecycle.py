from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from nodo_edge.sqlite_utils import ClosingSQLiteConnection, connect_sqlite


class SQLiteConnectionLifecycleTests(unittest.TestCase):
    def test_context_manager_commits_and_closes_connection(self):
        with tempfile.TemporaryDirectory(prefix="nodo-sqlite-lifecycle-") as tmp:
            database = Path(tmp) / "lifecycle.db"
            connection = connect_sqlite(database)
            with connection:
                connection.execute("CREATE TABLE sample (value TEXT NOT NULL)")
                connection.execute("INSERT INTO sample(value) VALUES ('committed')")
            with self.assertRaises(sqlite3.ProgrammingError):
                connection.execute("SELECT 1")
            with closing(connect_sqlite(database)) as check:
                self.assertEqual("committed", check.execute("SELECT value FROM sample").fetchone()[0])

    def test_context_manager_rolls_back_and_closes_on_exception(self):
        with tempfile.TemporaryDirectory(prefix="nodo-sqlite-rollback-") as tmp:
            database = Path(tmp) / "rollback.db"
            with closing(connect_sqlite(database)) as setup:
                setup.execute("CREATE TABLE sample (value TEXT NOT NULL)")
                setup.commit()
            connection = connect_sqlite(database)
            with self.assertRaisesRegex(RuntimeError, "expected"):
                with connection:
                    connection.execute("INSERT INTO sample(value) VALUES ('rolled-back')")
                    raise RuntimeError("expected")
            with self.assertRaises(sqlite3.ProgrammingError):
                connection.execute("SELECT 1")
            with closing(connect_sqlite(database)) as check:
                self.assertEqual(0, check.execute("SELECT COUNT(*) FROM sample").fetchone()[0])

    def test_custom_connection_factory_is_preserved(self):
        class CustomConnection(ClosingSQLiteConnection):
            marker = "preserved"

        with tempfile.TemporaryDirectory(prefix="nodo-sqlite-custom-factory-") as tmp:
            connection = connect_sqlite(Path(tmp) / "custom.db", factory=CustomConnection)
            self.assertIsInstance(connection, CustomConnection)
            with connection:
                connection.execute("CREATE TABLE sample (value TEXT)")
            with self.assertRaises(sqlite3.ProgrammingError):
                connection.execute("SELECT 1")


if __name__ == "__main__":
    unittest.main()
