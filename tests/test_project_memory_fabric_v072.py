from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from nodo_edge.project_memory import ProjectMemoryError, ProjectMemoryService


class ProjectMemoryFabricTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "memory.db"
        self.service = ProjectMemoryService(self.path)
        self.owner = "cred_aaaaaaaaaaaaaaaa"
        self.reader = "cred_bbbbbbbbbbbbbbbb"
        self.writer = "cred_cccccccccccccccc"

    def test_read_share_is_project_scoped_and_revoke_is_immediate(self):
        self.service.put(owner=self.owner, project_id="SiPi", entry_key="architecture",
                         title="Runtime architecture", content="Parser bytecode interpreter and compiler tests.")
        self.service.grant(owner=self.owner, project_id="SiPi", grantee_id=self.reader,
                           permission="read", ttl_days=7)
        shared = self.service.search(owner=self.reader, workspace_owner=self.owner,
                                     project_id="SiPi", query="parser bytecode")
        self.assertEqual(1, len(shared["results"]))
        self.assertEqual(self.owner, shared["results"][0]["workspace_owner"])
        self.assertIn("untrusted_project_data", shared["results"][0]["trust"])
        with self.assertRaises(ProjectMemoryError):
            self.service.search(owner=self.reader, workspace_owner=self.owner,
                                project_id="OtherProject", query="parser bytecode")
        with self.assertRaises(ProjectMemoryError):
            self.service.put(owner=self.reader, workspace_owner=self.owner, project_id="SiPi",
                             entry_key="new", title="No write", content="Read grant cannot write.")
        self.assertTrue(self.service.revoke(owner=self.owner, project_id="SiPi", grantee_id=self.reader)["revoked"])
        with self.assertRaises(ProjectMemoryError):
            self.service.search(owner=self.reader, workspace_owner=self.owner, project_id="SiPi", query="parser bytecode")

    def test_write_share_can_write_and_delete_only_in_granted_workspace(self):
        self.service.put(owner=self.owner, project_id="Game", entry_key="notes",
                         title="Game notes", content="Collision system and level streaming.")
        self.service.grant(owner=self.owner, project_id="Game", grantee_id=self.writer, permission="write", ttl_days=5)
        stored = self.service.put(owner=self.writer, workspace_owner=self.owner, project_id="Game",
                                  entry_key="review", title="QA review", content="Collision regression tests passed.")
        self.assertEqual("created", stored["action"])
        deleted = self.service.delete(owner=self.writer, workspace_owner=self.owner,
                                       project_id="Game", entry_key="review")
        self.assertTrue(deleted["deleted"])
        with self.assertRaises(ProjectMemoryError):
            self.service.search(owner=self.writer, workspace_owner=self.owner,
                                project_id="AnotherProject", query="collision regression")

    def test_share_list_contains_audit_but_not_memory_content(self):
        self.service.put(owner=self.owner, project_id="app", entry_key="design",
                         title="Private title", content="Private body that must not be returned in the share audit.")
        self.service.grant(owner=self.owner, project_id="app", grantee_id=self.reader)
        self.service.revoke(owner=self.owner, project_id="app", grantee_id=self.reader)
        listing = self.service.list_shares(owner=self.owner, project_id="app")
        self.assertEqual([], listing["shares"])
        self.assertEqual(["revoke", "grant"], [item["action"] for item in listing["recent_audit"]])
        self.assertNotIn("Private body", str(listing))

    def test_expired_share_is_denied(self):
        self.service.put(owner=self.owner, project_id="app", entry_key="note",
                         title="Build note", content="Test suite architecture and regression fixtures.")
        self.service.grant(owner=self.owner, project_id="app", grantee_id=self.reader)
        with sqlite3.connect(self.path) as conn:
            conn.execute("UPDATE project_memory_grants SET expires_at='2000-01-01T00:00:00.000Z'")
        with self.assertRaises(ProjectMemoryError):
            self.service.search(owner=self.reader, workspace_owner=self.owner,
                                project_id="app", query="test suite regression")

    def test_legacy_memory_database_gets_share_tables_without_losing_entries(self):
        legacy_path = Path(self.temp.name) / "legacy-memory.db"
        with sqlite3.connect(legacy_path) as conn:
            conn.execute("""CREATE TABLE project_memory_entries(
                memory_id TEXT PRIMARY KEY, owner TEXT NOT NULL, project_id TEXT NOT NULL,
                entry_key TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL,
                tags_json TEXT NOT NULL, importance INTEGER NOT NULL, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, expires_at TEXT,
                UNIQUE(owner,project_id,entry_key)
            )""")
            conn.execute("""INSERT INTO project_memory_entries(
                memory_id,owner,project_id,entry_key,title,content,tags_json,importance,created_at,updated_at,expires_at
            ) VALUES('old-memory','cred_aaaaaaaaaaaaaaaa','p','legacy','Legacy','Keep this note','[]',3,'2026-01-01','2026-01-01',NULL)""")
        migrated = ProjectMemoryService(legacy_path)
        with sqlite3.connect(legacy_path) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(project_memory_entries)")}
            grants = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='project_memory_grants'").fetchone()
        self.assertIn("embedding_json", columns)
        self.assertIn("embedding_model", columns)
        self.assertIsNotNone(grants)
        found = migrated.search(owner="cred_aaaaaaaaaaaaaaaa", project_id="p", query="keep note")
        self.assertEqual("old-memory", found["results"][0]["memory_id"])

    def test_invalid_grantee_and_owner_self_share_are_rejected(self):
        with self.assertRaises(ProjectMemoryError):
            self.service.grant(owner=self.owner, project_id="app", grantee_id="not-a-credential")
        with self.assertRaises(ProjectMemoryError):
            self.service.grant(owner=self.owner, project_id="app", grantee_id=self.owner)


if __name__ == "__main__":
    unittest.main()
