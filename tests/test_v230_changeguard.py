from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from nodo_edge.changeguard import ChangeGuardError, ChangeGuardService


class ChangeGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ChangeGuardService(Path(self.temp.name) / "changeguard.db", max_snapshots=50)

    def tearDown(self):
        self.temp.cleanup()

    def test_snapshots_are_hash_linked_and_compare_without_exposing_values(self):
        first = self.service.create_snapshot(
            {"network": {"port": 8765, "remote": False}, "runtime": {"workers": 1}},
            label="before", created_by="operator",
        )
        second = self.service.create_snapshot(
            {"network": {"port": 9443, "remote": True}, "runtime": {"workers": 1}, "feature": "mesh"},
            label="after", created_by="operator",
        )
        report = self.service.compare(first["snapshot_id"], second["snapshot_id"])
        self.assertTrue(report["drift_detected"])
        self.assertEqual(2, report["summary"]["changed"])
        self.assertEqual(1, report["summary"]["added"])
        serialized = json.dumps(report)
        self.assertNotIn('"before": 8765', serialized)
        self.assertIn("before_sha256", serialized)
        self.assertTrue(self.service.verify_history()["valid"])

    def test_sensitive_fields_are_excluded_before_persistence(self):
        snapshot = self.service.create_snapshot(
            {"safe": 10, "api_token": "secret-value", "nested": {"privateKeyPem": "pem-secret", "mode": "readonly"}},
            label="safe", created_by="operator",
        )
        self.assertEqual(2, snapshot["excluded_sensitive_fields"])
        with sqlite3.connect(self.service.database) as conn:
            payload = conn.execute("SELECT payload_json FROM changeguard_snapshots").fetchone()[0]
        self.assertNotIn("secret-value", payload)
        self.assertNotIn("pem-secret", payload)
        self.assertIn('"safe":10', payload)

    def test_tampering_snapshot_actor_payload_or_sequence_is_detected(self):
        first = self.service.create_snapshot({"mode": "a"}, label="one", created_by="operator")
        self.service.create_snapshot({"mode": "b"}, label="two", created_by="operator")
        self.assertTrue(self.service.verify_history()["valid"])
        with sqlite3.connect(self.service.database) as conn:
            conn.execute("UPDATE changeguard_snapshots SET actor='intruder' WHERE snapshot_id=?", (first["snapshot_id"],))
        result = self.service.verify_history()
        self.assertFalse(result["valid"])
        self.assertEqual("hash_mismatch", result["reason"])
        with self.assertRaisesRegex(ChangeGuardError, "íntegra"):
            self.service.compare(first["snapshot_id"], self.service.latest()["snapshot_id"])

    def test_invalid_manifests_and_limits_are_rejected(self):
        for manifest in ([], {"float": float("nan")}, {"big": "x" * 513}, {"nested": {"x": {"y": {"z": {"a": {"b": {"c": 1}}}}}}}):
            with self.subTest(manifest=type(manifest).__name__), self.assertRaises(ChangeGuardError):
                self.service.create_snapshot(manifest, label="test", created_by="operator")
        self.service.create_snapshot({"x": 1}, label="one", created_by="operator")
        for limit in (True, 0, 101, "5"):
            with self.subTest(limit=limit), self.assertRaises(ChangeGuardError):
                self.service.list_snapshots(limit)

    def test_identical_and_missing_snapshot_comparisons_are_rejected(self):
        first = self.service.create_snapshot({"x": 1}, label="one", created_by="operator")
        with self.assertRaises(ChangeGuardError):
            self.service.compare(first["snapshot_id"], first["snapshot_id"])
        with self.assertRaises(ChangeGuardError):
            self.service.compare("missing", first["snapshot_id"])


if __name__ == "__main__":
    unittest.main()
