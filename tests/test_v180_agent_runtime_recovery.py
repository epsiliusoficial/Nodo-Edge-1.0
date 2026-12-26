from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nodo_edge.agent_runtime import AgentBenchmarkService, AgentRuntimeError, AgentRuntimeService
from nodo_edge.cloud_recovery import CloudRecoveryError, CloudRecoveryManager
from nodo_edge.cloud_sync_client import SyncReplicaStore


class _FakeAgents:
    def __init__(self):
        self.lifecycle = "catalog"
        self.trusted = True
        self.metadata = {}

    def get(self, package_key):
        if package_key != "agent_helper@1.0.0":
            return None
        return {
            "package_key": package_key,
            "lifecycle": self.lifecycle,
            "publisher": {"signature_valid": True, "trusted": self.trusted},
            "card": {"requested_scopes": ["tools:discover"], "metadata": self.metadata},
        }


class _FakeSandbox:
    def __init__(self):
        self.ready = True
        self.allowed_package = "demo-readonly@1.0.0"
        self.calls = []
        self.output = {"status": "ok", "value": 42}

    def _resolve_catalog_package(self, package_key):
        if package_key != self.allowed_package:
            raise ValueError("package is not catalogued")
        return Path("/fake/catalog/package"), {"id": "demo-readonly"}

    def status(self):
        return {"status": "ready" if self.ready else "unavailable", "execution_enabled": self.ready}

    def run_package(self, package_key, payload):
        if not self.ready:
            raise RuntimeError("sandbox unavailable")
        self.calls.append((package_key, dict(payload)))
        return {"status": "completed", "sandboxed": True, "runtime": "docker", "result": dict(self.output), "isolation": {"network": "none"}}


class AgentRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.agents = _FakeAgents()
        self.sandbox = _FakeSandbox()
        self.runtime = AgentRuntimeService(root / "runtime.db", self.agents, self.sandbox)
        self.benchmarks = AgentBenchmarkService(root / "bench.db", self.runtime)

    def tearDown(self):
        self.temp.cleanup()


    def test_runtime_migrates_existing_run_table_without_losing_history(self):
        legacy_db = Path(self.temp.name) / "legacy-runtime.db"
        with sqlite3.connect(legacy_db) as conn:
            conn.execute("""CREATE TABLE agent_runtime_runs (
                run_id TEXT PRIMARY KEY, agent_package_key TEXT NOT NULL, connector_package_key TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('completed','failed')), input_sha256 TEXT NOT NULL,
                output_sha256 TEXT, duration_ms REAL NOT NULL, error_code TEXT, created_at INTEGER NOT NULL
            )""")
            conn.execute("INSERT INTO agent_runtime_runs VALUES(?,?,?,?,?,?,?,?,?)", ("arun_legacy", "agent_helper@1.0.0", "demo-readonly@1.0.0", "completed", "a" * 64, "b" * 64, 1.0, None, 1))
        migrated = AgentRuntimeService(legacy_db, self.agents, self.sandbox)
        with sqlite3.connect(legacy_db) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(agent_runtime_runs)")}
            self.assertIn("sandbox_image_id", columns)
            self.assertIn("agent_publisher_key_id", columns)
        self.assertEqual("arun_legacy", migrated.list_runs()[0]["run_id"])

    def test_bind_requires_promoted_trusted_card_and_valid_catalog_package(self):
        self.agents.lifecycle = "quarantined_untrusted"
        with self.assertRaisesRegex(AgentRuntimeError, "promoted"):
            self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        self.agents.lifecycle = "catalog"
        self.sandbox.allowed_package = "other-package@1.0.0"
        with self.assertRaisesRegex(AgentRuntimeError, "trusted, signed"):
            self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")

    def test_bind_and_run_uses_only_sandbox_and_persists_hashes_not_payloads(self):
        binding = self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        self.assertEqual("enabled", binding["status"])
        result = self.runtime.run("agent_helper@1.0.0", {"device_id": "device-42"})
        self.assertTrue(result["sandboxed"])
        self.assertEqual({"status": "ok", "value": 42}, result["result"])
        self.assertEqual(1, len(self.sandbox.calls))
        with sqlite3.connect(self.temp.name + "/runtime.db") as conn:
            stored = json.dumps(conn.execute("SELECT * FROM agent_runtime_runs").fetchall())
        self.assertNotIn("device-42", stored)
        self.assertIn(result["input_sha256"], stored)
        self.assertIn(result["output_sha256"], stored)

    def test_run_fails_closed_if_sandbox_not_ready_or_agent_trust_revoked(self):
        self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        self.sandbox.ready = False
        with self.assertRaisesRegex(AgentRuntimeError, "fail-closed"):
            self.runtime.run("agent_helper@1.0.0", {})
        self.sandbox.ready = True
        self.agents.trusted = False
        with self.assertRaisesRegex(AgentRuntimeError, "trust"):
            self.runtime.run("agent_helper@1.0.0", {})

    def test_runtime_rejects_secret_fields_nonfinite_json_and_oversized_input(self):
        self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        with self.assertRaisesRegex(AgentRuntimeError, "credential-like"):
            self.runtime.run("agent_helper@1.0.0", {"apiTokenValue": "x"})
        with self.assertRaisesRegex(AgentRuntimeError, "finite JSON"):
            self.runtime.run("agent_helper@1.0.0", {"value": float("nan")})
        with self.assertRaisesRegex(AgentRuntimeError, "exceeds"):
            self.runtime.run("agent_helper@1.0.0", {"value": "x" * 20000})

    def test_revoke_blocks_future_runs(self):
        self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        self.assertTrue(self.runtime.revoke("agent_helper@1.0.0"))
        with self.assertRaisesRegex(AgentRuntimeError, "no enabled implementation"):
            self.runtime.run("agent_helper@1.0.0", {})

    def test_rate_limit_caps_invocations_at_twenty_per_minute(self):
        self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        with patch("nodo_edge.agent_runtime.time.time", return_value=1_800_000_000):
            for _ in range(20):
                self.runtime.run("agent_helper@1.0.0", {})
            with self.assertRaisesRegex(AgentRuntimeError, "rate limit"):
                self.runtime.run("agent_helper@1.0.0", {})


    def test_benchmark_store_migrates_legacy_schema_and_preserves_rows(self):
        legacy_db = Path(self.temp.name) / "legacy-benchmark.db"
        with sqlite3.connect(legacy_db) as conn:
            conn.execute("""CREATE TABLE agent_benchmark_runs (
                benchmark_id TEXT PRIMARY KEY, agent_package_key TEXT NOT NULL, suite_sha256 TEXT NOT NULL,
                total_cases INTEGER NOT NULL, passed_cases INTEGER NOT NULL, failed_cases INTEGER NOT NULL,
                score REAL NOT NULL, results_json TEXT NOT NULL, created_at INTEGER NOT NULL
            )""")
            conn.execute("INSERT INTO agent_benchmark_runs VALUES(?,?,?,?,?,?,?,?,?)", ("bench_" + "a" * 32, "agent_helper@1.0.0", "b" * 64, 1, 1, 0, 100.0, "[]", 1))
        migrated = AgentBenchmarkService(legacy_db, self.runtime)
        item = migrated.list_runs()[0]
        self.assertEqual("bench_" + "a" * 32, item["benchmark_id"])
        self.assertIsNone(item["connector_package_key"])
        self.assertIsNone(item["sandbox_image_id"])

    def test_benchmark_compares_exact_same_agent_and_suite_only(self):
        self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        cases = [
            {"case_id": "healthy", "input": {"mode": "health"}, "expected": {"status": "ok"}},
            {"case_id": "value", "input": {"mode": "value"}, "expected": {"value": 42}},
        ]
        first = self.benchmarks.run("agent_helper@1.0.0", cases)
        self.sandbox.allowed_package = "demo-variant@1.0.0"
        self.runtime.bind("agent_helper@1.0.0", "demo-variant@1.0.0", "admin")
        second = self.benchmarks.run("agent_helper@1.0.0", cases)
        self.assertEqual(100.0, first["score"])
        self.assertEqual(first["suite_sha256"], second["suite_sha256"])
        comparison = self.benchmarks.compare(first["benchmark_id"], second["benchmark_id"])
        self.assertEqual(0.0, comparison["score_delta"])
        self.assertEqual([], comparison["changed_cases"])
        self.assertTrue(comparison["implementation_changed"])
        self.assertEqual("demo-readonly@1.0.0", comparison["first_connector_package_key"])
        self.assertEqual("demo-variant@1.0.0", comparison["second_connector_package_key"])

    def test_benchmark_rejects_mismatched_suites_and_secret_fields(self):
        self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        good = [{"case_id": "one", "input": {}, "expected": {"status": "ok"}}]
        first = self.benchmarks.run("agent_helper@1.0.0", good)
        with self.assertRaisesRegex(AgentRuntimeError, "credential-like"):
            self.benchmarks.run("agent_helper@1.0.0", [{"case_id": "bad", "input": {"clientSecret": "x"}, "expected": {}}])
        other = self.benchmarks.run("agent_helper@1.0.0", [{"case_id": "two", "input": {}, "expected": {"status": "ok"}}])
        with self.assertRaisesRegex(AgentRuntimeError, "identical test suite"):
            self.benchmarks.compare(first["benchmark_id"], other["benchmark_id"])


    def test_runtime_contract_validates_input_and_output_before_returning(self):
        self.agents.metadata = {"runtime_contract": {
            "schema_version": 1,
            "input_schema": {"type": "object", "properties": {"device_id": {"type": "string", "minLength": 1, "maxLength": 32}}, "required": ["device_id"], "additionalProperties": False},
            "output_schema": {"type": "object", "properties": {"status": {"type": "string", "enum": ["ok", "degraded"]}, "value": {"type": "integer", "minimum": 0, "maximum": 1000}}, "required": ["status", "value"], "additionalProperties": False},
        }}
        self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        with self.assertRaisesRegex(AgentRuntimeError, "input_schema"):
            self.runtime.run("agent_helper@1.0.0", {"device_id": 123})
        self.assertEqual([], self.sandbox.calls)
        result = self.runtime.run("agent_helper@1.0.0", {"device_id": "sensor-1"})
        self.assertTrue(result["sandboxed"])
        self.sandbox.output = {"status": "ok", "value": "not-an-integer"}
        with self.assertRaisesRegex(AgentRuntimeError, "output_schema"):
            self.runtime.run("agent_helper@1.0.0", {"device_id": "sensor-1"})
        runs = self.runtime.list_runs()
        self.assertIn("failed", [item["status"] for item in runs])

    def test_runtime_contract_rejects_unsupported_or_insecure_schema(self):
        self.agents.metadata = {"runtime_contract": {"schema_version": 1, "input_schema": {"type": "object", "properties": {"x": {"type": "string", "pattern": "(a+)+$"}}}}}
        with self.assertRaisesRegex(AgentRuntimeError, "malformed|unsupported"):
            self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")


    def test_runtime_contract_rejects_boolean_version_and_unhashable_type(self):
        self.agents.metadata = {"runtime_contract": {"schema_version": True, "input_schema": {"type": "object"}}}
        with self.assertRaisesRegex(AgentRuntimeError, "version 1"):
            self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        self.agents.metadata = {"runtime_contract": {"schema_version": 1, "input_schema": {"type": ["object"]}}}
        with self.assertRaisesRegex(AgentRuntimeError, "unsupported"):
            self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")


    def test_runtime_contract_enum_must_match_declared_type(self):
        self.agents.metadata = {"runtime_contract": {"schema_version": 1, "input_schema": {"type": "string", "enum": ["ok", 42]}}}
        with self.assertRaisesRegex(AgentRuntimeError, "enum contains"):
            self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")

    def test_rate_limit_reservations_are_atomic_for_concurrent_runs(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(21)
        def reserve(index):
            barrier.wait()
            try:
                self.runtime._reserve_invocation(f"arun_{index:032x}", "agent_helper@1.0.0")
                return True
            except AgentRuntimeError:
                return False
        with ThreadPoolExecutor(max_workers=21) as pool:
            accepted = list(pool.map(reserve, range(21)))
        self.assertEqual(20, sum(accepted))
        self.assertEqual(1, accepted.count(False))
        with patch("nodo_edge.agent_runtime.time.time", return_value=int(1_800_000_000) + 61):
            self.runtime._reserve_invocation("arun_after_expiry", "agent_helper@1.0.0")

    def test_list_bindings_blocks_implementation_removed_from_catalog(self):
        self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        self.sandbox.allowed_package = "another-package@1.0.0"
        item = self.runtime.list_bindings()["bindings"][0]
        self.assertEqual("blocked", item["status"])
        self.assertEqual("blocked", item["implementation_status"])

    def test_benchmark_records_implementation_and_sandbox_provenance(self):
        self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        cases = [{"case_id": "one", "input": {}, "expected": {"status": "ok"}}]
        result = self.benchmarks.run("agent_helper@1.0.0", cases)
        self.assertEqual("demo-readonly@1.0.0", result["connector_package_key"])
        self.assertIn("connector_package_key", self.benchmarks.list_runs()[0])
        self.assertIsNone(result["sandbox_image_id"])

    def test_benchmark_persists_only_metadata_and_case_hashes(self):
        self.runtime.bind("agent_helper@1.0.0", "demo-readonly@1.0.0", "admin")
        self.benchmarks.run("agent_helper@1.0.0", [{"case_id": "one", "input": {"marker": "DO_NOT_PERSIST_INPUT"}, "expected": {"status": "ok"}}])
        with sqlite3.connect(self.temp.name + "/bench.db") as conn:
            raw = json.dumps(conn.execute("SELECT * FROM agent_benchmark_runs").fetchall())
        self.assertNotIn("DO_NOT_PERSIST_INPUT", raw)
        self.assertNotIn('"value":42', raw)


class CloudRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.db = root / "replica.db"
        self.backups = root / "backups"
        self.store = SyncReplicaStore(self.db)
        self.store.pin_scope("org_aaaaaaaaaaaaaaaa", None)
        page = {
            "schema": "nodo.control-plane.sync.v1",
            "events": [{
                "change_id": 1, "org_id": "org_aaaaaaaaaaaaaaaa", "site_id": None,
                "entity_type": "organization", "entity_id": "org_aaaaaaaaaaaaaaaa", "action": "created",
                "occurred_at": "2026-11-21T10:00:00Z", "payload": {"name": "Test Org"},
            }],
            "next_cursor": 1, "latest_cursor": 1, "oldest_cursor": 0, "has_more": False,
            "snapshot_required": False, "remote_commands_enabled": False,
        }
        self.store.apply_page(page, 0)
        self.manager = CloudRecoveryManager(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_create_verify_and_restore_backup(self):
        created = self.manager.create(self.backups)
        verified = self.manager.verify(Path(created["backup_file"]))
        self.assertEqual("verified", verified["status"])
        self.assertEqual(1, verified["cursor"])
        target = Path(self.temp.name) / "restored.db"
        restored = self.manager.restore(Path(created["backup_file"]), target, "org_aaaaaaaaaaaaaaaa")
        self.assertEqual("restored", restored["status"])
        self.assertEqual(1, SyncReplicaStore(target).cursor())

    def test_tampered_backup_bytes_are_rejected(self):
        created = self.manager.create(self.backups)
        backup = Path(created["backup_file"])
        with backup.open("r+b") as handle:
            handle.seek(-1, 2)
            byte = handle.read(1)
            handle.seek(-1, 2)
            handle.write(bytes([byte[0] ^ 0x01]))
        with self.assertRaisesRegex(CloudRecoveryError, "SHA-256"):
            self.manager.verify(backup)

    def test_manifest_tampering_is_rejected(self):
        created = self.manager.create(self.backups)
        manifest = Path(created["manifest_file"])
        payload = json.loads(manifest.read_text())
        payload["cursor"] = 999
        manifest.write_text(json.dumps(payload))
        with self.assertRaisesRegex(CloudRecoveryError, "SHA-256|metadata"):
            self.manager.verify(Path(created["backup_file"]))

    def test_restore_scope_mismatch_does_not_replace_target(self):
        created = self.manager.create(self.backups)
        target = Path(self.temp.name) / "target.db"
        target.write_bytes(b"keep me")
        with self.assertRaisesRegex(CloudRecoveryError, "scope does not match"):
            self.manager.restore(Path(created["backup_file"]), target, "org_bbbbbbbbbbbbbbbb")
        self.assertEqual(b"keep me", target.read_bytes())

    def test_retention_keeps_newest_requested_backups(self):
        first = self.manager.create(self.backups, keep=1)
        time_backup = self.manager.create(self.backups, keep=1)
        items = self.manager.list_backups(self.backups)
        self.assertEqual(1, len(items))
        self.assertEqual(time_backup["backup_file"], items[0]["backup_file"])
        self.assertFalse(Path(first["backup_file"]).exists())



    def test_restore_detects_backup_change_after_initial_verification(self):
        created = self.manager.create(self.backups)
        backup = Path(created["backup_file"])
        target = Path(self.temp.name) / "target-race.db"
        target.write_bytes(b"keep-original")
        original_verify = self.manager.verify
        def verify_then_modify(path):
            result = original_verify(path)
            with Path(path).open("r+b") as handle:
                handle.seek(-1, 2)
                byte = handle.read(1)
                handle.seek(-1, 2)
                handle.write(bytes([byte[0] ^ 0x01]))
            return result
        with patch.object(self.manager, "verify", side_effect=verify_then_modify):
            with self.assertRaisesRegex(CloudRecoveryError, "changed between verification and restore"):
                self.manager.restore(backup, target)
        self.assertEqual(b"keep-original", target.read_bytes())

    def test_manifest_rejects_boolean_cursor_and_unexpected_authentication(self):
        created = self.manager.create(self.backups)
        manifest = Path(created["manifest_file"])
        data = json.loads(manifest.read_text())
        data["cursor"] = True
        manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(CloudRecoveryError, "manifest"):
            self.manager.verify(Path(created["backup_file"]))


    def test_manifest_rejects_creation_time_mismatch(self):
        created = self.manager.create(self.backups)
        manifest_path = Path(created["manifest_file"])
        data = json.loads(manifest_path.read_text())
        data["created_at"] += 1
        manifest_path.write_text(json.dumps(data))
        with self.assertRaisesRegex(CloudRecoveryError, "creation time"):
            self.manager.verify(Path(created["backup_file"]))

    def test_backup_rejects_symlink_source(self):
        link = Path(self.temp.name) / "link.db"
        link.symlink_to(self.db)
        with self.assertRaisesRegex(CloudRecoveryError, "non-symlink"):
            CloudRecoveryManager(link).create(self.backups)

    def test_backup_restore_rejects_wrong_scope(self):
        created = self.manager.create(self.backups)
        with self.assertRaisesRegex(CloudRecoveryError, "scope does not match"):
            self.manager.restore(Path(created["backup_file"]), Path(self.temp.name) / "wrong.db", "org_bbbbbbbbbbbbbbbb")


class V180CliTests(unittest.TestCase):

    def test_agent_runtime_benchmark_example_is_valid_and_bounded(self):
        sample = Path(__file__).resolve().parents[1] / "examples" / "agent-runtime" / "benchmark-cases.example.json"
        data = json.loads(sample.read_text(encoding="utf-8"))
        self.assertEqual(2, len(data))
        self.assertEqual({"case_id", "input", "expected"}, set(data[0]))

    def test_agent_runtime_and_cloud_backup_commands_are_registered(self):
        from nodo_edge.cli import _parser
        parser = _parser()
        runtime_args = parser.parse_args(["agent-runtime", "status"])
        self.assertEqual("status", runtime_args.agent_runtime_command)
        backup_args = parser.parse_args(["cloud", "backup", "create", "--db", "replica.db", "--directory", "backups"])
        self.assertEqual("create", backup_args.cloud_backup_command)
        restore_args = parser.parse_args(["cloud", "backup", "restore", "backup.sqlite3", "--db", "replica.db"])
        self.assertEqual("restore", restore_args.cloud_backup_command)


if __name__ == "__main__":
    unittest.main()
