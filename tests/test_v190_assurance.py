from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from nodo_edge.assurance import AssuranceError, AssuranceService


class _Diagnostics:
    def __init__(self):
        self.checks = [{"id": "sqlite", "status": "healthy"}, {"id": "storage", "status": "healthy"}]

    def snapshot(self):
        return {"checks": list(self.checks), "overall_status": "healthy"}


class _Store:
    def __init__(self):
        self.valid = True

    def verify_trust_chain(self):
        return {"valid": self.valid, "checked_records": 12, "expired_source_records": 0, "reason": None if self.valid else "hash_chain_mismatch"}


class _ConnectorMarketplace:
    def list_packages(self):
        return {"catalog": [], "quarantine": [], "execution_enabled": False}


class _AgentMarketplace:
    def list_cards(self):
        return {"catalog": [], "quarantine": []}


class _AgentRuntime:
    def __init__(self):
        self.bindings = []

    def list_bindings(self, limit=200):
        return {"bindings": list(self.bindings), "sandbox": {"status": "unavailable", "execution_enabled": False}}


class _Mesh:
    def __init__(self):
        self.state = {
            "identity": "not_configured", "outbox_failed_or_expired": 0,
            "outbox_pending": 0, "outbox_delivered": 0, "snapshot_conflicts_visible": 0,
        }

    def status(self):
        return dict(self.state)


class _Fleet:
    def __init__(self):
        self.summary = {"nodes": 0, "critical_nodes": 0, "stale_nodes": 0, "config_drift_nodes": 0}

    def report(self, limit=500):
        return {"summary": dict(self.summary)}


class _Policies:
    def list_rules(self, limit=200):
        return [{"enabled": True}]


class _Observability:
    def __init__(self):
        self.state = {"span_count": 0, "error_count": 0}

    def summary(self, minutes=60):
        return dict(self.state)


class AssuranceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.diagnostics = _Diagnostics()
        self.store = _Store()
        self.sandbox = type("Sandbox", (), {"status": lambda _: {"status": "unavailable", "execution_enabled": False}})()
        self.connectors = _ConnectorMarketplace()
        self.agents = _AgentMarketplace()
        self.runtime = _AgentRuntime()
        self.mesh = _Mesh()
        self.fleet = _Fleet()
        self.policies = _Policies()
        self.observability = _Observability()
        self.service = AssuranceService(
            root / "assurance.db", diagnostics=self.diagnostics, store=self.store,
            sandbox=self.sandbox, connector_marketplace=self.connectors,
            agent_marketplace=self.agents, agent_runtime=self.runtime, mesh=self.mesh,
            fleet_intelligence=self.fleet, policy_engine=self.policies,
            observability=self.observability, max_reports=50,
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_clean_node_reports_healthy_and_does_not_penalize_optional_features(self):
        report = self.service.run()
        self.assertEqual("healthy", report["overall_status"])
        self.assertEqual(100, report["risk_score"])
        self.assertFalse(report["commands_executed"])
        self.assertFalse(report["automatic_remediation_enabled"])
        sandbox_check = next(item for item in report["checks"] if item["id"] == "sandbox.attestation")
        self.assertEqual("info", sandbox_check["status"])
        self.assertTrue(report["history_chain"]["valid"])

    def test_invalid_telemetry_chain_produces_critical_finding(self):
        self.store.valid = False
        report = self.service.run()
        self.assertEqual("critical", report["overall_status"])
        self.assertLess(report["risk_score"], 60)
        self.assertIn("telemetry_provenance_invalid", [item["code"] for item in report["findings"]])

    def test_blocked_agent_binding_is_reported_without_double_counting(self):
        self.runtime.bindings = [{"status": "blocked"}, {"status": "blocked"}]
        report = self.service.run()
        self.assertEqual("attention", report["overall_status"])
        self.assertEqual(2, next(item for item in report["checks"] if item["id"] == "sandbox.attestation")["evidence"]["blocked_bindings"])
        self.assertEqual(1, len([item for item in report["findings"] if item["code"] == "agent_runtime_binding_blocked"]))

    def test_mesh_and_fleet_findings_are_correlated_deterministically(self):
        self.mesh.state.update({"outbox_failed_or_expired": 3, "snapshot_conflicts_visible": 1})
        self.fleet.summary.update({"nodes": 4, "critical_nodes": 1, "stale_nodes": 2, "config_drift_nodes": 1})
        report = self.service.run()
        codes = {item["code"] for item in report["findings"]}
        self.assertTrue({"mesh_delivery_failures", "mesh_snapshot_conflicts", "fleet_critical_nodes", "fleet_stale_nodes", "fleet_configuration_drift"}.issubset(codes))
        self.assertEqual("critical", report["overall_status"])

    def test_history_detects_payload_tampering(self):
        report = self.service.run()
        self.assertTrue(self.service.verify_history()["valid"])
        with sqlite3.connect(self.service.database) as conn:
            conn.execute("UPDATE assurance_reports SET payload_json=? WHERE report_id=?", (json.dumps({"report_id": report["report_id"]}), report["report_id"]))
        verification = self.service.verify_history()
        self.assertFalse(verification["valid"])
        self.assertEqual("report_hash_mismatch", verification["reason"])

    def test_history_is_bounded_and_retention_keeps_chain_anchor(self):
        for _ in range(53):
            self.service.run()
        self.assertEqual(50, len(self.service.history(100)))
        verification = self.service.verify_history()
        self.assertTrue(verification["valid"])
        self.assertEqual(50, verification["checked_reports"])

    def test_history_validates_limit(self):
        with self.assertRaises(AssuranceError):
            self.service.history(0)
        with self.assertRaises(AssuranceError):
            self.service.history(True)

    def test_provider_failure_is_contained_and_reported_without_exception_details(self):
        class Broken:
            def snapshot(self):
                raise RuntimeError("could contain a secret")
        self.service.diagnostics = Broken()
        report = self.service.run()
        broken_check = next(item for item in report["checks"] if item["id"] == "core.diagnostics")
        self.assertEqual("RuntimeError", broken_check["evidence"]["error_type"])
        self.assertNotIn("could contain a secret", json.dumps(report))
        self.assertGreaterEqual(report["summary"]["sources_unavailable"], 1)


if __name__ == "__main__":
    unittest.main()


class AssuranceCliTests(unittest.TestCase):
    def test_cli_parser_exposes_assurance_command(self):
        from nodo_edge.cli import _parser
        args = _parser().parse_args(["assurance", "--history", "--limit", "7"])
        self.assertEqual("assurance", args.command)
        self.assertTrue(args.history)
        self.assertEqual(7, args.limit)
        with self.assertRaises(SystemExit):
            _parser().parse_args(["assurance", "--history", "--limit", "101"])
