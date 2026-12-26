from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from nodo_edge.control_plane import ControlPlane, ControlPlaneError, build_heartbeat, generate_node_identity
from nodo_edge.fleet_intelligence import FleetIntelligenceError, FleetIntelligenceService


class FleetAndCloudSyncTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ControlPlane(Path(self.temp.name) / "control.db")
        self.fleet = FleetIntelligenceService(self.service)
        self.now = int(time.time())
        self.org = self.service.create_organization("Fleet Test")
        self.site = self.service.create_site(self.org["org_id"], "Plant A", "AR-C")
        self.identity = generate_node_identity()
        invitation = self.service.create_enrollment_invite(self.org["org_id"], self.site["site_id"], now=self.now)
        self.invite_token = invitation["token"]
        self.service.enroll_node(
            self.invite_token, self.identity["node_id"], "Edge A", self.identity["public_key_b64"],
            "0.16.0", ["telemetry.read", "mqtt.read"], now=self.now,
        )

    def tearDown(self):
        self.temp.cleanup()

    def heartbeat(self, seq=1, *, status="healthy", checks=None, config_version=0, issued_at=None):
        return build_heartbeat(
            self.identity["private_key_b64"], self.identity["node_id"], seq, "0.16.0",
            ["telemetry.read", "mqtt.read"], status=status,
            health={"status": status, "checks": checks or [{"id": "sqlite", "status": "ok"}]},
            config_version=config_version, issued_at=self.now if issued_at is None else issued_at,
        )

    def test_change_feed_records_org_site_invite_enrollment_without_secrets(self):
        result = self.service.get_sync_changes(cursor=0, limit=100)
        actions = [(item["entity_type"], item["action"]) for item in result["events"]]
        self.assertIn(("organization", "created"), actions)
        self.assertIn(("site", "created"), actions)
        self.assertIn(("enrollment", "invited"), actions)
        self.assertIn(("node", "enrolled"), actions)
        encoded = json.dumps(result, sort_keys=True)
        self.assertNotIn(self.invite_token, encoded)
        self.assertNotIn(self.identity["private_key_b64"], encoded)
        self.assertNotIn(self.identity["public_key_b64"], encoded)
        enrolled = next(item for item in result["events"] if item["action"] == "enrolled")
        self.assertIn("key_id", enrolled["payload"])
        self.assertNotIn("public_key_b64", enrolled["payload"])

    def test_change_feed_heartbeat_and_config_assignment_are_incremental(self):
        self.service.accept_heartbeat(self.heartbeat(1))
        config = self.service.create_config(self.org["org_id"], {"telemetry_interval_seconds": 20}, "admin")
        self.service.assign_config(config["config_id"], [self.identity["node_id"]])
        result = self.service.get_sync_changes(cursor=0, limit=100)
        actions = [(item["entity_type"], item["action"]) for item in result["events"]]
        self.assertIn(("node", "heartbeat"), actions)
        self.assertIn(("configuration", "created"), actions)
        self.assertIn(("configuration", "assigned"), actions)
        heartbeat = next(item for item in result["events"] if item["action"] == "heartbeat")
        self.assertNotIn("signature", heartbeat["payload"])
        self.assertNotIn("private_key_b64", json.dumps(result))

    def test_change_feed_paginates_without_skipping(self):
        other_site = self.service.create_site(self.org["org_id"], "Plant B", "AR-B")
        first = self.service.get_sync_changes(cursor=0, limit=2)
        self.assertEqual(2, len(first["events"]))
        self.assertTrue(first["has_more"])
        second = self.service.get_sync_changes(cursor=first["next_cursor"], limit=2)
        first_ids = {item["change_id"] for item in first["events"]}
        second_ids = {item["change_id"] for item in second["events"]}
        self.assertFalse(first_ids & second_ids)
        self.assertGreater(second["next_cursor"], first["next_cursor"])
        self.assertIsNotNone(other_site)

    def test_change_feed_filters_by_org_and_site(self):
        other_org = self.service.create_organization("Other Fleet")
        other_site = self.service.create_site(other_org["org_id"], "Remote", "AR-N")
        result = self.service.get_sync_changes(cursor=0, limit=100, org_id=self.org["org_id"], site_id=self.site["site_id"])
        self.assertTrue(result["events"])
        self.assertTrue(all(item["org_id"] == self.org["org_id"] for item in result["events"]))
        self.assertTrue(all(item["site_id"] == self.site["site_id"] for item in result["events"]))
        self.assertNotIn(other_site["site_id"], json.dumps(result))

    def test_filtered_feed_advances_to_global_high_watermark_when_complete(self):
        own_events = self.service.get_sync_changes(cursor=0, limit=100, org_id=self.org["org_id"], site_id=self.site["site_id"])
        last_own_event = own_events["events"][-1]["change_id"]
        other_org = self.service.create_organization("Unrelated Org")
        other_site = self.service.create_site(other_org["org_id"], "Unrelated Site", "AR-X")
        result = self.service.get_sync_changes(cursor=0, limit=100, org_id=self.org["org_id"], site_id=self.site["site_id"])
        self.assertFalse(result["has_more"])
        self.assertGreater(result["latest_cursor"], last_own_event)
        self.assertEqual(result["latest_cursor"], result["next_cursor"])
        self.assertNotIn(other_site["site_id"], json.dumps(result))

    def test_expired_cursor_requires_full_snapshot(self):
        with self.service._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM cloud_change_log")
            conn.execute(
                "INSERT INTO cloud_change_log(change_id,org_id,site_id,entity_type,entity_id,action,occurred_epoch,occurred_at,payload_json) VALUES(100,?,?,?,?,?,?,?,?)",
                (self.org["org_id"], self.site["site_id"], "node", self.identity["node_id"], "heartbeat", self.now, "2026-01-01T00:00:00Z", "{}"),
            )
            conn.commit()
        result = self.service.get_sync_changes(cursor=0, limit=10)
        self.assertTrue(result["snapshot_required"])
        self.assertEqual("/api/cloud/snapshot", result["snapshot_endpoint"])
        self.assertEqual([], result["events"])

    def test_cursor_ahead_of_log_is_rejected(self):
        with self.assertRaisesRegex(ControlPlaneError, "ahead"):
            self.service.get_sync_changes(cursor=999, limit=10)

    def test_sync_validates_boolean_and_bad_limits(self):
        with self.assertRaisesRegex(ControlPlaneError, "cursor"):
            self.service.get_sync_changes(cursor=True)
        with self.assertRaisesRegex(ControlPlaneError, "limit"):
            self.service.get_sync_changes(limit=True)
        with self.assertRaisesRegex(ControlPlaneError, "Organization ID"):
            self.service.get_sync_changes(org_id="../bad")

    def test_change_feed_has_more_flag_and_monotonic_cursor(self):
        first = self.service.get_sync_changes(cursor=0, limit=1)
        self.assertEqual(1, len(first["events"]))
        self.assertTrue(first["has_more"])
        second = self.service.get_sync_changes(cursor=first["next_cursor"], limit=1)
        self.assertEqual(1, len(second["events"]))
        self.assertGreater(second["next_cursor"], first["next_cursor"])

    def test_change_log_retention_is_bounded_and_old_cursor_requires_snapshot(self):
        with self.service._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current_max = conn.execute("SELECT COALESCE(MAX(change_id), 0) FROM cloud_change_log").fetchone()[0]
            first_inserted = current_max + 1
            conn.executemany(
                "INSERT INTO cloud_change_log(change_id,org_id,site_id,entity_type,entity_id,action,occurred_epoch,occurred_at,payload_json) VALUES(?,?,?,?,?,?,?,?,?)",
                [
                    (change_id, self.org["org_id"], self.site["site_id"], "node", self.identity["node_id"], "heartbeat", self.now, "2026-11-21T00:00:00Z", "{}")
                    for change_id in range(first_inserted, first_inserted + 20000)
                ],
            )
            conn.commit()
        # The next real mutation prunes the feed to its newest 20,000 events.
        self.service.revoke_node(self.identity["node_id"])
        status = self.service.sync_status()
        self.assertEqual(20000, status["retained_events"])
        expired = self.service.get_sync_changes(cursor=0, limit=100)
        self.assertTrue(expired["snapshot_required"])
        self.assertGreater(expired["oldest_cursor"], 0)

    def test_sync_status_exposes_retention_and_high_watermark(self):
        status = self.service.sync_status()
        self.assertEqual("incremental_read_only", status["mode"])
        self.assertGreater(status["latest_cursor"], 0)
        self.assertEqual(20000, status["retention_limit"])
        self.assertFalse(status["remote_commands_enabled"])

    def test_healthy_node_has_zero_risk(self):
        self.service.accept_heartbeat(self.heartbeat(1))
        assessment = self.fleet.assess_node(self.identity["node_id"], self.now)
        self.assertEqual(0, assessment["risk_score"])
        self.assertEqual("healthy", assessment["risk_band"])
        self.assertEqual([], assessment["findings"])
        self.assertFalse(assessment["model_invoked"])
        self.assertFalse(assessment["commands_executed"])

    def test_never_seen_node_is_critical_with_actionable_finding(self):
        assessment = self.fleet.assess_node(self.identity["node_id"], self.now)
        self.assertEqual("critical", assessment["risk_band"])
        self.assertEqual("heartbeat_never_seen", assessment["findings"][0]["code"])
        self.assertTrue(assessment["recommendations"])

    def test_health_and_config_drift_accumulate_deterministically(self):
        config = self.service.create_config(self.org["org_id"], {"telemetry_interval_seconds": 20}, "admin")
        self.service.assign_config(config["config_id"], [self.identity["node_id"]])
        self.service.accept_heartbeat(self.heartbeat(1, status="degraded", checks=[{"id": "mqtt", "status": "warning"}], config_version=0))
        assessment = self.fleet.assess_node(self.identity["node_id"], self.now)
        codes = {item["code"] for item in assessment["findings"]}
        self.assertTrue({"health_degraded", "health_check_warning", "configuration_drift"}.issubset(codes))
        self.assertEqual("attention", assessment["risk_band"])
        repeated = self.fleet.assess_node(self.identity["node_id"], self.now)
        self.assertEqual(assessment["risk_score"], repeated["risk_score"])
        self.assertEqual([f["finding_id"] for f in assessment["findings"]], [f["finding_id"] for f in repeated["findings"]])

    def test_stale_node_and_error_check_are_critical(self):
        self.service.accept_heartbeat(self.heartbeat(1, status="degraded", checks=[{"id": "modbus", "status": "error"}]))
        assessment = self.fleet.assess_node(self.identity["node_id"], self.now + 600)
        codes = {item["code"] for item in assessment["findings"]}
        self.assertIn("heartbeat_stale", codes)
        self.assertIn("health_check_error", codes)
        self.assertEqual("critical", assessment["risk_band"])

    def test_revoked_node_is_info_only(self):
        self.assertTrue(self.service.revoke_node(self.identity["node_id"]))
        assessment = self.fleet.assess_node(self.identity["node_id"], self.now)
        self.assertEqual("revoked", assessment["node"]["presence"])
        self.assertEqual(0, assessment["risk_score"])
        self.assertEqual("info", assessment["findings"][0]["severity"])

    def test_fleet_report_filters_and_summarizes(self):
        self.service.accept_heartbeat(self.heartbeat(1))
        report = self.fleet.report(org_id=self.org["org_id"], site_id=self.site["site_id"], now=self.now)
        self.assertEqual(1, report["summary"]["nodes"])
        self.assertEqual(1, report["summary"]["online_nodes"])
        self.assertEqual(1, report["summary"]["healthy_nodes"])
        self.assertEqual("deterministic_rules_v1", report["method"])
        self.assertFalse(report["remote_commands_enabled"])

    def test_assessment_missing_node_returns_none(self):
        self.assertIsNone(self.fleet.assess_node("node_0000000000000000"))

    def test_report_rejects_invalid_filters_and_time(self):
        with self.assertRaisesRegex(FleetIntelligenceError, "Organization ID"):
            self.fleet.report(org_id="not-an-org")
        with self.assertRaisesRegex(FleetIntelligenceError, "valid positive"):
            self.fleet.report(now=True)
        with self.assertRaisesRegex(FleetIntelligenceError, "valid positive"):
            self.fleet.report(now=10**30)


if __name__ == "__main__":
    unittest.main()
