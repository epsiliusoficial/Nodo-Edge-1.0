from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from nodo_edge.agent_marketplace import AgentMarketplace, AgentMarketplaceError, sign_agent_card
from nodo_edge.cloud_sync_client import CloudSyncError, CloudSyncPullClient, SyncReplicaStore
from nodo_edge.control_plane import ControlPlane, generate_node_identity
from nodo_edge.signing import generate_keypair, trust_public_key


class _Response(io.BytesIO):
    def __init__(self, payload):
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        super().__init__(raw)
        self.status = 200
        self.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}


class _Opener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def open(self, request, timeout=0):
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("Unexpected additional HTTP request")
        return _Response(self.responses.pop(0))


def _snapshot_body(snapshot):
    return {key: value for key, value in snapshot.items() if key != "sha256"}


class SnapshotExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ControlPlane(Path(self.temp.name) / "control.db")
        self.org = self.service.create_organization("Snapshot Org")
        self.site = self.service.create_site(self.org["org_id"], "Snapshot Site", "AR-C")
        self.identity = generate_node_identity()
        invite = self.service.create_enrollment_invite(self.org["org_id"], self.site["site_id"])
        self.node = self.service.enroll_node(invite["token"], self.identity["node_id"], "Snapshot Node", self.identity["public_key_b64"], "0.17.0", ["telemetry.read"])
        config = self.service.create_config(self.org["org_id"], {"telemetry_interval_seconds": 30, "enabled_capabilities": ["telemetry.read"]}, "admin")
        self.service.assign_config(config["config_id"], [self.identity["node_id"]])
        self.config = config

    def tearDown(self):
        self.temp.cleanup()

    def test_snapshot_contains_consistent_sanitized_inventory_and_hash(self):
        snapshot = self.service.export_snapshot()
        self.assertEqual("nodo.control-plane.snapshot.v1", snapshot["schema"])
        self.assertFalse(snapshot["remote_commands_enabled"])
        self.assertEqual(1, len(snapshot["organizations"]))
        self.assertEqual(1, len(snapshot["sites"]))
        self.assertEqual(1, len(snapshot["nodes"]))
        self.assertEqual(1, len(snapshot["configurations"]))
        self.assertEqual(1, len(snapshot["assignments"]))
        self.assertEqual(self.identity["node_id"], snapshot["nodes"][0]["node_id"])
        self.assertEqual(self.config["config_id"], snapshot["assignments"][0]["config_id"])
        calculated = hashlib.sha256(json.dumps(_snapshot_body(snapshot), ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        self.assertEqual(calculated, snapshot["sha256"])
        serialized = json.dumps(snapshot, sort_keys=True)
        self.assertNotIn(self.identity["private_key_b64"], serialized)
        self.assertNotIn(self.identity["public_key_b64"], serialized)
        self.assertNotIn("token", serialized)

    def test_site_snapshot_is_scoped_to_parent_organization(self):
        other_org = self.service.create_organization("Other Org")
        other_site = self.service.create_site(other_org["org_id"], "Other Site", "AR-B")
        snapshot = self.service.export_snapshot(site_id=self.site["site_id"])
        self.assertEqual(self.org["org_id"], snapshot["filters"]["org_id"])
        self.assertEqual(self.site["site_id"], snapshot["filters"]["site_id"])
        self.assertEqual([self.org["org_id"]], [item["org_id"] for item in snapshot["organizations"]])
        self.assertEqual([self.site["site_id"]], [item["site_id"] for item in snapshot["sites"]])
        self.assertNotIn(other_site["site_id"], json.dumps(snapshot))

    def test_snapshot_rejects_site_from_another_organization(self):
        other_org = self.service.create_organization("Other Org")
        other_site = self.service.create_site(other_org["org_id"], "Other Site", "AR-B")
        with self.assertRaisesRegex(ValueError, "does not belong"):
            self.service.export_snapshot(org_id=self.org["org_id"], site_id=other_site["site_id"])


class SnapshotReplicaTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "replica.db"
        self.store = SyncReplicaStore(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def build_snapshot(self):
        service = ControlPlane(Path(self.temp.name) / "source.db")
        org = service.create_organization("Replica Org")
        site = service.create_site(org["org_id"], "Replica Site", "AR-C")
        identity = generate_node_identity()
        invite = service.create_enrollment_invite(org["org_id"], site["site_id"])
        service.enroll_node(invite["token"], identity["node_id"], "Replica Node", identity["public_key_b64"], "0.17.0", ["telemetry.read"])
        return service.export_snapshot(), org, site

    def test_snapshot_install_is_atomic_and_sets_cursor(self):
        snapshot, org, site = self.build_snapshot()
        snapshot = ControlPlane(Path(self.temp.name) / "source.db").export_snapshot(org_id=org["org_id"])
        self.store.pin_scope(org["org_id"], None)
        result = self.store.apply_snapshot(snapshot, org["org_id"], None)
        self.assertEqual(snapshot["snapshot_cursor"], self.store.cursor())
        self.assertEqual(snapshot["sha256"], self.store.snapshot_status()["sha256"])
        self.assertEqual(1, result["organizations"])
        self.assertEqual(org["org_id"], self.store.status()["scope"]["org_id"])
        self.assertFalse(self.store.status()["remote_commands_enabled"])

    def test_snapshot_hash_tampering_is_rejected_without_cursor_change(self):
        snapshot, org, _site = self.build_snapshot()
        snapshot = ControlPlane(Path(self.temp.name) / "source.db").export_snapshot(org_id=org["org_id"])
        self.store.pin_scope(org["org_id"], None)
        snapshot["organizations"][0]["name"] = "Tampered"
        with self.assertRaisesRegex(CloudSyncError, "SHA-256"):
            self.store.apply_snapshot(snapshot, org["org_id"], None)
        self.assertEqual(0, self.store.cursor())
        self.assertIsNone(self.store.snapshot_status())

    def test_snapshot_rejects_credential_fields_and_dangling_assignments(self):
        snapshot, org, _site = self.build_snapshot()
        snapshot = ControlPlane(Path(self.temp.name) / "source.db").export_snapshot(org_id=org["org_id"])
        self.store.pin_scope(org["org_id"], None)
        bad = json.loads(json.dumps(snapshot))
        bad["nodes"][0]["health"]["apiTokenValue"] = "secret"
        body = _snapshot_body(bad)
        bad["sha256"] = hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        with self.assertRaisesRegex(CloudSyncError, "credential-like"):
            self.store.apply_snapshot(bad, org["org_id"], None)

        bad = json.loads(json.dumps(snapshot))
        bad["assignments"] = [{"node_id": "node_aaaaaaaaaaaaaaaa", "config_id": "cfg_bbbbbbbbbbbbbbbb", "assigned_at": "2026-11-21T00:00:00Z"}]
        body = _snapshot_body(bad)
        bad["sha256"] = hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        with self.assertRaisesRegex(CloudSyncError, "assignment references"):
            self.store.apply_snapshot(bad, org["org_id"], None)

    def test_replica_scope_is_pinned_and_cannot_be_mixed(self):
        org1 = "org_aaaaaaaaaaaaaaaa"
        org2 = "org_bbbbbbbbbbbbbbbb"
        self.store.pin_scope(org1, None)
        with self.assertRaisesRegex(CloudSyncError, "pinned to a different"):
            self.store.pin_scope(org2, None)

    def test_site_only_snapshot_pins_the_resolved_organization(self):
        snapshot, org, site = self.build_snapshot()
        snapshot = ControlPlane(Path(self.temp.name) / "source.db").export_snapshot(site_id=site["site_id"])
        self.store.pin_scope(None, site["site_id"])
        result = self.store.apply_snapshot(snapshot, None, site["site_id"])
        self.assertEqual(snapshot["snapshot_cursor"], result["snapshot_cursor"])
        self.assertEqual(org["org_id"], self.store.status()["scope"]["org_id"])
        self.store.pin_scope(None, site["site_id"])

    def test_pull_automatically_recovers_expired_cursor_with_verified_snapshot(self):
        snapshot, org, _site = self.build_snapshot()
        snapshot = ControlPlane(Path(self.temp.name) / "source.db").export_snapshot(org_id=org["org_id"])
        expired = {
            "schema": "nodo.control-plane.sync.v1", "events": [], "next_cursor": 0,
            "latest_cursor": snapshot["snapshot_cursor"], "oldest_cursor": 1, "has_more": False,
            "snapshot_required": True, "snapshot_endpoint": "/api/cloud/snapshot",
        }
        catchup = {
            "schema": "nodo.control-plane.sync.v1", "events": [], "next_cursor": snapshot["snapshot_cursor"],
            "latest_cursor": snapshot["snapshot_cursor"], "oldest_cursor": 0, "has_more": False,
            "snapshot_required": False, "remote_commands_enabled": False,
        }
        opener = _Opener([expired, snapshot, catchup])
        client = CloudSyncPullClient(self.db, opener=opener)
        result = client.pull("https://nodo.example", "x" * 40, org_id=org["org_id"], max_pages=3)
        self.assertTrue(result["snapshot_installed"])
        self.assertEqual(snapshot["sha256"], result["snapshot"]["snapshot_sha256"])
        self.assertEqual(snapshot["snapshot_cursor"], result["cursor"])
        self.assertEqual(3, len(opener.requests))
        self.assertTrue(urllib.parse.urlsplit(opener.requests[1].full_url).path.endswith("/api/cloud/snapshot"))


class AgentMarketplaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.private_key = root / "publisher.pem"
        self.public_key = root / "publisher.pub.pem"
        self.trusted = root / "trusted"
        self.db = root / "agents.db"
        generate_keypair(self.private_key, self.public_key, b"test-passphrase-123")
        self.market = AgentMarketplace(self.db, self.trusted)
        self.card = {
            "schema": "nodo.agent-card.v1", "id": "agent_telemetry_helper", "name": "Telemetry Helper",
            "version": "1.0.0", "description": "A declarative agent card for read-only telemetry tasks.",
            "requested_scopes": ["tools:discover", "devices:read", "telemetry:read"],
            "capabilities": ["telemetry.read", "knowledge.read"], "interfaces": ["MCP", "REST"],
            "metadata": {"category": "operations", "tags": ["read-only", "diagnostics"]},
        }

    def tearDown(self):
        self.temp.cleanup()

    def signed_card(self):
        return sign_agent_card(self.card, self.private_key, b"test-passphrase-123")

    def test_untrusted_signed_agent_card_is_quarantined_until_publisher_trusted(self):
        signed = self.signed_card()
        result = self.market.import_card(json.dumps(signed).encode())
        self.assertEqual("quarantined_untrusted", result["lifecycle"])
        self.assertFalse(result["execution_enabled"])
        with self.assertRaisesRegex(AgentMarketplaceError, "trusted locally"):
            self.market.promote(result["package_key"])
        trust_public_key(self.public_key, self.trusted)
        promoted = self.market.promote(result["package_key"])
        self.assertEqual("catalog", promoted["lifecycle"])
        self.assertFalse(promoted["execution_enabled"])
        self.assertFalse(promoted["endpoint_connection_enabled"])

    def test_signature_tampering_is_rejected(self):
        signed = self.signed_card()
        signed["description"] = "Tampered description"
        with self.assertRaisesRegex(AgentMarketplaceError, "signature verification"):
            self.market.import_card(json.dumps(signed).encode())

    def test_non_delegable_scope_and_unknown_endpoint_fields_are_rejected(self):
        bad = dict(self.card)
        bad["requested_scopes"] = ["cloud:manage"]
        with self.assertRaisesRegex(AgentMarketplaceError, "non-delegable"):
            sign_agent_card(bad, self.private_key, b"test-passphrase-123")
        bad = dict(self.card)
        bad["endpoint"] = "https://example.invalid/agent"
        with self.assertRaisesRegex(AgentMarketplaceError, "exactly"):
            sign_agent_card(bad, self.private_key, b"test-passphrase-123")

    def test_revoked_card_cannot_be_promoted(self):
        trust_public_key(self.public_key, self.trusted)
        result = self.market.import_card(json.dumps(self.signed_card()).encode())
        self.assertTrue(self.market.revoke(result["package_key"]))
        with self.assertRaisesRegex(AgentMarketplaceError, "revoked"):
            self.market.promote(result["package_key"])

    def test_metadata_rejects_nested_secrets_and_listing_is_split_by_lifecycle(self):
        bad = dict(self.card)
        bad["metadata"] = {"integration": {"clientSecret": "never-store"}}
        with self.assertRaisesRegex(AgentMarketplaceError, "credential-like"):
            sign_agent_card(bad, self.private_key, b"test-passphrase-123")
        self.assertEqual([], self.market.list_cards()["catalog"])
        self.assertEqual("signed_declarative_agent_cards_only", self.market.list_cards()["mode"])


if __name__ == "__main__":
    unittest.main()
