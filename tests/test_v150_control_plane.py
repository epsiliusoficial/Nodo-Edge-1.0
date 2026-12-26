from __future__ import annotations

import base64
import tempfile
import time
import unittest
from pathlib import Path

from nodo_edge.control_plane import (
    ControlPlane,
    ControlPlaneError,
    build_heartbeat,
    generate_encrypted_node_identity,
    generate_node_identity,
    load_encrypted_node_identity,
    _canonical,
    _DOMAIN,
)


class ControlPlaneTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ControlPlane(Path(self.temp.name) / "control-plane.db")
        self.org = self.service.create_organization("Northwind Demo")
        self.site = self.service.create_site(self.org["org_id"], "Plant A", "Córdoba")
        self.identity = generate_node_identity()
        invite = self.service.create_enrollment_invite(self.org["org_id"], self.site["site_id"], 900)
        self.enrolled = self.service.enroll_node(
            invite["token"], self.identity["node_id"], "Edge Gateway A",
            self.identity["public_key_b64"], "0.14.0", ["telemetry.read", "mqtt.read"],
        )
        self.private_key = self.identity["private_key_b64"]

    def tearDown(self):
        self.temp.cleanup()

    def heartbeat(self, seq=1, **overrides):
        payload = {
            "private_key_b64": self.private_key,
            "node_id": self.identity["node_id"],
            "seq": seq,
            "software_version": "0.14.0",
            "capabilities": ["telemetry.read", "mqtt.read"],
            "status": "healthy",
            "health": {"status": "healthy", "checks": [{"id": "sqlite", "status": "ok"}]},
        }
        payload.update(overrides)
        key = payload.pop("private_key_b64")
        return build_heartbeat(key, **payload)

    def test_encrypted_node_identity_roundtrip_and_wrong_passphrase(self):
        identity = generate_encrypted_node_identity("correct-horse-battery-staple")
        self.assertIn("encrypted_private_key_pem_b64", identity)
        self.assertNotIn("private_key_b64", identity)
        private_b64 = load_encrypted_node_identity(identity, "correct-horse-battery-staple")
        self.assertEqual(32, len(base64.b64decode(private_b64, validate=True)))
        with self.assertRaisesRegex(ValueError, "Unable to decrypt or verify"):
            load_encrypted_node_identity(identity, "wrong-horse-battery-staple")
        altered = dict(identity, public_key_b64=generate_node_identity()["public_key_b64"])
        with self.assertRaisesRegex(ValueError, "Unable to decrypt or verify"):
            load_encrypted_node_identity(altered, "correct-horse-battery-staple")

    def test_build_heartbeat_rejects_invalid_sequence_version_capabilities_and_health(self):
        with self.assertRaisesRegex(ValueError, "seq must be a positive"):
            self.heartbeat(0)
        with self.assertRaisesRegex(ValueError, "seq must be a positive"):
            self.heartbeat(True)
        with self.assertRaisesRegex(ValueError, "config_version must be"):
            self.heartbeat(1, config_version=True)
        with self.assertRaisesRegex(ValueError, "safe identifier"):
            self.heartbeat(1, capabilities=["../unsafe"])
        with self.assertRaisesRegex(ValueError, "health.status must match"):
            self.heartbeat(1, health={"status": "degraded", "checks": []})

    def test_invitation_is_single_use_and_token_hash_only(self):
        invite = self.service.create_enrollment_invite(self.org["org_id"], self.site["site_id"])
        self.assertTrue(invite["token"].startswith("nodo_enroll_"))
        with self.service._connect() as conn:
            rows = conn.execute("SELECT token_hash FROM cloud_enrollment_invites WHERE invite_id=?", (invite["invite_id"],)).fetchone()
        self.assertNotEqual(invite["token"], rows["token_hash"])
        identity = generate_node_identity()
        self.service.enroll_node(invite["token"], identity["node_id"], "Edge B", identity["public_key_b64"], "1.2.3", [])
        with self.assertRaisesRegex(ControlPlaneError, "consumed"):
            self.service.enroll_node(invite["token"], "node_0123456789abcdef", "Edge C", identity["public_key_b64"], "1.2.3", [])

    def test_enrollment_rejects_wrong_org_site_pair(self):
        other_org = self.service.create_organization("Other Org")
        with self.assertRaisesRegex(ControlPlaneError, "does not belong"):
            self.service.create_enrollment_invite(other_org["org_id"], self.site["site_id"])

    def test_enrollment_rejects_bad_key_and_capabilities(self):
        invite = self.service.create_enrollment_invite(self.org["org_id"], self.site["site_id"])
        identity = generate_node_identity()
        with self.assertRaisesRegex(ControlPlaneError, "32-byte"):
            self.service.enroll_node(invite["token"], identity["node_id"], "Bad key", "not-a-key", "1.2.3", [])
        with self.assertRaisesRegex(ControlPlaneError, "safe identifier"):
            self.service.enroll_node(invite["token"], identity["node_id"], "Bad capability", identity["public_key_b64"], "1.2.3", ["../escape"])

    def test_signed_heartbeat_updates_presence_and_health(self):
        envelope = self.heartbeat(1)
        result = self.service.accept_heartbeat(envelope)
        self.assertEqual("active", result["status"])
        self.assertEqual("healthy", result["health_status"])
        self.assertEqual("online", result["presence"])
        self.assertEqual(1, result["last_seq"])
        self.assertEqual("sqlite", result["health"]["checks"][0]["id"])

    def test_replay_sequence_is_rejected(self):
        envelope = self.heartbeat(2)
        self.service.accept_heartbeat(envelope)
        with self.assertRaisesRegex(ControlPlaneError, "stale"):
            self.service.accept_heartbeat(envelope)
        with self.assertRaisesRegex(ControlPlaneError, "stale"):
            self.service.accept_heartbeat(self.heartbeat(1))

    def test_invalid_signature_is_rejected(self):
        envelope = self.heartbeat(1)
        envelope["software_version"] = "1.2.3"
        with self.assertRaisesRegex(ControlPlaneError, "signature"):
            self.service.accept_heartbeat(envelope)

    def test_old_heartbeat_is_rejected(self):
        envelope = self.heartbeat(1, issued_at=1)
        with self.assertRaisesRegex(ControlPlaneError, "timestamp"):
            self.service.accept_heartbeat(envelope)

    def test_malformed_health_is_rejected_without_type_error(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(self.private_key))
        payload = {
            "schema": "nodo.control-plane.heartbeat.v1",
            "node_id": self.identity["node_id"],
            "seq": 1,
            "issued_at": int(time.time()),
            "status": "healthy",
            "software_version": "0.15.1",
            "capabilities": ["telemetry.read"],
            "config_version": 0,
            "health": {"status": "healthy", "checks": [{"id": "sqlite", "status": []}]},
        }
        signature = private.sign(_canonical({"domain": _DOMAIN, **payload}))
        envelope = {**payload, "signature": base64.b64encode(signature).decode("ascii")}
        with self.assertRaisesRegex(ControlPlaneError, "Health check status"):
            self.service.accept_heartbeat(envelope)

    def test_revoked_node_cannot_send_heartbeat(self):
        self.assertTrue(self.service.revoke_node(self.identity["node_id"]))
        with self.assertRaisesRegex(ControlPlaneError, "unknown or revoked"):
            self.service.accept_heartbeat(self.heartbeat(1))

    def test_config_versioning_assignment_and_drift(self):
        first = self.service.create_config(self.org["org_id"], {"telemetry_interval_seconds": 10, "labels": {"site": "plant-a"}}, "local-admin")
        second = self.service.create_config(self.org["org_id"], {"telemetry_interval_seconds": 20, "enabled_capabilities": ["telemetry.read"]}, "local-admin")
        self.assertEqual(1, first["version"])
        self.assertEqual(2, second["version"])
        assigned = self.service.assign_config(second["config_id"], [self.identity["node_id"]])
        self.assertEqual("assignment_only_no_remote_command", assigned["delivery"])
        node = self.service.get_node(self.identity["node_id"])
        self.assertTrue(node["config_drift"])
        self.service.accept_heartbeat(self.heartbeat(1, config_version=2))
        self.assertFalse(self.service.get_node(self.identity["node_id"])["config_drift"])
        self.assertEqual(second["config_id"], self.service.get_assigned_config(self.identity["node_id"])["config_id"])

    def test_config_rejects_secrets_and_commands(self):
        with self.assertRaisesRegex(ControlPlaneError, "credential-like"):
            self.service.create_config(self.org["org_id"], {"labels": {"clientSecret": "do-not-store"}}, "admin")
        with self.assertRaisesRegex(ControlPlaneError, "only telemetry_interval"):
            self.service.create_config(self.org["org_id"], {"command": "run arbitrary script"}, "admin")

    def test_config_cannot_be_assigned_across_organizations(self):
        other_org = self.service.create_organization("Other Org")
        other_site = self.service.create_site(other_org["org_id"], "Remote")
        other_identity = generate_node_identity()
        invite = self.service.create_enrollment_invite(other_org["org_id"], other_site["site_id"])
        self.service.enroll_node(invite["token"], other_identity["node_id"], "Other node", other_identity["public_key_b64"], "1.0.0", [])
        config = self.service.create_config(self.org["org_id"], {"telemetry_interval_seconds": 5}, "admin")
        with self.assertRaisesRegex(ControlPlaneError, "belong"):
            self.service.assign_config(config["config_id"], [other_identity["node_id"]])

    def test_invalid_numeric_and_boolean_limits_are_rejected(self):
        with self.assertRaisesRegex(ControlPlaneError, "TTL"):
            self.service.create_enrollment_invite(self.org["org_id"], self.site["site_id"], True)
        with self.assertRaisesRegex(ControlPlaneError, "between 1 and 3600"):
            self.service.create_config(self.org["org_id"], {"telemetry_interval_seconds": True}, "admin")
        with self.assertRaisesRegex(ControlPlaneError, "integer between"):
            self.service.create_config(self.org["org_id"], {"observability_retention_days": True}, "admin")

    def test_overview_counts_and_stale_presence(self):
        overview = self.service.overview(now=10**10)
        self.assertEqual(1, overview["organizations"])
        self.assertEqual(1, overview["sites"])
        self.assertEqual(1, overview["nodes"])
        self.assertEqual(1, overview["stale_nodes"])
        self.assertFalse(overview["remote_commands_enabled"])


if __name__ == "__main__":
    unittest.main()
