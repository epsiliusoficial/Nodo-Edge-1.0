from __future__ import annotations

import base64
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nodo_edge.federation import AgentFederation, FederationError, _SCHEMA
from nodo_edge.observability import ObservabilityService
from nodo_edge.policy_engine import PolicyEngine
from nodo_edge.shared_context import SharedContextStore


class PolicyEngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.engine = PolicyEngine(Path(self.temp.name) / "governance.db", {"list_devices", "read_temperature"})

    def tearDown(self):
        self.temp.cleanup()

    def test_deny_rule_matches_exact_tool_and_agent(self):
        rule = self.engine.create_deny("read_temperature", "agent:analytics", "Maintenance window.")
        self.assertFalse(self.engine.authorize("read_temperature", "agent:analytics")[0])
        self.assertTrue(self.engine.authorize("list_devices", "agent:analytics")[0])
        self.assertTrue(self.engine.authorize("read_temperature", "agent:other")[0])
        self.assertEqual(rule["rule_id"], self.engine.authorize("read_temperature", "agent:analytics")[2])

    def test_wildcard_deny_and_disable(self):
        rule = self.engine.create_deny("*", "*", "Emergency lock.")
        self.assertFalse(self.engine.authorize("list_devices", "local-admin")[0])
        self.engine.set_enabled(rule["rule_id"], False)
        self.assertTrue(self.engine.authorize("list_devices", "local-admin")[0])

    def test_bulk_deny_lookup_matches_principal_and_tool_wildcards(self):
        exact = self.engine.create_deny("read_temperature", "agent:analytics", "Agent-specific deny.")
        global_tool = self.engine.create_deny("list_devices", "*", "Hide device listing.")
        self.assertEqual({"read_temperature", "list_devices"}, set(self.engine.denied_tools_for("agent:analytics")))
        self.assertEqual({"list_devices"}, set(self.engine.denied_tools_for("agent:other")))
        self.engine.set_enabled(global_tool["rule_id"], False)
        self.assertEqual({"read_temperature"}, set(self.engine.denied_tools_for("agent:analytics")))
        all_tools = self.engine.create_deny("*", "local-admin", "Administrator lock.")
        self.assertEqual({"*"}, set(self.engine.denied_tools_for("local-admin")))
        self.engine.set_enabled(all_tools["rule_id"], False)
        self.assertEqual(set(), set(self.engine.denied_tools_for("local-admin")))
        self.assertFalse(self.engine.authorize("read_temperature", "agent:analytics")[0])
        self.engine.set_enabled(exact["rule_id"], False)
        self.assertTrue(self.engine.authorize("read_temperature", "agent:analytics")[0])

    def test_deny_overlay_never_grants_unknown_tool(self):
        with self.assertRaises(ValueError):
            self.engine.create_deny("run_shell", "*", "no")
        self.assertFalse(self.engine.authorize("run_shell", "local-admin")[0])

    def test_rule_delete(self):
        rule = self.engine.create_deny("list_devices", "*", "No listing.")
        self.assertTrue(self.engine.delete_rule(rule["rule_id"]))
        self.assertFalse(self.engine.delete_rule(rule["rule_id"]))

    def test_reason_is_required_and_bounded(self):
        with self.assertRaises(ValueError):
            self.engine.create_deny("list_devices", reason=" ")
        with self.assertRaises(ValueError):
            self.engine.create_deny("list_devices", reason="x" * 301)


class SharedContextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.context = SharedContextStore(Path(self.temp.name) / "governance.db")

    def tearDown(self):
        self.temp.cleanup()

    def test_private_by_default_and_explicit_share(self):
        item = self.context.create("project", "status", {"phase": "alpha"}, "agent:owner")
        self.assertEqual("alpha", self.context.get(item["context_id"], "agent:owner")["value"]["phase"])
        self.assertIsNone(self.context.get(item["context_id"], "agent:other"))
        self.context.share(item["context_id"], "agent:owner", ["agent:other"])
        self.assertEqual("alpha", self.context.get(item["context_id"], "agent:other")["value"]["phase"])

    def test_only_owner_can_update_and_cas_prevents_lost_updates(self):
        item = self.context.create("project", "status", {"version": 1}, "agent:owner")
        with self.assertRaises(PermissionError):
            self.context.update(item["context_id"], "agent:other", 1, {"version": 2})
        updated = self.context.update(item["context_id"], "agent:owner", 1, {"version": 2})
        self.assertEqual(2, updated["version"])
        with self.assertRaisesRegex(RuntimeError, "version conflict"):
            self.context.update(item["context_id"], "agent:owner", 1, {"version": 3})

    def test_shared_recipient_cannot_change_audience(self):
        item = self.context.create("project", "status", 1, "agent:owner", ["agent:reader"])
        with self.assertRaises(PermissionError):
            self.context.share(item["context_id"], "agent:reader", ["agent:attacker"])

    def test_update_can_atomically_replace_audience_and_refresh_ttl(self):
        item = self.context.create("project", "team-note", {"version": 1}, "agent:owner",
                                   ["agent:old-member"], ttl_seconds=600)
        updated = self.context.update(
            item["context_id"], "agent:owner", 1, {"version": 2},
            ttl_seconds=3600, audience=["agent:new-member"],
        )
        self.assertEqual(2, updated["version"])
        self.assertEqual(["agent:new-member"], updated["audience"])
        self.assertIsNone(self.context.get(item["context_id"], "agent:old-member"))
        self.assertEqual({"version": 2}, self.context.get(item["context_id"], "agent:new-member")["value"])
        with self.assertRaisesRegex(RuntimeError, "version conflict"):
            self.context.update(item["context_id"], "agent:owner", 1, {"version": 3},
                                audience=["agent:old-member"])

    def test_global_or_wildcard_sharing_is_rejected(self):
        with self.assertRaises(ValueError):
            self.context.create("project", "status", 1, "agent:owner", ["*"])
        with self.assertRaises(ValueError):
            self.context.create("project", "status", 1, "agent:owner", ["local-admin"])

    def test_credential_like_fields_are_rejected(self):
        fields = ("token", "api_key", "apikey", "private_key", "privatekey", "authorization", "refresh_token", "service-api-key", "clientSecret", "APIKey", "JWTSecret", "accessToken", "signing_key")
        for field in fields:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.context.create("project", "secret", {field: "do-not-store"}, "agent:owner")

    def test_ordinary_similar_words_are_not_rejected(self):
        item = self.context.create("project", "safe-fields", {"secretary_name": "Morgan", "key_identifier": "device-17"}, "agent:owner")
        self.assertEqual("Morgan", item["value"]["secretary_name"])

    def test_non_finite_json_and_deep_values_rejected(self):
        with self.assertRaises(ValueError):
            self.context.create("project", "value", {"reading": float("nan")}, "agent:owner")
        nested = value = {}
        for _ in range(14):
            nested["x"] = {}
            nested = nested["x"]
        with self.assertRaises(ValueError):
            self.context.create("project", "deep", value, "agent:owner")

    def test_ttl_bounds_and_expiration(self):
        with self.assertRaises(ValueError):
            self.context.create("project", "too-short", {}, "agent:owner", ttl_seconds=59)
        item = self.context.create("project", "expires", {}, "agent:owner")
        with self.context._connect() as conn:
            conn.execute("UPDATE shared_context SET expires_at='2000-01-01T00:00:00.000Z' WHERE context_id=?", (item["context_id"],))
        self.assertIsNone(self.context.get(item["context_id"], "agent:owner"))

    def test_list_uses_exact_audience_not_sql_like_wildcards(self):
        item = self.context.create("project", "one", {"ok": True}, "agent:owner", ["agent:x%_y"])
        self.assertEqual(1, len(self.context.list_for("agent:x%_y")))
        self.assertEqual(0, len(self.context.list_for("agent:xxxxx y")))
        self.assertEqual(item["context_id"], self.context.list_for("agent:x%_y")[0]["context_id"])

    def test_admin_can_read_but_not_bypass_owner_update_policy_without_admin_flag(self):
        item = self.context.create("project", "one", 1, "agent:owner")
        self.assertIsNotNone(self.context.get(item["context_id"], "local-admin", is_admin=True))
        self.assertIsNone(self.context.get(item["context_id"], "local-admin", is_admin=False))

    def test_delete_owner_and_admin(self):
        item = self.context.create("project", "one", 1, "agent:owner")
        self.assertFalse(self.context.delete(item["context_id"], "agent:other"))
        self.assertTrue(self.context.delete(item["context_id"], "local-admin", is_admin=True))


class FederationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = AgentFederation(Path(self.temp.name) / "federation.db")
        self.private = Ed25519PrivateKey.generate()
        raw_public = self.private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.public_b64 = base64.b64encode(raw_public).decode("ascii")
        self.agent_id = "agent_remote01"
        self.service.register_agent(self.agent_id, self.public_b64, "Remote planner", ["agent.hello", "workflow.proposal"])

    def tearDown(self):
        self.temp.cleanup()

    def _envelope(self, *, message_id="message-12345678", message_type="workflow.proposal", payload=None, issued_at=None, expires_at=None):
        now = int(time.time())
        envelope = {
            "schema": _SCHEMA,
            "agent_id": self.agent_id,
            "message_id": message_id,
            "message_type": message_type,
            "issued_at": now if issued_at is None else issued_at,
            "expires_at": now + 120 if expires_at is None else expires_at,
            "payload": {"workflow": {"steps": []}} if payload is None else payload,
        }
        signature = self.private.sign(AgentFederation.signing_payload(envelope))
        envelope["signature"] = base64.b64encode(signature).decode("ascii")
        return envelope

    def test_signed_message_is_accepted_but_never_executed(self):
        result = self.service.accept_envelope(self._envelope())
        self.assertTrue(result["signature_verified"])
        self.assertFalse(result["auto_execution"])
        self.assertEqual("unreviewed", result["review_status"])

    def test_replay_is_rejected(self):
        envelope = self._envelope()
        self.service.accept_envelope(envelope)
        with self.assertRaisesRegex(FederationError, "replay"):
            self.service.accept_envelope(envelope)

    def test_invalid_signature_is_rejected(self):
        envelope = self._envelope()
        envelope["payload"]["workflow"]["steps"].append({"bad": True})
        with self.assertRaisesRegex(FederationError, "signature"):
            self.service.accept_envelope(envelope)

    def test_expired_envelope_is_rejected(self):
        now = int(time.time())
        with self.assertRaisesRegex(FederationError, "expired"):
            self.service.accept_envelope(self._envelope(issued_at=now - 1000, expires_at=now - 1))

    def test_too_long_validity_window_is_rejected(self):
        now = int(time.time())
        with self.assertRaisesRegex(FederationError, "validity"):
            self.service.accept_envelope(self._envelope(issued_at=now, expires_at=now + 301))

    def test_revoked_agent_is_rejected(self):
        self.service.revoke_agent(self.agent_id)
        with self.assertRaisesRegex(FederationError, "unknown or revoked"):
            self.service.accept_envelope(self._envelope())

    def test_message_type_must_be_explicitly_allowed(self):
        with self.assertRaisesRegex(FederationError, "not allowed"):
            self.service.accept_envelope(self._envelope(message_type="context.proposal"))

    def test_payload_must_be_object_and_bounded(self):
        envelope = self._envelope(payload=[1, 2, 3])
        with self.assertRaisesRegex(FederationError, "JSON object"):
            self.service.accept_envelope(envelope)
        with self.assertRaisesRegex(FederationError, "16 KiB"):
            self.service.accept_envelope(self._envelope(payload={"text": "x" * 17000}))

    def test_payload_rejects_credential_like_fields(self):
        for field in ("api_key", "clientSecret", "refresh_token"):
            with self.subTest(field=field), self.assertRaisesRegex(FederationError, "credential-like"):
                self.service.accept_envelope(self._envelope(payload={field: "never-transmit"}))

    def test_agent_key_cannot_be_replaced_under_same_identity(self):
        other = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        with self.assertRaisesRegex(FederationError, "different key"):
            self.service.register_agent(self.agent_id, base64.b64encode(other).decode("ascii"), "Replacement")

    def test_bad_agent_type_list_is_rejected_cleanly(self):
        with self.assertRaises(FederationError):
            self.service.register_agent("agent_remote02", self.public_b64, "Bad", [{"not": "hashable"}])

    def test_concurrent_duplicate_acceptance_only_one_wins(self):
        envelope = self._envelope()
        barrier = threading.Barrier(3)
        results = []
        errors = []
        def run():
            barrier.wait()
            try:
                results.append(self.service.accept_envelope(envelope))
            except Exception as exc:
                errors.append(exc)
        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join(3)
        self.assertEqual(1, len(results))
        self.assertEqual(1, len(errors))
        self.assertIsInstance(errors[0], FederationError)

    def test_replay_ledger_survives_inbox_retention_trim(self):
        envelope = self._envelope(message_id="message-replay-ledger-1")
        self.service.accept_envelope(envelope)
        with self.service._connect() as conn:
            conn.execute("DELETE FROM federation_inbox WHERE message_id=?", (envelope["message_id"],))
        with self.assertRaisesRegex(FederationError, "replay"):
            self.service.accept_envelope(envelope)

    def test_review_is_separate_from_execution(self):
        result = self.service.accept_envelope(self._envelope())
        self.assertTrue(self.service.mark_reviewed(result["message_id"], "accepted_for_review"))
        self.assertFalse(self.service.mark_reviewed(result["message_id"], "rejected"))
        item = self.service.list_inbox()[0]
        self.assertEqual("accepted_for_review", item["review_status"])


class ObservabilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.observability = ObservabilityService(Path(self.temp.name) / "obs.db", max_spans=100)

    def tearDown(self):
        self.temp.cleanup()

    def test_records_safe_attributes_only(self):
        span = self.observability.record_span("a" * 32, "agent:reader", "tool.call", "ok", 15.5, {"tool": "list_devices", "arguments": {"secret": "never-store"}, "credential_id": "cred_123"})
        stored = self.observability.list_spans()[0]
        self.assertEqual(span["trace_id"], stored["trace_id"])
        self.assertEqual({"tool": "list_devices", "credential_id": "cred_123"}, stored["attributes"])
        self.assertNotIn("arguments", stored["attributes"])

    def test_summary_has_latency_and_outcome_counts(self):
        self.observability.record_span(None, "agent:a", "tool.call", "ok", 10)
        self.observability.record_span(None, "agent:a", "tool.call", "error", 30)
        self.observability.record_span(None, "local-admin", "http.request", "denied", 5)
        summary = self.observability.summary(60)
        self.assertEqual(3, summary["span_count"])
        self.assertEqual(1, summary["error_count"])
        self.assertEqual(1, summary["denied_count"])
        self.assertGreater(summary["p95_duration_ms"], 0)

    def test_retention_is_bounded(self):
        for index in range(105):
            self.observability.record_span(None, "agent:a", f"operation.{index}", "ok", 1)
        self.assertEqual(100, len(self.observability.list_spans(500)))

    def test_duration_must_be_finite_and_not_boolean(self):
        for value in (True, float("nan"), float("inf"), -1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.observability.record_span(None, "agent:a", "tool.call", "ok", value)

    def test_unknown_attribute_keys_are_removed(self):
        self.observability.record_span(None, "agent:a", "tool.call", "ok", 1, {"password": "secret", "raw_body": "private", "tool": "read_temperature"})
        self.assertEqual({"tool": "read_temperature"}, self.observability.list_spans()[0]["attributes"])

    def test_invalid_trace_id_is_replaced(self):
        span = self.observability.record_span("forged trace id", "agent:a", "tool.call", "ok", 1)
        self.assertEqual(32, len(span["trace_id"]))
        self.assertTrue(all(c in "0123456789abcdef" for c in span["trace_id"]))


if __name__ == "__main__":
    unittest.main()
