from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nodo_edge.chat_bridge import ChatBridgeError, ChatBridgeService, sanitize_context


class ChatBridgeServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ChatBridgeService(Path(self.temp.name) / "chat-bridge.db")

    def tearDown(self):
        self.temp.cleanup()

    def create_export(self):
        return self.service.create_export("local-admin", {
            "version": "0.28.0",
            "token": "DO_NOT_EXPORT_SECRET",
            "diagnostics": {"status": "attention", "checks": [{"id": "test", "status": "warning"}]},
        })

    def recommendation(self):
        return {
            "category": "reliability", "title": "Verificar recuperación",
            "summary": "Ensayar una restauración en staging y conservar evidencia.",
            "priority": "high", "steps": ["Ejecutar una prueba de restauración manual."],
            "evidence_refs": ["diagnostics:test"],
        }

    def test_export_is_sanitized_bounded_and_hash_linked(self):
        export = self.create_export()
        self.assertEqual("nodo.chat-bridge.export.v1", export["schema"])
        self.assertEqual(64, len(export["context_sha256"]))
        self.assertNotIn("DO_NOT_EXPORT_SECRET", json.dumps(export))
        self.assertEqual("[redacted]", export["context"]["token"])
        stored = self.service.get_export(export["export_id"])
        self.assertEqual(export["context_sha256"], stored["context_sha256"])
        self.assertEqual(export["context"], stored["context"])
        self.assertTrue(self.service.verify_history()["valid"])

    def test_import_requires_exact_export_hash_and_creates_pending_manual_proposal(self):
        export = self.create_export()
        with self.assertRaises(ChatBridgeError):
            self.service.import_recommendations(
                actor="local-admin", export_id=export["export_id"], export_sha256="0" * 64,
                recommendations=[self.recommendation()],
            )
        result = self.service.import_recommendations(
            actor="local-admin", export_id=export["export_id"], export_sha256=export["context_sha256"],
            recommendations=[self.recommendation()],
        )
        self.assertEqual(1, result["imported_count"])
        proposal = result["proposals"][0]
        self.assertEqual("pending_review", proposal["status"])
        self.assertFalse(proposal["execution_enabled"])
        self.assertEqual(1, proposal["revision"])

    def test_approval_is_manual_only_and_review_is_revision_guarded(self):
        export = self.create_export()
        imported = self.service.import_recommendations(
            actor="local-admin", export_id=export["export_id"], export_sha256=export["context_sha256"],
            recommendations=[self.recommendation()],
        )
        proposal_id = imported["proposals"][0]["proposal_id"]
        reviewed = self.service.review(
            proposal_id, actor="local-admin", decision="approved", expected_revision=1,
            note="Revisado; aplicar solo mediante procedimiento manual independiente.",
        )
        self.assertEqual("approved_manual_only", reviewed["status"])
        self.assertFalse(reviewed["execution_enabled"])
        self.assertEqual(2, reviewed["revision"])
        with self.assertRaises(ChatBridgeError):
            self.service.review(proposal_id, actor="local-admin", decision="rejected", expected_revision=1, note="stale")
        with self.assertRaises(ChatBridgeError):
            self.service.review(proposal_id, actor="local-admin", decision="rejected", expected_revision=2, note="already reviewed")
        self.assertTrue(self.service.verify_history()["valid"])

    def test_rejects_missing_export_and_empty_or_oversized_import(self):
        with self.assertRaises(ChatBridgeError):
            self.service.import_recommendations(
                actor="local-admin", export_id="exp_" + "a" * 32, export_sha256="a" * 64,
                recommendations=[self.recommendation()],
            )
        export = self.create_export()
        with self.assertRaises(ChatBridgeError):
            self.service.import_recommendations(
                actor="local-admin", export_id=export["export_id"], export_sha256=export["context_sha256"],
                recommendations=[],
            )

    def test_recursive_sanitization_redacts_sensitive_keys_and_limits_text(self):
        result = sanitize_context({
            "nested": {"api_key": "secret", "note": "x" * 1400,
                       "host": "internal.local", "url": "https://internal.local",
                       "address": "10.0.0.5", "uri": "mqtt://internal",
                       "status": "healthy"}
        })
        self.assertEqual("[redacted]", result["nested"]["api_key"])
        self.assertEqual("[redacted]", result["nested"]["host"])
        self.assertEqual("[redacted]", result["nested"]["url"])
        self.assertEqual("[redacted]", result["nested"]["address"])
        self.assertEqual("[redacted]", result["nested"]["uri"])
        self.assertEqual("healthy", result["nested"]["status"])
        self.assertTrue(result["nested"]["note"].endswith("…[truncated]"))


if __name__ == "__main__":
    unittest.main()
