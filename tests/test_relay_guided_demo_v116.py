from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nodo_edge.security import Policy
from nodo_edge.tools import TOOL_DEFINITIONS
from nodo_edge.web_free_relay import ChatGPTWebFreeRelay
from release_files import app_script


class GuidedRelayDemoV116Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = ChatGPTWebFreeRelay(Path(self.temp.name) / "relay.db")
        self.tools = [
            {**item, "requiredScopes": sorted(Policy.TOOL_SCOPES.get(item["name"], set()))}
            for item in TOOL_DEFINITIONS
        ]

    def tearDown(self):
        self.temp.cleanup()

    def test_guided_demo_selects_all_three_read_only_diagnostics(self):
        created = self.service.create_session(
            "local-admin", self.tools, platform="chatgpt_free", access_mode="starter",
            task_hint="Diagnosticar salud del runtime, almacenamiento local, registro de herramientas y conectores",
        )
        selected = {item["name"] for item in created["package"]["tools"]}
        expected = {"nodo_tool_registry_health", "get_runtime_diagnostics", "list_connectors"}
        self.assertTrue(expected.issubset(selected))
        for item in created["package"]["tools"]:
            self.assertTrue(item["name"] in selected)
        self.assertTrue(created["package"]["safety"]["starter_catalogue_is_read_only"])

    def test_guided_demo_imports_calls_as_pending_only(self):
        created = self.service.create_session(
            "local-admin", self.tools, platform="chatgpt_free", access_mode="starter",
            task_hint="Diagnosticar salud del runtime, almacenamiento local, registro de herramientas y conectores",
        )
        sid = created["package"]["session_id"]
        request_text = json.dumps({
            "schema": "nodo.chatgpt-free.tool-requests.v1",
            "session_id": sid,
            "requests": [
                {"call_id": "demo_registry_health", "tool": "nodo_tool_registry_health", "arguments": {}},
                {"call_id": "demo_runtime_diagnostics", "tool": "get_runtime_diagnostics", "arguments": {}},
                {"call_id": "demo_connectors", "tool": "list_connectors", "arguments": {}},
            ],
        })
        result = self.service.import_model_response(actor="local-admin", session_id=sid, raw_text=request_text)
        self.assertEqual(3, result["imported_count"])
        self.assertFalse(result["execution_enabled"])
        self.assertTrue(all(item["status"] == "pending_review" for item in result["requests"]))
        self.assertEqual(3, len(self.service.list_session(actor="local-admin", session_id=sid)["requests"]))

    def test_guided_demo_is_starter_only_and_does_not_expose_write_tools(self):
        created = self.service.create_session(
            "local-admin", self.tools, platform="chatgpt_free", access_mode="starter",
            task_hint="Diagnosticar salud del runtime, almacenamiento local, registro de herramientas y conectores",
        )
        names = {item["name"] for item in created["package"]["tools"]}
        self.assertNotIn("create_alert", names)
        self.assertNotIn("dev_file_write", names)
        self.assertNotIn("dev_patch_apply", names)

    def test_dashboard_exposes_guided_demo_progress_history_and_copy_open(self):
        root = Path(__file__).resolve().parents[1]
        html = (root / "src/nodo_edge/static/index.html").read_text(encoding="utf-8")
        js = app_script(root / "src/nodo_edge/static")
        css = (root / "src/nodo_edge/static/mobile-relay.css").read_text(encoding="utf-8")
        for element_id in (
            "webFreeRelayDemoBtn", "webFreeRelayCopyOpenBtn", "webFreeRelayHistory",
            "webFreeRelayHistoryLoadBtn", "webFreeRelayProgress",
        ):
            self.assertIn(f'id="{element_id}"', html)
        self.assertIn("createWebFreeRelaySession({ demo: true })", js)
        self.assertIn("loadWebFreeRelayHistory", js)
        self.assertIn("storedSessionIsActive", js)
        self.assertIn("nodo_web_free_relay_copied_session_id", js)
        self.assertIn("nodo_web_free_relay_results_session_id", js)
        self.assertIn("window.open('about:blank', '_blank')", js)
        self.assertIn("relay-demo-banner", css)
        self.assertIn("@media(max-width:760px)", css)


if __name__ == "__main__":
    unittest.main()
