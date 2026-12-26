from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.security import ADMIN_SCOPES, Policy
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS


class UiE2ESuiteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.wb = DevelopmentWorkbench(Path(self.temp.name) / "projects")
        self.wb.create_project("qa-demo", "web", "QA suite test")

    def tearDown(self):
        self.wb.shutdown_previews()
        self.temp.cleanup()

    def test_generates_multibrowser_suite_and_safe_click_policy(self):
        result = self.wb.generate_ui_e2e_suite("qa-demo", "http://127.0.0.1:9000", ["/", "/settings"])
        self.assertFalse(result["executed"])
        self.assertEqual(4, len(result["files"]))
        project = Path(self.temp.name) / "projects" / "qa-demo"
        spec = (project / "qa/tests/ui-smoke.spec.mjs").read_text(encoding="utf-8")
        config = (project / "qa/playwright.config.mjs").read_text(encoding="utf-8")
        package = json.loads((project / "qa/package.json").read_text(encoding="utf-8"))
        self.assertIn("data-nodo-test-safe=\"true\"", spec)
        self.assertIn("firefox-desktop", config)
        self.assertIn("webkit-mobile", config)
        self.assertIn("/settings", spec)
        self.assertIn("@axe-core/playwright", package["devDependencies"])
        self.assertIn("NODO_BASE_URL", config)

    def test_rejects_insecure_remote_target_and_bad_routes(self):
        with self.assertRaises(WorkbenchError):
            self.wb.generate_ui_e2e_suite("qa-demo", "http://example.com")
        with self.assertRaises(WorkbenchError):
            self.wb.generate_ui_e2e_suite("qa-demo", "https://example.com", ["/../admin"])
        with self.assertRaises(WorkbenchError):
            self.wb.generate_ui_e2e_suite("qa-demo", "https://user:pass@example.com")

    def test_new_tool_has_explicit_write_policy(self):
        definitions = {item["name"]: item for item in TOOL_DEFINITIONS}
        self.assertIn("dev_ui_e2e_suite_generate", definitions)
        self.assertEqual({"dev:write"}, Policy.TOOL_SCOPES["dev_ui_e2e_suite_generate"])
        audit = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
        self.assertEqual([], audit["issues"])


if __name__ == "__main__":
    unittest.main()
